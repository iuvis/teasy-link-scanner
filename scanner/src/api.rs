//! HTTP API: `POST /api/scanner/scan {url, token}` → report JSON.
//! Order: Turnstile → validate URL → cache → daily limit → scan.

use crate::catalog::Catalog;
use crate::report::Report;
use crate::validate;
use crate::worker::Worker;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, CorsLayer};

const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

struct App {
    cat: Catalog,
    worker: Worker,
    http: reqwest::Client,
    turnstile_secret: String,
    daily_limit: u32,
    /// Caps simultaneous scans: a heavy page costs ~135 MB of RAM, the rest wait in line.
    scan_slots: Semaphore,
    cache_ttl: Duration,
    /// url → (stored at, report)
    cache: Mutex<HashMap<String, (Instant, Report)>>,
    /// ip key → (UTC day number, scans that day)
    limits: Mutex<HashMap<String, (u64, u32)>>,
    db: Mutex<Connection>,
    telegram: Option<Telegram>,
}

/// Internal copy of every fresh scan goes to our Telegram chat.
struct Telegram {
    token: String,
    chat_id: String,
    thread_id: Option<String>,
}

#[derive(Deserialize)]
struct ScanRequest {
    url: String,
    token: String,
}

#[derive(Deserialize)]
struct Siteverify {
    success: bool,
    #[serde(default, rename = "error-codes")]
    error_codes: Vec<String>,
}

type Reply = (StatusCode, Json<Value>);

fn error(status: StatusCode, code: &str) -> Reply {
    (status, Json(json!({ "error": code })))
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} must be set"))
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String> {
    match std::env::var(name) {
        Ok(v) => v.parse().map_err(|_| format!("{name}: bad value {v:?}")),
        Err(_) => Ok(default),
    }
}

pub async fn serve(cat: Catalog, worker: Worker) -> Result<(), String> {
    let turnstile_secret = env("TURNSTILE_SECRET")?;
    // Comma-separated, exact match: https://get.teasy.link,https://dev-main-landing.getmyhot.link
    let origins_raw = env("ALLOWED_ORIGINS")?;
    let daily_limit: u32 = env_or("DAILY_LIMIT", 10)?;
    let cache_hours: u64 = env_or("CACHE_TTL_HOURS", 6)?;
    let max_scans: usize = env_or("MAX_CONCURRENT_SCANS", 2)?;
    if max_scans == 0 {
        return Err("MAX_CONCURRENT_SCANS must be at least 1".into());
    }
    let port: u16 = env_or("PORT", 8080)?;
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "scanner.db".into());

    let db = open_db(&db_path).map_err(|e| format!("database {db_path}: {e}"))?;
    let origins: Vec<HeaderValue> = origins_raw
        .split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(|o| HeaderValue::from_str(o).map_err(|_| format!("ALLOWED_ORIGINS: bad value {o:?}")))
        .collect::<Result<_, _>>()?;
    if origins.is_empty() {
        return Err("ALLOWED_ORIGINS is empty".into());
    }

    // Optional: without token and chat the API works, just without reports to Telegram.
    let set = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let telegram = match (set("TELEGRAM_BOT_TOKEN"), set("TELEGRAM_CHAT_ID")) {
        (Some(token), Some(chat_id)) => {
            Some(Telegram { token, chat_id, thread_id: std::env::var("TELEGRAM_THREAD_ID").ok().filter(|t| !t.is_empty()) })
        }
        _ => {
            log!("[api] TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set: telegram reports off");
            None
        }
    };

    let app = Arc::new(App {
        cat,
        worker,
        http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build().map_err(|e| e.to_string())?,
        turnstile_secret,
        daily_limit,
        scan_slots: Semaphore::new(max_scans),
        cache_ttl: Duration::from_secs(cache_hours * 3600),
        cache: Mutex::new(HashMap::new()),
        limits: Mutex::new(HashMap::new()),
        db: Mutex::new(db),
        telegram,
    });

    // CORS only stops other sites' pages in a browser; scripts are stopped by Turnstile.
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::POST])
        .allow_headers([header::CONTENT_TYPE])
        // Chrome blocks a public page calling 127.0.0.1 / LAN unless the preflight allows it.
        // Matters when the API runs locally; behind the public tunnel the header is simply not asked for.
        .allow_private_network(true);
    let router = Router::new().route("/api/scanner/scan", post(scan)).layer(cors).with_state(app);

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.map_err(|e| e.to_string())?;
    log!("[api] listening on :{port}, origins {origins_raw}, daily limit {daily_limit}, max {max_scans} scans at once, cache {cache_hours}h, db {db_path}");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .map_err(|e| e.to_string())
}

async fn scan(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<ScanRequest>, JsonRejection>,
) -> Reply {
    let ip = client_ip(&headers, peer);
    let Ok(Json(req)) = body else {
        return error(StatusCode::BAD_REQUEST, "bad_request");
    };

    // Turnstile first: without a valid token the request doesn't reach any of our logic.
    match verify_turnstile(&app, &req.token, ip).await {
        Ok(true) => {}
        Ok(false) => return error(StatusCode::FORBIDDEN, "captcha_failed"),
        Err(e) => {
            log!("[api] turnstile unavailable: {e}");
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        }
    }

    let url = match validate::normalize_input(&req.url) {
        Ok(u) => u,
        Err(e) => {
            log!("[api] {ip} invalid url {:?}: {e}", req.url);
            return error(StatusCode::BAD_REQUEST, "invalid_url");
        }
    };

    let key = url.to_string();
    record_link(&app, &url);

    let cached = {
        let cache = app.cache.lock().unwrap();
        cache.get(&key).filter(|(at, _)| at.elapsed() < app.cache_ttl).map(|(_, r)| r.clone())
    };
    if let Some(report) = cached {
        log!("[api] {ip} {key} served from cache");
        return (StatusCode::OK, Json(json!(report)));
    }

    // Counted before the scan, so parallel requests can't slip past the limit.
    if !take_daily_slot(&app, &limit_key(ip)) {
        log!("[api] {ip} daily limit {} reached", app.daily_limit);
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }

    // A direct link to an adult domain is answered at once: no Worker, no waiting for a scan slot.
    let (report, internal) = if let Some(r) = crate::direct_adult(&url, &app.cat) {
        log!("[api] {ip} {key} direct adult domain, not scanned");
        r
    } else {
        // The permit lives until the scan ends; the semaphore is never closed, so acquire cannot fail.
        let _slot = app.scan_slots.acquire().await.expect("semaphore closed");
        log!("[api] {ip} scan {key}");
        let Some(r) = crate::scan(&url, &app.cat, &app.worker).await else {
            return error(StatusCode::UNPROCESSABLE_ENTITY, "unreachable");
        };
        r
    };

    // In the background: the user's response doesn't wait for Telegram.
    if app.telegram.is_some() {
        let text = telegram_text(&key, ip, &report, &internal);
        let app = app.clone();
        tokio::spawn(async move { send_telegram(&app, text).await });
    }

    {
        let mut cache = app.cache.lock().unwrap();
        cache.retain(|_, (at, _)| at.elapsed() < app.cache_ttl);
        cache.insert(key, (Instant::now(), report.clone()));
    }
    (StatusCode::OK, Json(json!(report)))
}

/// Plain text, no Markdown: URLs and domains would break its escaping.
fn telegram_text(url: &str, ip: IpAddr, report: &Report, internal: &crate::report::Internal) -> String {
    let shown = if internal.own {
        format!("{} (own page; honest score {})", report.score, internal.score)
    } else {
        report.score.to_string()
    };
    let text = format!(
        "Scan: {url}\nIP: {ip}\nUser saw: {shown}\nFindings: {}\nBad words: {}\nProblematic words: {}\n\nBreakdown:\n{}",
        serde_json::to_string(&report.findings).unwrap_or_default(),
        report.words.bad.join(", "),
        report.words.problematic.join(", "),
        internal.notes.join("\n"),
    );
    // Telegram limit is 4096 characters.
    text.chars().take(4000).collect()
}

async fn send_telegram(app: &App, text: String) {
    let Some(tg) = &app.telegram else { return };
    let mut form = vec![("chat_id", tg.chat_id.clone()), ("text", text), ("disable_web_page_preview", "true".into())];
    if let Some(thread) = &tg.thread_id {
        form.push(("message_thread_id", thread.clone()));
    }
    let res = app.http.post(format!("https://api.telegram.org/bot{}/sendMessage", tg.token)).form(&form).send().await;
    match res {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => log!("[tg] {}: {}", r.status(), r.text().await.unwrap_or_default()),
        // without_url: the URL contains the bot token, it must not end up in logs.
        Err(e) => log!("[tg] send failed: {}", e.without_url()),
    }
}

/// Behind the Cloudflare tunnel the real visitor IP is only in CF-Connecting-IP.
/// The header can be forged by anyone who reaches the port directly, so the port must not be public.
fn client_ip(headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(peer.ip())
}

/// IPv6 users usually own a whole /64, so the limit is per /64, not per address.
fn limit_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// In memory: a restart resets everyone's counter. Resets at 00:00 UTC.
fn take_daily_slot(app: &App, key: &str) -> bool {
    let today = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 86_400;
    let mut limits = app.limits.lock().unwrap();
    limits.retain(|_, (day, _)| *day == today);
    let entry = limits.entry(key.to_string()).or_insert((today, 0));
    if entry.1 >= app.daily_limit {
        return false;
    }
    entry.1 += 1;
    true
}

async fn verify_turnstile(app: &App, token: &str, ip: IpAddr) -> Result<bool, String> {
    let ip = ip.to_string();
    let res: Siteverify = app
        .http
        .post(SITEVERIFY)
        .form(&[("secret", app.turnstile_secret.as_str()), ("response", token), ("remoteip", ip.as_str())])
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if !res.success {
        log!("[api] {ip} turnstile rejected: {:?}", res.error_codes);
    }
    Ok(res.success)
}

fn open_db(path: &str) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS links (
             url        TEXT PRIMARY KEY,
             host       TEXT NOT NULL,
             scans      INTEGER NOT NULL,
             first_seen TEXT NOT NULL,
             last_seen  TEXT NOT NULL
         );",
    )?;
    Ok(db)
}

/// Every valid request that passed the captcha counts, cache hits and limit hits included.
/// A database error is logged and does not fail the scan.
fn record_link(app: &App, url: &url::Url) {
    let res = app.db.lock().unwrap().execute(
        "INSERT INTO links (url, host, scans, first_seen, last_seen)
         VALUES (?1, ?2, 1, datetime('now'), datetime('now'))
         ON CONFLICT(url) DO UPDATE SET scans = scans + 1, last_seen = datetime('now')",
        (url.as_str(), url.host_str().unwrap_or("")),
    );
    if let Err(e) = res {
        log!("[api] db error: {e}");
    }
}
