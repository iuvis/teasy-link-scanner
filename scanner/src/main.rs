macro_rules! log {
    ($($t:tt)*) => { eprintln!($($t)*) };
}

macro_rules! regex {
    ($p:expr) => {{
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        RE.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}

mod analyze;
mod api;
mod catalog;
mod report;
mod validate;
mod worker;

use analyze::Pass;
use catalog::Catalog;
use std::process::ExitCode;
use url::Url;
use worker::Worker;

const PASSES: [Pass; 3] = [
    Pass {
        name: "instagram_ios",
        inapp: true,
        ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 357.0.0.25.101 (iPhone15,3; iOS 18_1; en_US; en; scale=3.00; 1290x2796; 653216497)",
    },
    Pass {
        name: "instagram_android",
        inapp: true,
        ua: "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.102 Mobile Safari/537.36 Instagram 357.0.0.25.101 Android (34/14; 480dpi; 1080x2340; samsung; SM-S918B; dm3q; qcom; en_US; 652803396)",
    },
    Pass {
        name: "mobile_safari",
        inapp: false,
        ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    },
];

#[tokio::main]
async fn main() -> ExitCode {
    let Some(arg) = std::env::args().nth(1) else {
        log!("usage: scanner <link>   e.g. scanner competitor.com/username");
        log!("       scanner serve    HTTP API");
        return ExitCode::from(1);
    };

    let (cat, worker) = match load() {
        Ok(v) => v,
        Err(e) => {
            log!("{e}");
            return ExitCode::from(1);
        }
    };

    if arg == "serve" {
        return match api::serve(cat, worker).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                log!("{e}");
                ExitCode::from(1)
            }
        };
    }

    let url = match validate::normalize_input(&arg) {
        Ok(u) => u,
        Err(e) => {
            log!("invalid input: {e}");
            return ExitCode::from(1);
        }
    };
    let result = match direct_adult(&url, &cat) {
        Some(r) => Some(r),
        None => scan(&url, &cat, &worker).await,
    };
    let Some((report, _)) = result else {
        println!("{}", serde_json::json!({ "error": "unreachable" }));
        return ExitCode::from(2);
    };
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    ExitCode::SUCCESS
}

fn load() -> Result<(Catalog, Worker), String> {
    let (Ok(worker_url), Ok(scan_key)) = (std::env::var("WORKER_URL"), std::env::var("SCAN_KEY")) else {
        return Err("WORKER_URL and SCAN_KEY must be set".into());
    };
    let catalog_path = std::env::var("CATALOG_PATH").unwrap_or_else(|_| "catalog.json".into());
    let cat = Catalog::load(&catalog_path).map_err(|e| format!("catalog error ({catalog_path}): {e}"))?;
    Ok((cat, Worker::new(worker_url, scan_key)))
}

/// The link itself leads to an adult domain of the catalog (visible groups and adult TLDs):
/// the answer is known from the domain alone, so no request goes to the Worker.
pub fn direct_adult(url: &Url, cat: &Catalog) -> Option<(report::Report, report::Internal)> {
    let hit = cat.match_url_host(&url.host_str()?.to_ascii_lowercase())?;
    let group = &cat.groups[hit.group];
    group.visible.then(|| report::direct_adult(cat, &hit.domain, &group.name))
}

/// One scan: the passes run one after another (a heavy page costs ~50 MB per pass, three at once would triple the peak),
/// then the report. `None` = unreachable in every pass.
async fn scan(url: &Url, cat: &Catalog, worker: &Worker) -> Option<(report::Report, report::Internal)> {
    log!("scanning {url}");
    let mut results = Vec::with_capacity(PASSES.len());
    for p in &PASSES {
        results.push(analyze::run_pass(p, url.as_str(), cat, worker).await);
    }
    let passes: Vec<_> = PASSES.iter().zip(results).collect();

    if !passes.iter().any(|(_, r)| r.reachable) {
        log!("page is unreachable in every pass");
        return None;
    }

    // Our own links are still scanned for real, so the response time looks the same.
    // Own = our domain, or a custom domain whose page carries <meta name="teasy" content="1">.
    let own = cat.is_own(url.host_str().unwrap_or("")) || passes.iter().any(|(_, r)| r.own_marker);
    Some(report::build(cat, &passes, own))
}
