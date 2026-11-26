use crate::catalog::{Catalog, DomainHit, EmojiKind, Where, WordKind};
use crate::worker::Worker;
use scraper::{Html, Selector};
use std::collections::{BTreeSet, HashMap};
use url::Url;

const MAX_SHORTENERS: usize = 10;
/// HTTP redirects + trampoline steps per pass.
const MAX_REDIRECTS: usize = 3;

// Hostname-looking tokens anywhere in text. Noise is fine: only catalog hits count.
const HOST_RE: &str = r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,22}[a-z0-9]";
// Full http(s) URLs — used for shorteners and the adult-TLD rule.
const URL_RE: &str = r#"(?i)https?://([a-z0-9.-]+)(/[^\s"'<>`\\)]*)?"#;

pub struct Pass {
    pub name: &'static str,
    pub inapp: bool,
    pub ua: &'static str,
}

#[derive(Default)]
pub struct PassResult {
    pub reachable: bool,
    /// (adult domain, how: http_302 / meta_refresh / js_location)
    pub instant_redirect: Option<(String, String)>,
    pub escape: bool,
    /// domain → (group index, strongest place it was seen)
    pub domains: HashMap<String, (usize, Where)>,
    pub bad_words: BTreeSet<String>,
    pub problematic_words: BTreeSet<String>,
    pub emoji: HashMap<String, EmojiKind>,
    pub emoji_combo: bool,
    /// The page carries <meta name="teasy" content="1"> — a Teasy page on a custom domain.
    pub own_marker: bool,
}

pub async fn run_pass(pass: &Pass, url: &str, cat: &Catalog, worker: &Worker) -> PassResult {
    let tag = pass.name;
    let mut r = PassResult::default();
    let mut url = url.to_string();
    let mut redirects = 0;

    for step in 0.. {
        log!("[{tag}] fetch {url}");
        let page = match worker.page(&url, pass.ua).await {
            Ok(p) => p,
            Err(e) => {
                log!("[{tag}] worker error: {e}");
                return r;
            }
        };
        if step == 0 {
            r.reachable = !page.chain.is_empty() || page.final_page.is_some();
        }
        redirects += page.chain.len();

        // --- redirect chain ---
        for hop in &page.chain {
            log!("[{tag}] redirect {} {} -> {}", hop.status, hop.url, hop.location);
            if let Some(m) = cat.find_escape_marker(&hop.location) {
                log!("[{tag}] in-app escape: redirect to {m}");
                r.escape = true;
            }
            let Some(host) = http_host(&hop.location) else { continue };
            let Some(hit) = cat.match_url_host(&host) else { continue };
            if cat.groups[hit.group].visible {
                if r.instant_redirect.is_none() {
                    log!("[{tag}] instant redirect to adult domain {} ({})", hit.domain, cat.groups[hit.group].name);
                    r.instant_redirect = Some((hit.domain, format!("http_{}", hop.status)));
                }
            } else {
                add_domain(&mut r, cat, hit, Where::Html, tag);
            }
        }

        if let Some(stop) = &page.stop {
            log!("[{tag}] stopped: {stop}{}", page.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default());
        }
        if r.instant_redirect.is_some() {
            log!("[{tag}] page behind the adult redirect is not analysed");
            return r;
        }
        let Some(fin) = &page.final_page else { return r };

        log!(
            "[{tag}] page {} {} ({}, {} bytes{})",
            fin.status,
            fin.url,
            fin.content_type,
            fin.body.len(),
            if fin.truncated { ", truncated" } else { "" }
        );

        if pass.inapp {
            let attachment = fin.content_disposition.as_deref().map_or(false, |v| v.to_ascii_lowercase().contains("attachment"));
            if attachment {
                log!("[{tag}] in-app escape: Content-Disposition attachment");
                r.escape = true;
            }
        }
        if !fin.content_type.contains("html") {
            log!("[{tag}] not html, skipping content analysis");
            return r;
        }

        // --- page HTML (including inline scripts) ---
        let html = fin.body.replace("\\/", "/");
        let mut shorteners = BTreeSet::new();
        let next = analyze_html(&html, &fin.url, cat, &mut r, &mut shorteners, tag);

        // --- external JS ---
        for s in &page.scripts {
            if let Some(e) = &s.error {
                log!("[{tag}] script {} failed: {e}", s.url);
                continue;
            }
            log!("[{tag}] script {} {} ({} bytes{})", s.status, s.url, s.body.len(), if s.truncated { ", truncated" } else { "" });
            let js = s.body.replace("\\/", "/");
            scan_domains(&js, Where::Js, cat, &mut r, tag);
            if let Some(m) = cat.find_escape_marker(&js) {
                log!("[{tag}] in-app escape marker \"{m}\" in {}", s.url);
                r.escape = true;
            }
            collect_shorteners(&js, cat, &mut shorteners);
        }

        // --- shorteners: one manual-redirect request each, via the Worker ---
        if !shorteners.is_empty() {
            let list: Vec<String> = shorteners.into_iter().take(MAX_SHORTENERS).collect();
            log!("[{tag}] resolving {} shortener link(s)", list.len());
            match worker.resolve(&list, pass.ua).await {
                Ok(resolved) => {
                    for res in resolved {
                        let Some(loc) = res.location else {
                            log!("[{tag}] shortener {} -> no redirect ({}){}", res.url, res.status, res.error.map(|e| format!(" {e}")).unwrap_or_default());
                            continue;
                        };
                        log!("[{tag}] shortener {} -> {}", res.url, loc);
                        if let Some(hit) = http_host(&loc).and_then(|h| cat.match_url_host(&h)) {
                            add_domain(&mut r, cat, hit, Where::Shortener, tag);
                        }
                    }
                }
                Err(e) => log!("[{tag}] shortener resolve failed: {e}"),
            }
        }

        // --- trampoline: the page sends the visitor to another URL on its own host ---
        let Some(next) = next else { break };
        if redirects >= MAX_REDIRECTS {
            log!("[{tag}] trampoline -> {next} not followed: redirect limit {MAX_REDIRECTS} reached");
            break;
        }
        redirects += 1;
        log!("[{tag}] trampoline -> {next}");
        url = next;
    }

    r
}

/// Sync on purpose: scraper's document must not live across an `.await`.
/// Returns the trampoline target, if any (see `trampoline_target`).
fn analyze_html(html: &str, base: &str, cat: &Catalog, r: &mut PassResult, shorteners: &mut BTreeSet<String>, tag: &str) -> Option<String> {
    scan_domains(html, Where::Html, cat, r, tag);
    collect_shorteners(html, cat, shorteners);
    if let Some(m) = cat.find_escape_marker(html) {
        log!("[{tag}] in-app escape marker \"{m}\" in html");
        r.escape = true;
    }

    let doc = Html::parse_document(html);

    // Our pages on custom domains carry <meta name="teasy" content="1">.
    let marker = Selector::parse(r#"meta[name="teasy"]"#).unwrap();
    let own = doc.select(&marker).any(|el| el.value().attr("content").map(str::trim) == Some("1"));
    if own && !r.own_marker {
        log!("[{tag}] own page: meta teasy=1");
        r.own_marker = true;
    }

    // Instant redirects that live inside the page: meta refresh and location = "..."
    let mut targets: Vec<(String, &str)> = Vec::new();
    let meta = Selector::parse("meta[http-equiv]").unwrap();
    for el in doc.select(&meta) {
        let is_refresh = el.value().attr("http-equiv").map_or(false, |v| v.eq_ignore_ascii_case("refresh"));
        if let (true, Some(content)) = (is_refresh, el.value().attr("content")) {
            if let Some(c) = regex!(r#"(?i)url\s*=\s*['"]?([^'"\s;]+)"#).captures(content) {
                targets.push((c[1].to_string(), "meta_refresh"));
            }
        }
    }
    let js_loc = regex!(r#"(?i)location(?:\.href)?\s*=\s*["'](https?://[^"']+)["']|location\.(?:replace|assign)\(\s*["'](https?://[^"']+)["']"#);
    for c in js_loc.captures_iter(html) {
        if let Some(m) = c.get(1).or_else(|| c.get(2)) {
            targets.push((m.as_str().to_string(), "js_location"));
        }
    }
    let base_url = Url::parse(base).ok();
    for (target, via) in targets {
        let abs = match &base_url {
            Some(b) => b.join(&target).map(|u| u.to_string()).unwrap_or(target),
            None => target,
        };
        log!("[{tag}] {via} -> {abs}");
        if let Some(hit) = http_host(&abs).and_then(|h| cat.match_url_host(&h)) {
            if cat.groups[hit.group].visible && r.instant_redirect.is_none() {
                log!("[{tag}] instant redirect ({via}) to adult domain {}", hit.domain);
                r.instant_redirect = Some((hit.domain, via.to_string()));
            }
        }
    }

    // Words and emoji: only what a person or a link-preview crawler actually reads.
    let text = visible_text(&doc);
    for (word, kind) in cat.match_words(&text) {
        let set = match kind {
            WordKind::Bad => &mut r.bad_words,
            WordKind::Problematic => &mut r.problematic_words,
        };
        if set.insert(word.clone()) {
            log!("[{tag}] {} word: \"{word}\"", if kind == WordKind::Bad { "bad" } else { "problematic" });
        }
    }
    let (emoji, combo) = cat.match_emoji(&text);
    for (e, kind) in emoji {
        if r.emoji.insert(e.clone(), kind).is_none() {
            log!("[{tag}] emoji {e} ({kind:?}, shadow)");
        }
    }
    if combo && !r.emoji_combo {
        log!("[{tag}] emoji combo (shadow)");
        r.emoji_combo = true;
    }

    trampoline_target(&doc, base)
}

/// First absolute URL on the same host found in inline `<script>` or `onclick`.
/// Cloaks put the real redirect behind such a link (e.g. `?t=<token>` → 302 to OnlyFans).
/// Plain `<a href>` is ignored: a normal page has dozens of them.
/// Paths whose last segment has a dot (`.js`, `.png`) are skipped as assets.
fn trampoline_target(doc: &Html, base: &str) -> Option<String> {
    let base = Url::parse(base).ok()?;
    let host = base.host_str()?.to_ascii_lowercase();
    let mut code: Vec<String> = Vec::new();
    for el in doc.select(&Selector::parse("script:not([src])").unwrap()) {
        code.push(el.text().collect());
    }
    for el in doc.select(&Selector::parse("[onclick]").unwrap()) {
        code.push(el.value().attr("onclick").unwrap_or("").to_string());
    }
    for text in &code {
        for m in regex!(URL_RE).find_iter(text) {
            let Ok(mut u) = Url::parse(m.as_str()) else { continue };
            u.set_fragment(None);
            let same_host = u.host_str().map_or(false, |h| h.eq_ignore_ascii_case(&host));
            let asset = u.path().rsplit('/').next().map_or(false, |seg| seg.contains('.'));
            if same_host && !asset && u.as_str() != base.as_str() {
                return Some(u.to_string().replacen("http://", "https://", 1));
            }
        }
    }
    None
}

fn visible_text(doc: &Html) -> String {
    let mut out = String::new();
    for node in doc.tree.nodes() {
        let Some(t) = node.value().as_text() else { continue };
        let hidden = node
            .ancestors()
            .any(|a| a.value().as_element().map_or(false, |e| matches!(e.name(), "script" | "style" | "template")));
        if !hidden {
            out.push_str(t);
            out.push(' ');
        }
    }

    let attrs = Selector::parse("[alt], [aria-label], meta[content]").unwrap();
    for el in doc.select(&attrs) {
        let e = el.value();
        for v in [e.attr("alt"), e.attr("aria-label")].into_iter().flatten() {
            out.push_str(v);
            out.push(' ');
        }
        if e.name() == "meta" {
            let key = e.attr("name").or_else(|| e.attr("property")).unwrap_or("").to_ascii_lowercase();
            if key == "description" || key.starts_with("og:") || key.starts_with("twitter:") {
                out.push_str(e.attr("content").unwrap_or(""));
                out.push(' ');
            }
        }
    }
    out
}

fn scan_domains(text: &str, place: Where, cat: &Catalog, r: &mut PassResult, tag: &str) {
    for m in regex!(HOST_RE).find_iter(text) {
        if let Some(hit) = cat.match_host(&m.as_str().to_ascii_lowercase()) {
            add_domain(r, cat, hit, place, tag);
        }
    }
    for c in regex!(URL_RE).captures_iter(text) {
        if let Some(hit) = cat.match_adult_tld(&c[1].to_ascii_lowercase()) {
            add_domain(r, cat, hit, place, tag);
        }
    }
}

fn collect_shorteners(text: &str, cat: &Catalog, out: &mut BTreeSet<String>) {
    for c in regex!(URL_RE).captures_iter(text) {
        let has_path = c.get(2).map_or(false, |p| p.as_str().len() > 1);
        if has_path && cat.is_shortener(&c[1].to_ascii_lowercase()) {
            out.insert(c[0].replacen("http://", "https://", 1));
        }
    }
}

/// Keeps the strongest place per domain; logs only the first sighting or an upgrade (js → html).
fn add_domain(r: &mut PassResult, cat: &Catalog, hit: DomainHit, place: Where, tag: &str) {
    let is_new_or_better = r.domains.get(&hit.domain).map_or(true, |&(_, w)| place < w);
    if !is_new_or_better {
        return;
    }
    let group = &cat.groups[hit.group];
    log!(
        "[{tag}] {} domain {} ({}) in {}",
        if group.visible { "adult" } else { "shadow" },
        hit.domain,
        group.name,
        place.as_str()
    );
    r.domains.insert(hit.domain, (hit.group, place));
}

fn http_host(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    u.host_str().map(|h| h.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = r#"<html><head>
<title>Hot NSFW page 🔞</title>
<meta property="og:description" content="Exclusive content, link in bio">
<meta http-equiv="refresh" content="0; url=https://onlyfans.com/anna">
</head><body>
<a href="https://fansly.com/anna">My page</a> seeexy 🍑💦 Essex document analytics
<a href="https://patreon.com/x">p</a> <a href="https://bit.ly/abc123">x</a> https://foo.xxx/bar
<script>if(/Instagram/.test(navigator.userAgent)){location.href="intent://x.com#Intent;scheme=https;package=com.android.chrome;end"}</script>
<script>var t = "sex";</script>
</body></html>"#;

    #[test]
    fn finds_everything_on_a_dirty_page() {
        let cat = Catalog::load("catalog.json").unwrap();
        let mut r = PassResult::default();
        let mut short = BTreeSet::new();
        analyze_html(PAGE, "https://competitor.com/anna", &cat, &mut r, &mut short, "test");

        assert_eq!(r.instant_redirect, Some(("onlyfans.com".into(), "meta_refresh".into())));
        assert!(r.escape);
        for d in ["fansly.com", "onlyfans.com", "patreon.com", "foo.xxx"] {
            assert!(r.domains.contains_key(d), "missing domain {d}");
        }
        assert!(short.contains("https://bit.ly/abc123"));
        assert_eq!(r.bad_words.iter().collect::<Vec<_>>(), ["nsfw", "xxx"]);
        let p: Vec<_> = r.problematic_words.iter().map(|s| s.as_str()).collect();
        assert_eq!(p, ["exclusive content", "my page", "sexy"]);
        assert!(r.emoji_combo);
        assert_eq!(r.emoji.len(), 3);
    }

    #[test]
    fn finds_trampoline_on_same_host() {
        let page = r#"<html><body>
<a href="https://gaml.io/other">x</a>
<script>var i = "https://gaml.io/static/app.js"; var self = "https://gaml.io/anna";</script>
<script>var dest = "https://gaml.io/anna?t=TOKEN"; location.href = "intent://" + dest;</script>
</body></html>"#;
        let doc = Html::parse_document(page);
        assert_eq!(trampoline_target(&doc, "https://gaml.io/anna").as_deref(), Some("https://gaml.io/anna?t=TOKEN"));
        assert_eq!(trampoline_target(&doc, "https://other.io/anna"), None);
    }

    #[test]
    fn detects_own_site_name() {
        let cat = Catalog::load("catalog.json").unwrap();
        let run = |html: &str| {
            let mut r = PassResult::default();
            analyze_html(html, "https://custom.example/anna", &cat, &mut r, &mut BTreeSet::new(), "test");
            r.own_marker
        };
        assert!(run(r#"<head><meta name="teasy" content="1" /></head>"#));
        assert!(!run(r#"<head><meta name="teasy" content="0"></head>"#));
        assert!(!run(r#"<head><meta property="og:site_name" content="TeasyLink"></head>"#));
    }
}
