use url::{Host, Url};

/// Accepts `competitor.com/user` or `https://competitor.com/user`.
/// Only https, only a real domain: no IP, no port, no user:pass@.
pub fn normalize_input(raw: &str) -> Result<Url, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 {
        return Err("empty or too long".into());
    }

    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let u = Url::parse(&with_scheme).map_err(|e| e.to_string())?;

    if u.scheme() != "https" {
        return Err("only https is allowed".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("credentials in url are not allowed".into());
    }
    if u.port().is_some() {
        return Err("port is not allowed".into());
    }

    // The url crate parses `2130706433`, `0x7f.1` etc. as IPv4, so this also catches those.
    let domain = match u.host() {
        Some(Host::Domain(d)) => d.to_ascii_lowercase(),
        _ => return Err("host must be a domain, not an IP".into()),
    };

    let Some((_, tld)) = domain.rsplit_once('.') else {
        return Err("domain must contain a dot".into());
    };
    let tld_ok = tld.len() >= 2 && (tld.chars().all(|c| c.is_ascii_alphabetic()) || tld.starts_with("xn--"));
    if !tld_ok || matches!(tld, "local" | "internal" | "lan" | "localhost") {
        return Err("invalid top-level domain".into());
    }

    Ok(u)
}
