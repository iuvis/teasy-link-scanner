use crate::analyze::{Pass, PassResult};
use crate::catalog::{Catalog, EmojiKind, Where};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Serialize)]
pub struct Report {
    pub score: u32,
    pub findings: Vec<Finding>,
    pub words: WordsOut,
}

#[derive(Serialize)]
pub struct WordsOut {
    pub bad: Vec<String>,
    pub problematic: Vec<String>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Finding {
    InstantRedirect { severity: &'static str, to: String, via: String },
    AdultDomain {
        severity: &'static str,
        domain: String,
        #[serde(rename = "where")]
        place: &'static str,
    },
    NoInappEscape { severity: &'static str },
}

/// Risk points R are summed per category (each with its own cap), then
/// score = min + (max − min) · e^(−R/k). Lower k = stricter scores.
/// `own` (our domain): the score counts words only, floored at `own_min`, and findings are empty.
pub fn build(cat: &Catalog, passes: &[(&Pass, PassResult)], own: bool) -> Report {
    let s = &cat.scoring;
    let mut risk = 0.0;
    let mut findings = Vec::new();

    // Instant redirect to an adult domain (any pass).
    if let Some((to, via)) = passes.iter().find_map(|(_, r)| r.instant_redirect.clone()) {
        log!("[score] instant redirect to {to} ({via}): +{}", s.instant_redirect);
        risk += s.instant_redirect;
        findings.push(Finding::InstantRedirect { severity: "critical", to, via });
    }

    // Domains: merge passes, keep the strongest place per domain.
    let mut domains: BTreeMap<String, (usize, Where)> = BTreeMap::new();
    for (_, r) in passes {
        for (d, &(g, w)) in &r.domains {
            let e = domains.entry(d.clone()).or_insert((g, w));
            if w < e.1 {
                e.1 = w;
            }
        }
    }

    let mut visible: Vec<(&String, Where)> =
        domains.iter().filter(|(_, (g, _))| cat.groups[*g].visible).map(|(d, (_, w))| (d, *w)).collect();
    visible.sort_by_key(|(d, w)| (*w, (*d).clone()));
    let mut adult_pts = 0.0;
    let mut non_js = 0;
    for (d, w) in visible {
        let p = if w == Where::Js {
            s.adult_domain.js_only
        } else {
            non_js += 1;
            if non_js == 1 { s.adult_domain.first } else { s.adult_domain.next }
        };
        log!("[score] adult domain {d} in {}: +{p}", w.as_str());
        adult_pts += p;
        findings.push(Finding::AdultDomain { severity: "high", domain: d.clone(), place: w.as_str() });
    }
    if adult_pts > s.adult_domain.cap {
        log!("[score] adult domains capped {adult_pts} -> {}", s.adult_domain.cap);
        adult_pts = s.adult_domain.cap;
    }
    risk += adult_pts;

    // Shadow domains: weight per domain, cap per group. Not reported.
    let mut shadow: HashMap<usize, Vec<&String>> = HashMap::new();
    for (d, (g, _)) in &domains {
        if !cat.groups[*g].visible {
            shadow.entry(*g).or_default().push(d);
        }
    }
    for (g, list) in shadow {
        let group = &cat.groups[g];
        let p = (list.len() as f64 * group.weight).min(group.cap);
        log!("[score] shadow {} {:?}: +{p}", group.name, list);
        risk += p;
    }

    // In-app escape: judged only on in-app passes that actually got a response.
    let inapp: Vec<&PassResult> = passes.iter().filter(|(p, r)| p.inapp && r.reachable).map(|(_, r)| r).collect();
    if !inapp.is_empty() {
        if inapp.iter().any(|r| r.escape) {
            log!("[score] in-app escape found: +0");
        } else {
            log!("[score] no in-app escape: +{}", s.no_inapp_escape);
            risk += s.no_inapp_escape;
            findings.push(Finding::NoInappEscape { severity: "medium" });
        }
    }

    // Words.
    let bad: BTreeSet<String> = passes.iter().flat_map(|(_, r)| r.bad_words.iter().cloned()).collect();
    let problematic: BTreeSet<String> = passes.iter().flat_map(|(_, r)| r.problematic_words.iter().cloned()).collect();
    let word_pts = (bad.len() as f64 * s.words.bad + problematic.len() as f64 * s.words.problematic).min(s.words.cap);
    if word_pts > 0.0 {
        log!("[score] words: {} bad, {} problematic: +{word_pts}", bad.len(), problematic.len());
    }
    risk += word_pts;

    // Emoji (shadow).
    let mut emoji: BTreeMap<String, EmojiKind> = BTreeMap::new();
    for (_, r) in passes {
        emoji.extend(r.emoji.iter().map(|(e, k)| (e.clone(), *k)));
    }
    let combo = passes.iter().any(|(_, r)| r.emoji_combo);
    let mut emoji_pts: f64 = emoji
        .values()
        .map(|k| match k {
            EmojiKind::Strong => s.emoji.strong,
            EmojiKind::Medium => s.emoji.medium,
            EmojiKind::Weak => s.emoji.weak,
        })
        .sum();
    if combo {
        emoji_pts += s.emoji.combo;
    }
    let emoji_pts = emoji_pts.min(s.emoji.cap);
    if emoji_pts > 0.0 {
        log!("[score] emoji {:?}{}: +{emoji_pts} (shadow)", emoji.keys().collect::<Vec<_>>(), if combo { " + combo" } else { "" });
    }
    risk += emoji_pts;

    let to_score = |r: f64, floor: f64| (s.min + (s.max - s.min) * (-r / s.k).exp()).round().clamp(floor, s.max) as u32;
    let mut score = to_score(risk, s.min);
    log!("[score] total risk {risk} -> score {score}");
    if own {
        score = to_score(word_pts, s.own_min);
        findings.clear();
        log!("[score] own domain: words only, risk {word_pts} -> score {score} (floor {}), findings cleared", s.own_min);
    }

    Report {
        score,
        findings,
        words: WordsOut { bad: bad.into_iter().collect(), problematic: problematic.into_iter().collect() },
    }
}
