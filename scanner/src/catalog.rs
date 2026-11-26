use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

// ---------- file format ----------

#[derive(Deserialize)]
struct CatalogFile {
    scoring: Scoring,
    domain_groups: Vec<DomainGroupFile>,
    adult_tlds: Vec<String>,
    shorteners: Vec<String>,
    escape_markers: Vec<String>,
    own_domains: Vec<String>,
    own_site_name: String,
    words: WordsFile,
    emoji: EmojiFile,
}

#[derive(Deserialize)]
pub struct Scoring {
    pub k: f64,
    pub min: f64,
    pub max: f64,
    pub instant_redirect: f64,
    pub no_inapp_escape: f64,
    /// Floor for our own domains, which are scored by words only.
    pub own_min: f64,
    pub adult_domain: AdultDomainScoring,
    pub words: WordScoring,
    pub emoji: EmojiScoring,
}

#[derive(Deserialize)]
pub struct AdultDomainScoring {
    pub first: f64,
    pub next: f64,
    pub js_only: f64,
    pub cap: f64,
}

#[derive(Deserialize)]
pub struct WordScoring {
    pub bad: f64,
    pub problematic: f64,
    pub cap: f64,
}

#[derive(Deserialize)]
pub struct EmojiScoring {
    pub strong: f64,
    pub medium: f64,
    pub weak: f64,
    pub combo: f64,
    pub cap: f64,
}

#[derive(Deserialize)]
struct DomainGroupFile {
    name: String,
    visible: bool,
    #[serde(default)]
    weight: f64,
    #[serde(default)]
    cap: f64,
    domains: Vec<String>,
}

#[derive(Deserialize)]
struct WordsFile {
    bad: Vec<String>,
    problematic: Vec<String>,
}

#[derive(Deserialize)]
struct EmojiFile {
    strong: Vec<String>,
    medium: Vec<String>,
    weak: Vec<String>,
}

// ---------- runtime types ----------

/// `visible: false` = shadow group: lowers the score but never shown in the report.
pub struct Group {
    pub name: String,
    pub visible: bool,
    pub weight: f64,
    pub cap: f64,
}

pub struct DomainHit {
    pub domain: String,
    pub group: usize,
}

/// Where a domain was found. Order matters: lower = stronger evidence.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Where {
    Html,
    Shortener,
    Js,
}

impl Where {
    pub fn as_str(self) -> &'static str {
        match self {
            Where::Html => "html",
            Where::Shortener => "shortener",
            Where::Js => "js",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WordKind {
    Bad,
    Problematic,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EmojiKind {
    Strong,
    Medium,
    Weak,
}

pub struct Catalog {
    pub scoring: Scoring,
    pub groups: Vec<Group>,
    domains: HashMap<String, usize>,
    adult_tlds: HashSet<String>,
    adult_tld_group: usize,
    shorteners: HashSet<String>,
    escape_markers: Vec<String>,
    own_domains: HashSet<String>,
    /// `<meta property="og:site_name" content="...">` that marks our pages on custom domains.
    pub own_site_name: String,
    words_re: Regex,
    words: Vec<(String, WordKind)>, // index = capture group - 1
    emoji: Vec<(String, String, EmojiKind)>, // (normalized, original, kind)
}

impl Catalog {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let f: CatalogFile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;

        let mut groups = Vec::new();
        let mut domains = HashMap::new();
        for g in f.domain_groups {
            let idx = groups.len();
            for d in g.domains {
                domains.insert(d.to_ascii_lowercase(), idx);
            }
            groups.push(Group { name: g.name, visible: g.visible, weight: g.weight, cap: g.cap });
        }
        let adult_tld_group = groups.len();
        groups.push(Group { name: "adult_tld".into(), visible: true, weight: 0.0, cap: 0.0 });

        // Longest words first: the regex takes the first alternative that matches,
        // so "sexy" must come before "sex", "nudes" before "nude".
        let mut words: Vec<(String, WordKind)> = f
            .words
            .bad
            .into_iter()
            .map(|w| (w.to_lowercase(), WordKind::Bad))
            .chain(f.words.problematic.into_iter().map(|w| (w.to_lowercase(), WordKind::Problematic)))
            .collect();
        words.sort_by_key(|(w, _)| std::cmp::Reverse(w.chars().count()));
        let mut seen = HashSet::new();
        words.retain(|(w, _)| seen.insert(w.clone()));

        let alternation: Vec<String> = words.iter().map(|(w, _)| format!("({})", word_pattern(w))).collect();
        let words_re = Regex::new(&format!("(?i){}", alternation.join("|"))).map_err(|e| e.to_string())?;

        let emoji = f
            .emoji
            .strong
            .into_iter()
            .map(|e| (e, EmojiKind::Strong))
            .chain(f.emoji.medium.into_iter().map(|e| (e, EmojiKind::Medium)))
            .chain(f.emoji.weak.into_iter().map(|e| (e, EmojiKind::Weak)))
            .map(|(e, k)| (normalize_emoji(&e), e, k))
            .collect();

        Ok(Self {
            scoring: f.scoring,
            groups,
            domains,
            adult_tlds: f.adult_tlds.into_iter().map(|t| t.to_ascii_lowercase()).collect(),
            adult_tld_group,
            shorteners: f.shorteners.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
            escape_markers: f.escape_markers.into_iter().map(|m| m.to_ascii_lowercase()).collect(),
            own_domains: f.own_domains.into_iter().map(|d| d.to_ascii_lowercase()).collect(),
            own_site_name: f.own_site_name,
            words_re,
            words,
            emoji,
        })
    }

    /// `www.onlyfans.com` → `onlyfans.com`. Walks the host suffixes, so any subdomain matches
    /// but `notonlyfans.com` does not.
    pub fn match_host(&self, host: &str) -> Option<DomainHit> {
        let mut h = host.trim_end_matches('.');
        loop {
            if let Some(&group) = self.domains.get(h) {
                return Some(DomainHit { domain: h.to_string(), group });
            }
            h = &h[h.find('.')? + 1..];
        }
    }

    /// Any domain in .xxx/.porn/... Only used for hosts taken from real URLs.
    pub fn match_adult_tld(&self, host: &str) -> Option<DomainHit> {
        let labels: Vec<&str> = host.trim_end_matches('.').rsplitn(3, '.').collect();
        if labels.len() >= 2 && self.adult_tlds.contains(labels[0]) {
            return Some(DomainHit { domain: format!("{}.{}", labels[1], labels[0]), group: self.adult_tld_group });
        }
        None
    }

    pub fn match_url_host(&self, host: &str) -> Option<DomainHit> {
        self.match_host(host).or_else(|| self.match_adult_tld(host))
    }

    /// Our own domain or any of its subdomains (same suffix walk as `match_host`).
    pub fn is_own(&self, host: &str) -> bool {
        let mut h = host.trim_end_matches('.');
        loop {
            if self.own_domains.contains(h) {
                return true;
            }
            match h.split_once('.') {
                Some((_, rest)) => h = rest,
                None => return false,
            }
        }
    }

    pub fn is_shortener(&self, host: &str) -> bool {
        self.shorteners.contains(host.strip_prefix("www.").unwrap_or(host))
    }

    pub fn find_escape_marker(&self, text: &str) -> Option<&str> {
        let lower = text.to_ascii_lowercase();
        self.escape_markers.iter().find(|m| lower.contains(m.as_str())).map(|m| m.as_str())
    }

    /// Trigger words on word boundaries; repeated letters are tolerated (`seeexy` → `sexy`).
    pub fn match_words(&self, text: &str) -> Vec<(String, WordKind)> {
        let mut out = Vec::new();
        for caps in self.words_re.captures_iter(text) {
            let m = caps.get(0).unwrap();
            let before = text[..m.start()].chars().next_back();
            let after = text[m.end()..].chars().next();
            let boundary = |c: Option<char>| c.map_or(true, |c| !c.is_alphanumeric());
            if !boundary(before) || !boundary(after) {
                continue;
            }
            if let Some(i) = (1..caps.len()).find(|&i| caps.get(i).is_some()) {
                out.push(self.words[i - 1].clone());
            }
        }
        out
    }

    /// Returns matched emoji (original form) and whether two strong/medium ones stand side by side.
    pub fn match_emoji(&self, text: &str) -> (Vec<(String, EmojiKind)>, bool) {
        let text = normalize_emoji(text);
        let mut found = Vec::new();
        let mut positions = Vec::new();
        for (norm, orig, kind) in &self.emoji {
            let hits: Vec<usize> = text.match_indices(norm.as_str()).map(|(i, _)| i).collect();
            if hits.is_empty() {
                continue;
            }
            found.push((orig.clone(), *kind));
            if *kind != EmojiKind::Weak {
                positions.extend(hits);
            }
        }
        positions.sort_unstable();
        let combo = positions.windows(2).any(|w| w[1] - w[0] <= 16);
        (found, combo)
    }
}

/// Each run of n identical chars becomes "at least n" of them: `boobs` → `b+o{2,}b+s+`,
/// so `booobs` matches but `bobs` does not, and `xxx` still needs three x.
fn word_pattern(word: &str) -> String {
    let chars: Vec<char> = word.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let mut n = 1;
        while i + n < chars.len() && chars[i + n] == c {
            n += 1;
        }
        if c == ' ' {
            out.push_str(r"\s+");
        } else {
            out.push_str(&regex::escape(&c.to_string()));
            if n == 1 {
                out.push('+');
            } else {
                out.push_str(&format!("{{{n},}}"));
            }
        }
        i += n;
    }
    out
}

/// Same emoji arrives with or without U+FE0F and with skin tones — drop both before comparing.
fn normalize_emoji(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\u{FE0F}' && !('\u{1F3FB}'..='\u{1F3FF}').contains(&c))
        .collect()
}
