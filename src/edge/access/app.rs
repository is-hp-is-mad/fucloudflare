//! Access applications: which hosts and paths of a zone need a sign-in, and
//! who may pass once signed in.
//!
//! An [`AccessApp`] covers one host of its zone (or every name below one,
//! `*.sub.example.com`) and a set of path prefixes (none: the whole host).
//! A request is matched against the enabled apps of the zone that serves its
//! host; the most specific one decides: an exact host beats a wildcard (and
//! a longer wildcard a shorter one), then the longest path prefix wins. Two
//! enabled apps that would tie are refused when saved.
//!
//! Paths are compared after [`normalize`] (escapes of unreserved characters
//! decoded, `//` merged, `.` and `..` resolved, case kept), and once more
//! after [`loose`] (every escape decoded, `\` read as `/`, `;params` cut),
//! the way some origins read them. When the two readings pick different
//! apps, the stricter decision is taken, so no spelling of a protected path
//! reaches the origin unprotected (see [`pick`]).

use crate::items::{in_zone, Item, Meta};
use crate::store::{Data, StoreError, Zone};
use crate::sync::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// At most so many apps per zone.
pub const MAX_APPS_PER_ZONE: usize = 50;
/// At most so many paths per app.
pub const MAX_PATHS: usize = 32;
/// The longest path.
pub const MAX_PATH_LEN: usize = 256;
/// At most so many entries in each list of a rule.
pub const MAX_RULE_ENTRIES: usize = 200;
/// The shortest and longest session.
pub const MIN_SESSION_SECS: u64 = 60;
pub const MAX_SESSION_SECS: u64 = 30 * 24 * 3600;
/// The session when an app names none.
pub const DEFAULT_SESSION: &str = "24h";
/// The claim the groups are read from when an app names none.
pub const DEFAULT_GROUPS_CLAIM: &str = "groups";

/// Sign-in required, and the policy must pass.
pub const ALLOW: &str = "allow";
/// Public: no sign-in (a hole in a wider app, such as `/healthz`).
pub const BYPASS: &str = "bypass";
/// Nobody passes, signed in or not.
pub const DENY: &str = "deny";

fn yes() -> bool {
    true
}

fn allow() -> String {
    ALLOW.into()
}

fn default_session() -> String {
    DEFAULT_SESSION.into()
}

fn default_claim() -> String {
    DEFAULT_GROUPS_CLAIM.into()
}

/// Who a rule names. A rule matches a visitor when any of its parts does.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rules {
    /// Anybody who signed in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub everyone: bool,
    /// E-mail addresses (compared without regard to case).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    /// Domains of e-mail addresses: `example.com` names `a@example.com`,
    /// not `a@sub.example.com`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_domains: Vec<String>,
    /// Values of the app's groups claim (`groups_claim`), compared exactly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// What else came with the rule: refused when saved (a misspelt
    /// `email` must not silently leave an exclusion out), never stored.
    #[serde(flatten, default, skip_serializing)]
    pub unknown: BTreeMap<String, Value>,
}

impl Rules {
    fn is_empty(&self) -> bool {
        !self.everyone && self.emails.is_empty() && self.email_domains.is_empty() && self.groups.is_empty()
    }

    /// Does this rule name the visitor?
    pub fn matches(&self, who: &Identity) -> bool {
        if self.everyone {
            return true;
        }
        if !who.email.is_empty() {
            let email = who.email.to_ascii_lowercase();
            if self.emails.iter().any(|e| *e == email) {
                return true;
            }
            if let Some((_, domain)) = email.rsplit_once('@') {
                if self.email_domains.iter().any(|d| d == domain) {
                    return true;
                }
            }
        }
        self.groups.iter().any(|g| who.groups.iter().any(|h| h == g))
    }

    fn validate(&mut self, what: &str) -> Result<(), StoreError> {
        if let Some(key) = self.unknown.keys().next() {
            return invalid(format!("{what}: unknown field '{key}' (a rule has everyone, emails, email_domains and groups)"));
        }
        let too_many = |n: usize| n > MAX_RULE_ENTRIES;
        if too_many(self.emails.len()) || too_many(self.email_domains.len()) || too_many(self.groups.len()) {
            return invalid(format!("{what}: at most {MAX_RULE_ENTRIES} entries in each list"));
        }
        let mut emails = Vec::new();
        for e in &self.emails {
            let e = e.trim().to_ascii_lowercase();
            let ok = e.len() <= 254
                && e.split_once('@').is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty() && !domain.contains('@'))
                && !e.chars().any(|c| c.is_whitespace() || c.is_control());
            if !ok {
                return invalid(format!("{what}.emails: '{e}' is not an e-mail address"));
            }
            if !emails.contains(&e) {
                emails.push(e);
            }
        }
        self.emails = emails;
        let mut domains = Vec::new();
        for d in &self.email_domains {
            let raw = d.trim().trim_start_matches('@');
            let d = crate::dns::wire::normalize_name(raw).map_err(|e| StoreError::Invalid(format!("{what}.email_domains: {e}")))?;
            if d.contains('*') {
                return invalid(format!("{what}.email_domains: '{d}' must be a domain, not a pattern"));
            }
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
        self.email_domains = domains;
        let mut groups = Vec::new();
        for g in &self.groups {
            let g = g.trim().to_string();
            if g.is_empty() || g.chars().count() > 128 || g.chars().any(char::is_control) {
                return invalid(format!("{what}.groups: each group is 1 to 128 characters on one line"));
            }
            if !groups.contains(&g) {
                groups.push(g);
            }
        }
        self.groups = groups;
        Ok(())
    }
}

/// One host (or every name below one) and paths of a zone behind a sign-in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessApp {
    #[serde(flatten)]
    pub meta: Meta,
    #[serde(default)]
    pub name: String,
    /// A host of the zone (`app.example.com`), or `*.` and a name of the zone
    /// for every name below it (not the name itself).
    #[serde(default)]
    pub domain: String,
    /// Path prefixes, segment by segment: `/admin` covers `/admin` and
    /// `/admin/x`, not `/administrator`. Empty: the whole host.
    #[serde(default)]
    pub paths: Vec<String>,
    /// [`ALLOW`], [`BYPASS`] or [`DENY`].
    #[serde(default = "allow")]
    pub decision: String,
    /// Who passes (an `allow` app needs at least one rule part).
    #[serde(default)]
    pub include: Rules,
    /// Who never passes, even when included.
    #[serde(default)]
    pub exclude: Rules,
    /// The claim of the identity provider whose values `groups` rules name
    /// (`groups`, `roles`, or `role` for the fleet's own provider).
    #[serde(default = "default_claim")]
    pub groups_claim: String,
    /// How long a sign-in lasts: `30m`, `24h`, `720h` (at most 30 days).
    #[serde(default = "default_session")]
    pub session_duration: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Fields this version does not know: refused when saved, never stored.
    #[serde(flatten, default, skip_serializing)]
    pub unknown: BTreeMap<String, Value>,
}

/// What an identity provider told about a visitor, as far as Access keeps it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub sub: String,
    /// Lowercase; empty when the provider gave none or said it is not verified.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

fn invalid<T>(m: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(m.into()))
}

/// Seconds of a session duration such as `90m`, `24h` or `1h30m`.
pub fn parse_duration(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    let (mut total, mut digits) = (0u64, String::new());
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            _ => return None,
        };
        let n: u64 = digits.parse().ok()?;
        total = total.checked_add(n.checked_mul(unit)?)?;
        digits.clear();
    }
    digits.is_empty().then_some(total)
}

impl AccessApp {
    /// The session length in seconds (the default for anything unreadable,
    /// which validation never lets in).
    pub fn session_secs(&self) -> u64 {
        parse_duration(&self.session_duration).unwrap_or(24 * 3600).clamp(MIN_SESSION_SECS, MAX_SESSION_SECS)
    }

    /// Is the visitor let through by this app's policy?
    pub fn admits(&self, who: &Identity) -> bool {
        self.decision == ALLOW && !who.sub.is_empty() && self.include.matches(who) && !self.exclude.matches(who)
    }

    /// How well this app's domain names `host`: exact names rank above
    /// wildcards, longer wildcards above shorter ones; `None`: not at all.
    pub fn host_rank(&self, host: &str) -> Option<(u8, usize)> {
        match self.domain.strip_prefix("*.") {
            Some(base) => host.strip_suffix(base).filter(|rest| rest.len() > 1 && rest.ends_with('.')).map(|_| (1, base.len())),
            None => (self.domain == host).then_some((2, 0)),
        }
    }

    /// How well this app's paths cover a normalized path: 0 for the whole
    /// host, else one more than the length of the longest covering prefix.
    /// With `fold`, paths are compared without regard to case (`path` is
    /// then lowercase already), as some origins read them.
    fn rank_of(&self, path: &str, fold: bool) -> Option<usize> {
        if self.paths.is_empty() {
            return Some(0);
        }
        self.paths
            .iter()
            .filter(|p| if fold { covers(&p.to_lowercase(), path) } else { covers(p, path) })
            // a `*` names nothing: `/u/ann` is more specific than `/u/*`
            .map(|p| p.len() - p.matches('*').count() + 1)
            .max()
    }

    /// The groups the rules of this app name, for a cookie that cannot hold
    /// all of a visitor's groups.
    pub fn named_groups(&self) -> Vec<&str> {
        self.include.groups.iter().chain(&self.exclude.groups).map(String::as_str).collect()
    }
}

/// Does `prefix` (as stored) cover `path` (normalized)? A segment of the
/// prefix that is `*` stands for any one segment (`/u/*/settings` covers
/// `/u/ann/settings` and what is below it, not `/u/settings`).
pub fn covers(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if !prefix.split('/').any(|seg| seg == "*") {
        return path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    }
    let mut have = path.split('/');
    prefix.split('/').all(|want| match have.next() {
        Some(seg) if want == "*" => !seg.is_empty(),
        Some(seg) => seg == want,
        None => false,
    })
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Merge runs of `/` and resolve `.` and `..` segments (a `..` at the top
/// stays at the top), keeping a trailing slash.
fn resolve(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').collect();
    let last = segments.len().saturating_sub(1);
    let mut trailing = false;
    for (i, seg) in segments.into_iter().enumerate() {
        match seg {
            "" | "." => trailing = i == last && i > 0,
            ".." => {
                out.pop();
                trailing = i == last;
            }
            s => {
                out.push(s);
                trailing = false;
            }
        }
    }
    let mut joined = format!("/{}", out.join("/"));
    if trailing && joined != "/" {
        joined.push('/');
    }
    joined
}

/// A request path as Access compares it: escapes of unreserved characters
/// decoded (`%61` is `a`, `%2e` is `.`), other escapes kept with uppercase
/// hex, `//` merged, `.` and `..` resolved. Case is kept: `/Admin` is not
/// `/admin`.
pub fn normalize(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let b = h * 16 + l;
                if unreserved(b) {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
                i += 3;
                continue;
            }
        }
        // anything else as it came (a request path is ASCII; anything else stays as it is)
        let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&raw[i..i + ch_len]);
        i += ch_len;
    }
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    resolve(&out)
}

/// A request path the loosest way an origin may read it: every escape
/// decoded, `\` taken for `/`, `;params` cut off each segment, then as
/// [`normalize`] leaves it. [`pick`] also compares this reading without
/// regard to case, since some origins (IIS, a Windows or macOS file system)
/// serve `/Admin` as `/admin`.
pub fn loose(raw: &str) -> String {
    let decoded = percent_encoding::percent_decode_str(raw).decode_utf8_lossy().replace('\\', "/");
    let cut: Vec<&str> = decoded.split('/').map(|seg| seg.split(';').next().unwrap_or("")).collect();
    resolve(&format!("/{}", cut.join("/")))
}

/// The stored form of a path an app covers, or why it cannot be one.
pub fn check_path(p: &str) -> Result<String, String> {
    let bad = |c: char| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '\\');
    if !p.starts_with('/') || p.len() > MAX_PATH_LEN || p.chars().any(bad) {
        return Err(format!("paths: each starts with /, has at most {MAX_PATH_LEN} characters and no spaces, ?, # or \\"));
    }
    // `/admin/*`, as Cloudflare writes everything below a path, is `/admin`
    // (which covers `/admin` itself too: the stricter reading)
    let p = p.strip_suffix("/*").map(|q| if q.is_empty() { "/" } else { q }).unwrap_or(p);
    if p.split('/').any(|seg| seg.contains('*') && seg != "*") {
        return Err(format!("paths: '{p}': * stands for one whole segment (/u/*/settings) or, at the end, for everything below (/admin/*)"));
    }
    let n = normalize(p);
    let trimmed = n.trim_end_matches('/');
    Ok(if trimmed.is_empty() { "/".into() } else { trimmed.to_string() })
}

impl Item for AccessApp {
    fn vec(d: &Data) -> &Vec<Self> {
        &d.access_apps
    }
    fn vec_mut(d: &mut Data) -> &mut Vec<Self> {
        &mut d.access_apps
    }
    fn tombstones(d: &Data) -> &BTreeMap<String, SyncMeta> {
        &d.tombstones.access_apps
    }
    fn tombstones_mut(d: &mut Data) -> &mut BTreeMap<String, SyncMeta> {
        &mut d.tombstones.access_apps
    }
    fn meta(&self) -> &Meta {
        &self.meta
    }
    fn meta_mut(&mut self) -> &mut Meta {
        &mut self.meta
    }
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        let id = self.meta.id.clone();
        // the keys of the item itself (as serde may leave them in the catch-all) are no strangers
        if let Some(key) = self.unknown.keys().find(|k| !matches!(k.as_str(), "id" | "zone_id" | "created_on" | "modified_on" | "sync")) {
            return invalid(format!("unknown field '{key}'"));
        }
        self.unknown.clear();
        if zone.kind == "cert" {
            return invalid("a certificate-only zone is not proxied: it cannot have Access applications");
        }
        if !d.access_apps.iter().any(|a| a.meta.id == id) && d.access_apps.iter().filter(|a| a.meta.zone_id == zone.id).count() >= MAX_APPS_PER_ZONE {
            return invalid(format!("a zone has at most {MAX_APPS_PER_ZONE} Access applications"));
        }
        self.name = self.name.trim().to_string();
        if self.name.is_empty() || self.name.chars().count() > 64 || self.name.chars().any(char::is_control) {
            return invalid("an Access application needs a name (at most 64 characters)");
        }

        // `chat.example.com/admin/*` (a host and a path, as Cloudflare writes
        // an application's domain) is the host with that path added
        let written = self.domain.trim();
        let written = written.strip_prefix("https://").or_else(|| written.strip_prefix("http://")).unwrap_or(written);
        if let Some((host, path)) = written.split_once('/') {
            let path = format!("/{path}");
            if path != "/" && path != "/*" && !self.paths.iter().any(|p| p.trim() == path) {
                self.paths.push(path);
            }
            self.domain = host.to_string();
        } else {
            self.domain = written.to_string();
        }
        // the domain: a host of the zone, or a wildcard below one of its names
        let raw = self.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let (wild, base) = match raw.strip_prefix("*.") {
            Some(rest) => (true, rest.to_string()),
            None => (false, raw.clone()),
        };
        let base = crate::dns::wire::normalize_name(&base).map_err(|e| StoreError::Invalid(format!("domain: {e}")))?;
        if base.contains('*') {
            return invalid("domain: a host name, or *. and a name for every name below it");
        }
        if !in_zone(zone, &base) {
            return invalid(format!("domain '{raw}' is not part of zone {}", zone.name));
        }
        if let Some(inner) = d.zones.iter().find(|z| z.id != zone.id && z.kind != "cert" && z.name.len() > zone.name.len() && in_zone(z, &base)) {
            return invalid(format!("domain '{raw}' is served by zone {}, not by {}", inner.name, zone.name));
        }
        self.domain = if wild { format!("*.{base}") } else { base };

        if self.paths.len() > MAX_PATHS {
            return invalid(format!("paths: at most {MAX_PATHS}"));
        }
        let mut paths: Vec<String> = Vec::new();
        for p in &self.paths {
            let p = check_path(p.trim()).map_err(StoreError::Invalid)?;
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
        // the root covers the whole host, as no path at all does
        if paths.iter().any(|p| p == "/") {
            paths.clear();
        }
        paths.sort();
        self.paths = paths;

        self.decision = self.decision.trim().to_ascii_lowercase();
        if ![ALLOW, BYPASS, DENY].contains(&self.decision.as_str()) {
            return invalid("decision must be one of: allow, bypass, deny");
        }
        self.include.validate("include")?;
        self.exclude.validate("exclude")?;
        if self.decision == ALLOW && self.include.is_empty() {
            return invalid("an allow application needs an include rule (everyone, emails, email_domains or groups)");
        }
        self.groups_claim = self.groups_claim.trim().to_string();
        if self.groups_claim.is_empty() {
            self.groups_claim = DEFAULT_GROUPS_CLAIM.into();
        }
        if self.groups_claim.len() > 64 || !self.groups_claim.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')) {
            return invalid("groups_claim: 1 to 64 of a-z A-Z 0-9 _ - . :");
        }
        self.session_duration = self.session_duration.trim().to_ascii_lowercase();
        if self.session_duration.is_empty() {
            self.session_duration = DEFAULT_SESSION.into();
        }
        match parse_duration(&self.session_duration) {
            Some(s) if (MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&s) => {}
            _ => return invalid("session_duration: like 30m, 24h or 720h, from 1m to 720h (30 days)"),
        }

        // two enabled apps of the zone may not decide the same request
        if self.enabled {
            let clash = d.access_apps.iter().filter(|a| a.enabled && a.meta.id != id && a.meta.zone_id == zone.id && a.domain == self.domain).find(|a| {
                (a.paths.is_empty() && self.paths.is_empty()) || a.paths.iter().any(|p| self.paths.contains(p))
            });
            if let Some(other) = clash {
                return invalid(format!("Access application '{}' already covers the same host and path: change or disable one of them", other.name));
            }
        }
        Ok(())
    }
}

/// What the most specific app says about a request.
#[derive(Debug, Clone)]
pub enum Pick<'a> {
    /// No app covers it.
    None,
    App(&'a AccessApp),
    /// The two readings of the path fall to two different `allow` apps:
    /// no single sign-in can be right, so the request is refused.
    Ambiguous,
}

/// The most specific of `apps` for one normalized path.
fn best<'a>(apps: &'a [std::sync::Arc<AccessApp>], host: &str, path: &str, fold: bool) -> Option<&'a AccessApp> {
    apps.iter()
        .filter(|a| a.enabled)
        .filter_map(|a| Some(((a.host_rank(host)?, a.rank_of(path, fold)?), a)))
        // most specific first; between equals (a race between nodes, or two
        // patterns such as `/a/*/c` and `/*/b/c`) the stricter, then the smaller id
        .max_by(|(ra, a), (rb, b)| ra.cmp(rb).then_with(|| severity(Some(a)).cmp(&severity(Some(b)))).then_with(|| b.meta.id.cmp(&a.meta.id)))
        .map(|(_, a)| &**a)
}

fn severity(a: Option<&AccessApp>) -> u8 {
    match a.map(|a| a.decision.as_str()) {
        Some(DENY) => 3,
        Some(ALLOW) => 2,
        Some(BYPASS) => 1,
        _ => 0,
    }
}

/// The app that decides a request for `host` (lowercase) and `raw_path`
/// (as the request line has it). See the module notes on the two readings.
pub fn pick<'a>(apps: &'a [std::sync::Arc<AccessApp>], host: &str, raw_path: &str) -> Pick<'a> {
    if apps.is_empty() {
        return Pick::None;
    }
    let strict = best(apps, host, &normalize(raw_path), false);
    let other = best(apps, host, &loose(raw_path).to_lowercase(), true);
    let chosen = match (strict, other) {
        (a, b) if a.map(|x| &x.meta.id) == b.map(|x| &x.meta.id) => a,
        (a, b) if severity(a) != severity(b) => {
            if severity(a) > severity(b) {
                a
            } else {
                b
            }
        }
        (Some(a), Some(_)) if a.decision == ALLOW => return Pick::Ambiguous,
        (a, _) => a,
    };
    chosen.map_or(Pick::None, Pick::App)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn app(id: &str, domain: &str, paths: &[&str], decision: &str) -> Arc<AccessApp> {
        Arc::new(AccessApp {
            meta: Meta { id: id.into(), zone_id: "z".into(), ..Default::default() },
            name: id.into(),
            domain: domain.into(),
            paths: paths.iter().map(|p| check_path(p).unwrap()).collect(),
            decision: decision.into(),
            include: Rules { everyone: true, ..Default::default() },
            exclude: Rules::default(),
            groups_claim: DEFAULT_GROUPS_CLAIM.into(),
            session_duration: DEFAULT_SESSION.into(),
            enabled: true,
            unknown: BTreeMap::new(),
        })
    }

    fn picked<'a>(apps: &'a [Arc<AccessApp>], host: &str, path: &str) -> Option<&'a str> {
        match pick(apps, host, path) {
            Pick::App(a) => Some(&a.meta.id),
            Pick::None => None,
            Pick::Ambiguous => Some("?"),
        }
    }

    #[test]
    fn paths_are_normalized_the_way_origins_read_them() {
        assert_eq!(normalize("/admin"), "/admin");
        assert_eq!(normalize("//admin"), "/admin");
        assert_eq!(normalize("/x/../admin"), "/admin");
        assert_eq!(normalize("/admin/../admin"), "/admin");
        assert_eq!(normalize("/%2e%2e/admin"), "/admin");
        assert_eq!(normalize("/public/%2E%2E/admin/"), "/admin/");
        assert_eq!(normalize("/%61dmin"), "/admin");
        assert_eq!(normalize("/a%2fb"), "/a%2Fb", "a reserved escape stays, with uppercase hex");
        assert_eq!(normalize("/./a/./b/."), "/a/b/");
        assert_eq!(normalize("/../../etc"), "/etc");
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("/%zz"), "/%zz");
        assert_eq!(normalize("/a%"), "/a%");
        assert_eq!(normalize("/Admin"), "/Admin", "case is kept");
        assert_eq!(loose("/public/..%2Fadmin"), "/admin");
        assert_eq!(loose("/admin;jsessionid=1/x"), "/admin/x");
        assert_eq!(loose("/a\\..\\admin"), "/admin");
    }

    #[test]
    fn a_prefix_covers_whole_segments_only() {
        let apps = [app("a", "app.example.com", &["/admin"], ALLOW)];
        let p = |path| picked(&apps, "app.example.com", path);
        assert_eq!(p("/admin"), Some("a"));
        assert_eq!(p("/admin/"), Some("a"));
        assert_eq!(p("/admin/x"), Some("a"));
        assert_eq!(p("/administrator"), None);
        assert_eq!(p("/Admin"), Some("a"), "an origin that ignores case serves /Admin as /admin");
        assert_eq!(p("/ADMIN/x"), Some("a"));
        assert_eq!(p("/%41dmin"), Some("a"));
        assert_eq!(p("/Administrator"), None);
        assert_eq!(p("/%2e%2e/admin"), Some("a"));
        assert_eq!(p("//admin"), Some("a"));
        assert_eq!(p("/admin/../admin"), Some("a"));
        assert_eq!(p("/x/..%2Fadmin"), Some("a"), "the loose reading counts too");
        assert_eq!(p("/admin;x=1"), Some("a"));
        assert_eq!(p("/admin%2Fx"), Some("a"));
        assert_eq!(p("/public"), None);
        assert_eq!(picked(&apps, "other.example.com", "/admin"), None);
    }

    #[test]
    fn a_star_stands_for_one_segment_or_everything_below() {
        assert_eq!(check_path("/admin/*").as_deref(), Ok("/admin"));
        assert_eq!(check_path("/*").as_deref(), Ok("/"));
        assert_eq!(check_path("/u/*/settings/*").as_deref(), Ok("/u/*/settings"));
        assert!(check_path("/admin*").is_err(), "a star inside a segment would cover /administrator too: refused, not narrowed");
        assert!(check_path("/a/b*c").is_err());
        let apps = [app("settings", "app.example.com", &["/u/*/settings"], ALLOW), app("ann", "app.example.com", &["/u/ann/settings"], BYPASS)];
        let p = |path| picked(&apps, "app.example.com", path);
        assert_eq!(p("/u/bob/settings"), Some("settings"));
        assert_eq!(p("/u/bob/settings/keys"), Some("settings"));
        assert_eq!(p("/U/Bob/Settings"), Some("settings"), "the case-blind reading asks too");
        assert_eq!(p("/u/ann/settings"), Some("ann"), "a written segment beats a star");
        assert_eq!(p("/u/settings"), None, "a star is one whole segment");
        assert_eq!(p("/u//settings"), None);
        assert_eq!(p("/u/bob/settingsx"), None);
        assert_eq!(p("/u/bob/x/../settings"), Some("settings"));
        // two patterns as specific as each other: the stricter decides
        let apps = [app("open", "app.example.com", &["/a/*/c"], BYPASS), app("shut", "app.example.com", &["/*/b/c"], DENY)];
        assert_eq!(picked(&apps, "app.example.com", "/a/b/c"), Some("shut"));
    }

    #[test]
    fn reading_paths_without_case_only_ever_asks_more() {
        let apps = [app("whole", "app.example.com", &[], ALLOW), app("health", "app.example.com", &["/healthz"], BYPASS)];
        let p = |path| picked(&apps, "app.example.com", path);
        assert_eq!(p("/healthz"), Some("health"));
        assert_eq!(p("/HEALTHZ"), Some("whole"), "a bypass is taken only as written");
        let apps = [app("open", "app.example.com", &["/Public"], BYPASS), app("vault", "app.example.com", &["/public/vault"], DENY)];
        assert_eq!(picked(&apps, "app.example.com", "/Public/Vault"), Some("vault"));
    }

    #[test]
    fn the_most_specific_app_decides() {
        let apps = [
            app("whole", "app.example.com", &[], ALLOW),
            app("health", "app.example.com", &["/healthz"], BYPASS),
            app("vault", "app.example.com", &["/vault"], DENY),
            app("wild", "*.example.com", &["/api"], DENY),
            app("deeper", "*.dev.example.com", &[], BYPASS),
        ];
        let p = |host, path| picked(&apps, host, path);
        assert_eq!(p("app.example.com", "/"), Some("whole"));
        assert_eq!(p("app.example.com", "/healthz"), Some("health"));
        assert_eq!(p("app.example.com", "/vault/x"), Some("vault"));
        assert_eq!(p("app.example.com", "/api"), Some("whole"), "an exact host beats a wildcard");
        assert_eq!(p("x.example.com", "/api/1"), Some("wild"));
        assert_eq!(p("example.com", "/api"), None, "a wildcard does not cover its base name");
        assert_eq!(p("x.dev.example.com", "/api"), Some("deeper"), "a longer wildcard beats a shorter one");
        // a hole cannot be widened by a spelling that another reading takes out of it
        assert_eq!(p("app.example.com", "/healthz/..%2Fvault"), Some("vault"));
    }

    #[test]
    fn two_readings_that_name_two_sign_ins_are_refused() {
        let apps = [app("a", "app.example.com", &["/a"], ALLOW), app("b", "app.example.com", &["/b"], ALLOW)];
        assert_eq!(picked(&apps, "app.example.com", "/a/..%2Fb"), Some("?"));
        assert_eq!(picked(&apps, "app.example.com", "/a/x"), Some("a"));
    }

    #[test]
    fn exclusions_win_over_inclusions() {
        let mut a = (*app("a", "app.example.com", &[], ALLOW)).clone();
        a.include = Rules { email_domains: vec!["example.com".into()], groups: vec!["ops".into()], ..Default::default() };
        a.exclude = Rules { emails: vec!["mallory@example.com".into()], ..Default::default() };
        let who = |email: &str, groups: &[&str]| Identity { sub: "u".into(), email: email.into(), groups: groups.iter().map(|g| g.to_string()).collect(), ..Default::default() };
        assert!(a.admits(&who("alice@example.com", &[])));
        assert!(a.admits(&who("ALICE@Example.com", &[])));
        assert!(!a.admits(&who("mallory@example.com", &["ops"])));
        assert!(!a.admits(&who("bob@sub.example.com", &[])));
        assert!(a.admits(&who("", &["ops"])));
        assert!(!a.admits(&who("", &["Ops"])));
        assert!(!a.admits(&Identity::default()), "nobody without a subject");
        a.decision = DENY.into();
        assert!(!a.admits(&who("alice@example.com", &[])));
    }

    #[test]
    fn durations_read_like_cloudflares() {
        assert_eq!(parse_duration("24h"), Some(86400));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("90s"), Some(90));
        assert_eq!(parse_duration("720h"), Some(MAX_SESSION_SECS));
        assert_eq!(parse_duration("24"), None);
        assert_eq!(parse_duration("1d"), None);
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("99999999999999999h"), None);
    }
}
