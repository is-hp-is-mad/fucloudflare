//! The human check for any page, in the manner of Cloudflare Turnstile: a
//! site puts a box into its own forms, the box runs the edge's challenge
//! (the same detection and proof of work as [`super::challenge`]), and the
//! site's backend asks the edge whether what came back with the form is real.
//!
//! 1. A [`ChallengeWidget`] (a global object: its id is the public sitekey)
//!    names the host names it may be used on and has a secret that only its
//!    backend knows. The secret is shown once; the store keeps its SHA-256.
//! 2. `/cdn-cgi/challenge-platform/widget.js` renders into every element with
//!    a `data-sitekey`. It fetches a puzzle from
//!    `/cdn-cgi/challenge-platform/widget/ticket` on the page's own host,
//!    which is only handed out for a proxied host that is one of the widget's
//!    domains, and answers it at `/cdn-cgi/challenge-platform/widget/verify`.
//!    A browser that passes gets a token, which the script writes into a
//!    hidden `fcf-challenge-response` field inside the container (so inside
//!    the form around it).
//! 3. The backend posts `secret` and `response` (and optionally `remoteip`)
//!    to `/cdn-cgi/challenge-platform/siteverify` and gets Turnstile's answer
//!    shape. A token is signed with the fleet's key, under a prefix of its
//!    own, lives five minutes, is bound to the sitekey, the host name and the
//!    visitor's address, and is accepted once per node.
//!
//! Nothing here hands out the zone's clearance cookie, and nothing the zone's
//! challenge signs is accepted here: every value this module signs starts
//! with a prefix that no other signer in the code base uses.

use super::challenge::{self, Level, Next, Outcome};
use super::check::{self, Kind, Step};
use super::waf::Waf;
use super::{full, Body, Edge};
use crate::store::{Store, StoreError};
use crate::sync::SyncMeta;
use base64::Engine;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

/// The script a site loads.
pub const SCRIPT_PATH: &str = "/cdn-cgi/challenge-platform/widget.js";
/// Where the script gets its puzzle (on the page's own host).
pub const TICKET_PATH: &str = "/cdn-cgi/challenge-platform/widget/ticket";
/// Where the script sends its answer (on the page's own host).
pub const ANSWER_PATH: &str = "/cdn-cgi/challenge-platform/widget/verify";
/// Where a widget ticket's own script comes from: `…/s/<sealed>` (see super::poly).
pub const STAGE_BASE: &str = "/cdn-cgi/challenge-platform/widget/s";
/// Where a widget ticket's script answers: `…/v/<tag>/<sealed>` or `…/v/<sealed>/<tag>`.
pub const ANSWER_BASE: &str = "/cdn-cgi/challenge-platform/widget/v";
/// Where a site's backend checks a token. (The form field the script fills
/// in, `fcf-challenge-response`, is named in the script alone.)
pub const SITEVERIFY_PATH: &str = "/cdn-cgi/challenge-platform/siteverify";

/// How long a token may be checked (Turnstile's five minutes).
pub const TOKEN_SECS: u64 = 300;
/// How long a puzzle may be answered.
const TICKET_SECS: u64 = 1200;
/// How far ahead of this node's clock another node's stamp may be.
const SKEW_SECS: u64 = 5;
/// Widgets in the whole account (each is looked through on every siteverify).
pub const MAX_WIDGETS: usize = 50;
/// Host names per widget.
pub const MAX_DOMAINS: usize = 10;
/// Characters in a widget's name (Cloudflare's limit).
const MAX_NAME: usize = 254;
/// A browser's answer is small; anything larger is not ours.
const MAX_ANSWER: usize = 32 * 1024;
/// A siteverify request is three short fields.
const MAX_SITEVERIFY: usize = 16 * 1024;
/// Longer than any secret this module makes.
const MAX_SECRET: usize = 128;
/// Longer than any token this module makes (Turnstile's limit).
const MAX_RESPONSE: usize = 2048;
/// Tokens (and puzzles) remembered per node to refuse a second use. When it
/// is full of ones that have not expired, answers are refused rather than an
/// entry forgotten: a forgotten entry could be used again.
const REPLAY_CAP: usize = 100_000;

/// What a secret starts with (tells it apart from other credentials).
const SECRET_PREFIX: &str = "fcfws_";
/// Domain separation for [`Waf::mac`]: a token's MAC covers this and its
/// payload. Other signers use `challenge|` (the zone's puzzle) or a zone id
/// (the clearance cookie), so neither can ever produce or accept one of these.
const TOKEN_MAC: &str = "fcf-challenge-widget-token|";
/// The same for the widget's puzzle.
const TICKET_MAC: &str = "fcf-challenge-widget-ticket|";
/// The visible start of a token: no other signed value of the edge has it,
/// and it is neither a number (a clearance cookie starts with its expiry)
/// nor valid base64 (the zone's puzzle starts with its payload).
const TOKEN_TAG: &str = "fcfw1";
const TICKET_TAG: &str = "fcfwt1";

/// What the page runs: what the challenge page and the injected script share, then the widget's own part.
fn script_text() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| challenge::host_script(include_str!("challenge-widget.js")))
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

fn managed() -> String {
    "managed".to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(text: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text.as_bytes())
}

fn unb64(text: &str) -> Option<String> {
    String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).ok()?).ok()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A random value nobody can guess, for what must be told apart once.
fn nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// How a secret is kept: SHA-256, hex. The secret is 256 random bits, so a
/// plain digest cannot be searched backwards, and checking needs no more.
fn digest(secret: &str) -> String {
    crate::release::sha256_hex(secret.as_bytes())
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Is this the shape of a sitekey (the store's ids: 32 lowercase hex digits)?
pub fn is_sitekey(text: &str) -> bool {
    is_hex(text, 32)
}

/// A new secret and the digest to keep, or `None` if the system has no randomness.
pub fn new_secret() -> Option<(String, String)> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    let secret = format!("{SECRET_PREFIX}{}", hex(&bytes));
    let kept = digest(&secret);
    Some((secret, kept))
}

// ------------------------------------------------------------ widgets ----

/// A site's human check. A global object, replicated with the configuration;
/// its `id` is the sitekey that goes into the site's pages.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChallengeWidget {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Exact host names (lowercase) whose pages may use the widget and whose
    /// tokens its backend accepts.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Cloudflare's widget mode; only `managed` (a click when in doubt) is done here.
    #[serde(default = "managed")]
    pub mode: String,
    /// How hard the check is: `auto` (the zone's security level, at least
    /// medium), `high` (at least high), `max` (as under attack: the most
    /// work, the longest probe, the least doubt forgiven). See [`widget_level`].
    #[serde(default = "auto", skip_serializing_if = "is_auto")]
    pub difficulty: String,
    /// SHA-256 of the secret. Never shown, never logged.
    #[serde(default)]
    pub secret_sha256: String,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl ChallengeWidget {
    /// The widget as the API shows it: no secret (not even its digest), no
    /// replication data. The id is also given as Cloudflare's `sitekey`.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "sitekey": self.id,
            "name": self.name,
            "domains": self.domains,
            "mode": self.mode,
            "difficulty": if self.difficulty.is_empty() { "auto" } else { self.difficulty.as_str() },
            "created_on": self.created_on,
            "modified_on": self.modified_on,
        })
    }

    /// [`ChallengeWidget::public`] with the secret: only the answer to a
    /// creation or a rotation, the one time the secret exists outside the
    /// backend that keeps it.
    pub fn with_secret(&self, secret: &str) -> Value {
        let mut v = self.public();
        v["secret"] = json!(secret);
        v
    }

    /// May pages of `host` use this widget (and its backend accept their tokens)?
    pub fn allows(&self, host: &str) -> bool {
        self.domains.iter().any(|d| d == host)
    }

    /// The widget to save: `old` (or a new one) with the fields of `body`.
    /// `secret_sha256` is the digest of a new secret: required for a new
    /// widget, given on a rotation, otherwise the old one stays. Fields the
    /// server sets cannot be set, and Cloudflare's options other than their
    /// defaults are refused rather than left out, since they would not do here
    /// what a client expects. `count`: how many widgets there are now.
    pub fn build(old: Option<&ChallengeWidget>, body: Value, secret_sha256: Option<String>, count: usize) -> Result<ChallengeWidget, StoreError> {
        let Value::Object(body) = body else { return invalid("request body must be a JSON object") };
        let mut w = match old {
            Some(old) => old.clone(),
            None if count >= MAX_WIDGETS => return invalid(format!("at most {MAX_WIDGETS} widgets")),
            None => ChallengeWidget { mode: managed(), difficulty: auto(), ..Default::default() },
        };
        let text = |key: &str, v: &Value| v.as_str().map(str::to_string).ok_or_else(|| StoreError::Invalid(format!("{key} must be a string")));
        for (key, value) in body {
            match key.as_str() {
                "name" => w.name = text("name", &value)?.trim().to_string(),
                "domains" => w.domains = domains(&value)?,
                "mode" => w.mode = text("mode", &value)?.trim().to_string(),
                "difficulty" => w.difficulty = text("difficulty", &value)?.trim().to_ascii_lowercase(),
                // the server's own fields, sent back as they were shown
                "id" | "sitekey" => match old {
                    Some(old) if value.as_str() == Some(old.id.as_str()) => {}
                    Some(_) => return invalid(format!("{key} cannot be changed")),
                    None => return invalid(format!("{key} is made by the server")),
                },
                "created_on" | "modified_on" => {}
                "secret" | "secret_sha256" => return invalid("the secret is made by the server: rotate it with POST …/rotate_secret"),
                // Cloudflare's options: their defaults are what this edge does
                "bot_fight_mode" | "offlabel" | "ephemeral_id" if value == json!(false) => {}
                "clearance_level" if value == json!("no_clearance") => {}
                "region" if value == json!("world") => {}
                "bot_fight_mode" | "offlabel" | "ephemeral_id" => return invalid(format!("{key}: only false is supported")),
                "clearance_level" => return invalid("clearance_level: only no_clearance is supported (a widget never clears a zone's challenge)"),
                "region" => return invalid("region: only world is supported"),
                other => return invalid(format!("unknown field '{other}'")),
            }
        }
        if w.name.is_empty() || w.name.chars().count() > MAX_NAME || w.name.chars().any(char::is_control) {
            return invalid(format!("a widget needs a name (at most {MAX_NAME} characters, no control characters)"));
        }
        if w.domains.is_empty() {
            return invalid("domains must name at least one host name");
        }
        if w.difficulty.is_empty() {
            w.difficulty = auto();
        }
        if !DIFFICULTIES.contains(&w.difficulty.as_str()) {
            return invalid(format!("difficulty '{}': one of auto, high, max", w.difficulty));
        }
        if w.mode != "managed" {
            return invalid(format!("mode '{}': only managed is supported (a click is asked for when the browser looks doubtful)", w.mode));
        }
        match secret_sha256 {
            Some(kept) if is_hex(&kept, 64) => w.secret_sha256 = kept,
            Some(_) => return invalid("a secret's digest is 64 hex digits"),
            None if old.is_some() => {}
            None => return invalid("a new widget needs a secret"),
        }
        Ok(w)
    }
}

/// The `domains` of a request: exact host names, lowercase, each once.
fn domains(value: &Value) -> Result<Vec<String>, StoreError> {
    let Some(list) = value.as_array() else { return invalid("domains must be a list of host names") };
    if list.is_empty() || list.len() > MAX_DOMAINS {
        return invalid(format!("domains must name 1 to {MAX_DOMAINS} host names"));
    }
    let mut out: Vec<String> = Vec::new();
    for d in list {
        let Some(d) = d.as_str() else { return invalid("domains must be a list of host names") };
        let host = d.trim().to_ascii_lowercase();
        check_host(&host).map_err(|why| StoreError::Invalid(format!("domain '{d}': {why}")))?;
        if out.contains(&host) {
            return invalid(format!("domain '{host}' is listed twice"));
        }
        out.push(host);
    }
    Ok(out)
}

/// A host name as a widget's domain: a DNS name of at least two labels,
/// letters, digits and hyphens only, no scheme, port, path, trailing dot or
/// wildcard (a token is bound to one exact name), and not an address.
pub fn check_host(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("a host name has 1 to 253 characters");
    }
    if host.starts_with("*.") || host.contains('*') {
        return Err("wildcards are not supported: list each host name");
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err("an address is not a host name");
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("a host name has at least two labels (like example.com)");
    }
    for label in &labels {
        let ok = (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err("only letters, digits and hyphens, in labels of 1 to 63 characters (no scheme, port or path)");
        }
    }
    if labels.last().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err("the last label of a host name is not a number");
    }
    Ok(())
}

// --------------------------------------------------- tokens and puzzles ----

/// What a browser that passed gets, and its backend checks: signed, bound
/// to the widget, the page's host name and the visitor's address.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub sitekey: String,
    pub host: String,
    pub ip: IpAddr,
    pub issued: u64,
    pub nonce: String,
}

impl Token {
    fn payload(&self) -> String {
        format!("1|{}|{}|{}|{}|{}", self.sitekey, self.host, self.ip, self.issued, self.nonce)
    }

    pub fn seal(&self, waf: &Waf) -> String {
        let payload = self.payload();
        format!("{TOKEN_TAG}.{}.{}", b64(&payload), waf.mac(&format!("{TOKEN_MAC}{payload}")))
    }

    /// The token in `sealed`, if this fleet signed it as a widget token.
    pub fn open(waf: &Waf, sealed: &str) -> Option<Token> {
        if sealed.len() > MAX_RESPONSE {
            return None;
        }
        let (b64, mac) = sealed.strip_prefix(TOKEN_TAG)?.strip_prefix('.')?.split_once('.')?;
        let payload = unb64(b64)?;
        if !waf.mac_ok(&format!("{TOKEN_MAC}{payload}"), mac) {
            return None;
        }
        let f: Vec<&str> = payload.split('|').collect();
        let ["1", sitekey, host, ip, issued, nonce] = f.as_slice() else { return None };
        Some(Token { sitekey: sitekey.to_string(), host: host.to_string(), ip: ip.parse().ok()?, issued: issued.parse().ok()?, nonce: nonce.to_string() })
    }

    /// What tells this token apart in the replay set: from the signed
    /// payload, not from the string (the same payload can be written in more
    /// than one way, for one the MAC's hex in upper case).
    fn key(&self) -> String {
        format!("{}|{}", self.sitekey, self.nonce)
    }
}

/// The widget's puzzle: the zone challenge's ticket with the widget and the
/// host name in it, under a signature of its own.
#[derive(Debug, Clone, PartialEq)]
pub struct WidgetTicket {
    pub sitekey: String,
    pub host: String,
    pub ip: IpAddr,
    /// Digest of the User-Agent (as the zone's challenge keeps it).
    pub ua: String,
    pub issued: u64,
    pub bits: u8,
    pub click: bool,
    pub nonce: String,
    pub level: Level,
    /// How long it may be answered in, in seconds (see challenge::Pace).
    pub ttl: u32,
}

impl WidgetTicket {
    /// The first ticket of a check.
    pub fn begin(sitekey: &str, host: &str, ip: IpAddr, ua: &str, click: bool, level: Level, issued: u64) -> WidgetTicket {
        let first = Step::FIRST;
        WidgetTicket {
            sitekey: sitekey.to_string(),
            host: host.to_string(),
            ip,
            ua: challenge::ua_digest(ua),
            issued,
            bits: challenge::terms(level, first).0,
            click,
            nonce: format!("{}{}", first.prefix(), nonce()),
            level,
            ttl: challenge::pace().secs(challenge::terms(level, first).1),
        }
    }

    /// Where in the check it is (see super::check); `None` for a ticket of the build before.
    pub fn step(&self) -> Option<Step> {
        Step::of(&self.nonce)
    }

    /// The ticket of the script that comes next.
    pub fn next(&self, step: Step, now: u64) -> WidgetTicket {
        WidgetTicket {
            nonce: format!("{}{}", step.prefix(), nonce()),
            issued: now,
            bits: challenge::terms(self.level, step).0,
            ttl: challenge::pace().secs(challenge::terms(self.level, step).1),
            ..self.clone()
        }
    }

    /// So long past its time (or from the future) that it is not even begun again?
    fn gone(&self, now: u64) -> bool {
        self.issued > now + SKEW_SECS || now.saturating_sub(self.issued) > TICKET_SECS
    }

    fn check(&self, waf: &Waf) -> Option<check::Plan> {
        check::Plan::of(waf, &self.nonce, self.level.probe_steps()).into_iter().next()
    }

    /// The name its script goes by with the page.
    fn reg(&self, waf: &Waf) -> String {
        self.check(waf).map(|p| p.reg).or_else(|| self.plan(waf).map(|p| p.reg)).unwrap_or_default()
    }

    /// A ticket as the build before made them (nodes on it still do while an update is rolled out).
    #[cfg(test)]
    pub fn at(sitekey: &str, host: &str, ip: IpAddr, ua: &str, click: bool, level: Level, issued: u64) -> WidgetTicket {
        WidgetTicket {
            sitekey: sitekey.to_string(),
            host: host.to_string(),
            ip,
            ua: challenge::ua_digest(ua),
            issued,
            bits: level.bits(),
            click,
            nonce: format!("v{}", &nonce()[1..]),
            level,
            ttl: challenge::pace().ttl(click),
        }
    }

    /// Which script of the ticket this is (see challenge::Ticket::stage).
    pub fn stage(&self) -> Option<super::poly::Stage> {
        match self.nonce.as_bytes().first() {
            Some(b'v' | b'u') => Some(super::poly::Stage::First),
            Some(b'w') => Some(super::poly::Stage::Second),
            _ => None,
        }
    }

    /// A second script's ticket after a first one answered with a click.
    pub fn clicked_before(&self) -> bool {
        self.nonce.starts_with("wm")
    }

    /// The ticket of the second script, after this one's was answered.
    pub fn second(&self, clicked: bool, now: u64) -> WidgetTicket {
        WidgetTicket {
            nonce: format!("w{}{}", if clicked || self.clicked_before() { 'm' } else { 'j' }, &nonce()[2..]),
            issued: now,
            bits: self.bits.saturating_sub(4).max(8),
            click: false,
            ttl: challenge::pace().ttl(false),
            ..self.clone()
        }
    }

    /// Past the time it may be answered in at `now` (or issued in the future)?
    pub fn expired(&self, now: u64) -> bool {
        let age = now.saturating_sub(self.issued);
        self.issued > now + SKEW_SECS || age > u64::from(self.ttl) + SKEW_SECS || age > TICKET_SECS
    }

    /// The plan its script is made from (this node's own key).
    fn plan(&self, waf: &Waf) -> Option<super::poly::Plan> {
        super::poly::Plan::of(waf, &self.nonce, self.level, self.stage()?).into_iter().next()
    }

    fn payload(&self) -> String {
        format!(
            "2|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.sitekey,
            self.host,
            self.ip,
            self.ua,
            self.issued,
            self.bits,
            self.click as u8,
            self.nonce,
            self.level.code(),
            self.ttl
        )
    }

    pub fn seal(&self, waf: &Waf) -> String {
        let payload = self.payload();
        format!("{TICKET_TAG}.{}.{}", b64(&payload), waf.mac(&format!("{TICKET_MAC}{payload}")))
    }

    pub fn open(waf: &Waf, sealed: &str) -> Option<WidgetTicket> {
        if sealed.len() > MAX_RESPONSE {
            return None;
        }
        let (b64, mac) = sealed.strip_prefix(TICKET_TAG)?.strip_prefix('.')?.split_once('.')?;
        let payload = unb64(b64)?;
        if !waf.mac_ok(&format!("{TICKET_MAC}{payload}"), mac) {
            return None;
        }
        let f: Vec<&str> = payload.split('|').collect();
        // a ticket of before (version 1) opens, to be told it is stale
        let (sitekey, host, ip, ua, issued, bits, click, nonce, level, ttl) = match f.as_slice() {
            ["1", sitekey, host, ip, ua, issued, bits, click, nonce, level] => (sitekey, host, ip, ua, issued, bits, click, nonce, level, 300),
            ["2", sitekey, host, ip, ua, issued, bits, click, nonce, level, ttl] => (sitekey, host, ip, ua, issued, bits, click, nonce, level, ttl.parse().ok()?),
            _ => return None,
        };
        Some(WidgetTicket {
            sitekey: sitekey.to_string(),
            host: host.to_string(),
            ip: ip.parse().ok()?,
            ua: ua.to_string(),
            issued: issued.parse().ok()?,
            bits: bits.parse().ok()?,
            click: *click == "1",
            nonce: nonce.to_string(),
            level: Level::from_code(level)?,
            ttl,
        })
    }
}

/// How hard a widget's puzzle is and how much doubt it forgives: the zone's
/// security level, but never below medium. A site that puts a widget into a
/// form wants the check, whatever it asks of visitors elsewhere ("off" or
/// "low" there must not make the widget easier).
pub fn widget_level(zone_level: Level) -> Level {
    match zone_level {
        Level::High | Level::UnderAttack => zone_level,
        _ => Level::Medium,
    }
}

/// [`widget_level`] with the widget's own `difficulty` on top.
pub fn widget_level_for(zone_level: Level, difficulty: &str) -> Level {
    match (difficulty, widget_level(zone_level)) {
        ("max", _) => Level::UnderAttack,
        ("high", Level::Medium) => Level::High,
        (_, level) => level,
    }
}

const DIFFICULTIES: [&str; 3] = ["auto", "high", "max"];

fn auto() -> String {
    "auto".to_string()
}

fn is_auto(d: &String) -> bool {
    d.is_empty() || d == "auto"
}

/// What a node remembers of the tokens (or puzzles) it accepted, to accept
/// each one once. Bounded: entries are dropped only once expired.
pub struct Replay {
    cap: usize,
    seen: Mutex<HashMap<String, u64>>,
    /// When expired entries were last dropped for want of room.
    dropped: std::sync::atomic::AtomicU64,
}

/// The answer of [`Replay::first_use`].
#[derive(Debug, PartialEq, Eq)]
pub enum Use {
    First,
    Again,
    /// Too many unexpired entries to remember one more.
    Full,
}

impl Replay {
    pub fn new(cap: usize) -> Replay {
        Replay { cap, seen: Mutex::new(HashMap::new()), dropped: Default::default() }
    }

    /// Record `key` (valid until `until`) unless it was seen before.
    pub fn first_use(&self, key: &str, until: u64, now: u64) -> Use {
        let mut seen = self.seen.lock().unwrap();
        if seen.contains_key(key) {
            return Use::Again;
        }
        // (going through all of it is for once a second, not for every request of a flood)
        if seen.len() >= self.cap && self.dropped.swap(now, std::sync::atomic::Ordering::Relaxed) != now {
            seen.retain(|_, expires| *expires > now);
        }
        if seen.len() >= self.cap {
            return Use::Full;
        }
        seen.insert(key.to_string(), until);
        Use::First
    }

    pub fn contains(&self, key: &str) -> bool {
        self.seen.lock().unwrap().contains_key(key)
    }

    /// (For the tests of the bound.)
    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

/// This node's memory of accepted tokens.
fn used_tokens() -> &'static Replay {
    static R: OnceLock<Replay> = OnceLock::new();
    R.get_or_init(|| Replay::new(REPLAY_CAP))
}

/// This node's memory of answered puzzles.
fn used_tickets() -> &'static Replay {
    static R: OnceLock<Replay> = OnceLock::new();
    R.get_or_init(|| Replay::new(REPLAY_CAP))
}

// ---------------------------------------------------------- endpoints ----

/// Is `endpoint` (what follows `/cdn-cgi/`) one of the widget's?
pub fn handles(endpoint: &str) -> bool {
    [SCRIPT_PATH, TICKET_PATH, ANSWER_PATH, SITEVERIFY_PATH].iter().any(|p| p.strip_prefix("/cdn-cgi/") == Some(endpoint))
        || [STAGE_BASE, ANSWER_BASE].iter().any(|b| b.strip_prefix("/cdn-cgi/").and_then(|b| endpoint.strip_prefix(b)).is_some_and(|r| r.starts_with('/')))
}

fn answer(status: StatusCode, body: Value) -> Response<Body> {
    let mut resp = Response::new(full(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    resp
}

fn refuse(status: StatusCode, code: &'static str) -> Response<Body> {
    answer(status, json!({ "ok": false, "code": code }))
}

/// Answer one of the widget's endpoints (see [`handles`]). Everything it
/// needs is owned: nothing borrowed may live across its awaits.
pub fn serve(
    edge: Arc<Edge>,
    endpoint: String,
    ip: IpAddr,
    ssl: bool,
    req: Request<Body>,
    host: String,
    ray: String,
) -> impl std::future::Future<Output = Response<Body>> + Send + 'static {
    async move {
        if Some(endpoint.as_str()) == SCRIPT_PATH.strip_prefix("/cdn-cgi/") {
            script()
        } else if Some(endpoint.as_str()) == TICKET_PATH.strip_prefix("/cdn-cgi/") {
            ticket(&edge, ip, &req, &host)
        } else if let Some(sealed) = STAGE_BASE.strip_prefix("/cdn-cgi/").and_then(|b| endpoint.strip_prefix(b)).and_then(|r| r.strip_prefix('/')) {
            stage_script(&edge.waf, ip, &req, &host, sealed)
        } else if Some(endpoint.as_str()) == ANSWER_PATH.strip_prefix("/cdn-cgi/") {
            // pages of before the per-ticket scripts
            refuse(StatusCode::FORBIDDEN, "stale")
        } else if let Some(rest) = ANSWER_BASE.strip_prefix("/cdn-cgi/").and_then(|b| endpoint.strip_prefix(b)).and_then(|r| r.strip_prefix('/')) {
            let rest = rest.to_string();
            answer_puzzle(edge, ip, ssl, req, host, rest, ray).await
        } else {
            siteverify(edge, ip, ssl, req, host, ray).await
        }
    }
}

/// `/cdn-cgi/challenge-platform/widget.js`.
fn script() -> Response<Body> {
    let mut resp = Response::new(full(script_text()));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    // short: a change to what the page answers reaches browsers soon
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=600"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    resp
}

/// Does the browser say this comes from a page of another origin? The
/// puzzle and its answer belong to the page's own host only: no CORS is
/// offered, and a browser's own word that it is cross-site is believed.
/// (A request without these headers is not a browser's, and is judged by
/// the challenge like any other.)
fn cross_site(headers: &HeaderMap, host: &str) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        if site.as_bytes() != b"same-origin" {
            return true;
        }
    }
    match headers.get(header::ORIGIN) {
        None => false,
        Some(origin) => match origin.to_str().ok().and_then(|o| o.parse::<hyper::Uri>().ok()) {
            Some(uri) => uri.host().map(super::request_host).as_deref() != Some(host),
            // `null`, or not an origin at all
            None => true,
        },
    }
}

fn query_param<'a>(query: Option<&'a str>, name: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

/// How bad the visitor's address looks (as the zone's checks see it).
fn threat(edge: &Edge, ip: IpAddr, ua: &str) -> i64 {
    let Some(rep) = edge.reputation.get() else { return 0 };
    let location = edge.geo.get().map(|geo| geo.locate(ip)).unwrap_or_default();
    rep.assess(ip, location.asn.unwrap_or(0) as i64, location.as_org.as_deref().unwrap_or(""), ua).score as i64
}

/// `GET /cdn-cgi/challenge-platform/widget/ticket?sitekey=…`.
fn ticket(edge: &Edge, ip: IpAddr, req: &Request<Body>, host: &str) -> Response<Body> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return refuse(StatusCode::METHOD_NOT_ALLOWED, "get_only");
    }
    if cross_site(req.headers(), host) {
        return refuse(StatusCode::FORBIDDEN, "cross_origin");
    }
    let Some(sitekey) = query_param(req.uri().query(), "sitekey") else { return refuse(StatusCode::BAD_REQUEST, "missing_sitekey") };
    let ua = &*super::header_text(req.headers(), &header::USER_AGENT);
    let visitor = Visitor { ip, ssl: false, host, headers: req.headers(), threat: threat(edge, ip, ua), ja4: None };
    match ticket_config(&edge.store, &edge.waf, sitekey, &visitor, unix_now()) {
        Ok(cfg) => answer(StatusCode::OK, cfg),
        Err(code) => refuse(StatusCode::FORBIDDEN, code),
    }
}

/// Who asks, as the widget's endpoints see them.
pub struct Visitor<'a> {
    pub ip: IpAddr,
    pub ssl: bool,
    /// The request's host name (lowercase, no port).
    pub host: &'a str,
    pub headers: &'a HeaderMap,
    /// How bad the address looks (see [`super::reputation`]).
    pub threat: i64,
    /// The TLS fingerprint of the connection (see challenge::ja4_of).
    pub ja4: Option<&'a str>,
}

impl Visitor<'_> {
    fn user_agent(&self) -> std::borrow::Cow<'_, str> {
        super::header_text(self.headers, &header::USER_AGENT)
    }
}

/// The puzzle for a page of the visitor's host using widget `sitekey`: only
/// for a host this edge proxies that is one of the widget's domains. An
/// unknown sitekey and a host the widget does not list get the same answer.
pub fn ticket_config(store: &Store, waf: &Waf, sitekey: &str, visitor: &Visitor, now: u64) -> Result<Value, &'static str> {
    let host = visitor.host;
    if !is_sitekey(sitekey) {
        return Err("not_allowed");
    }
    let snap = store.snapshot();
    let Some(zone) = snap.find_zone(host).filter(|z| Edge::serves(z, host)) else { return Err("not_allowed") };
    let Some(widget) = store.get_challenge_widget(sitekey).filter(|w| w.allows(host)) else { return Err("not_allowed") };
    let level = widget_level_for(Level::of(&zone.zone.settings.security_level), &widget.difficulty);
    // an address that looks bad is asked to click, as the zone's own challenge would ask it;
    // one that keeps failing is asked for more
    let click = level.challenge(visitor.threat) == Some(true);
    let (level, click) = challenge::escalate(level, click, challenge::strikes(waf, visitor.ip), challenge::own_strikes(waf, visitor.ip, &visitor.user_agent()));
    let t = WidgetTicket::begin(sitekey, host, visitor.ip, &visitor.user_agent(), click, level, now);
    let sealed = t.seal(waf);
    Ok(json!({
        "t": sealed,
        "s": format!("{STAGE_BASE}/{sealed}"),
        "k": t.reg(waf),
        "c": click,
        "w": challenge::pace().wait_ms(),
    }))
}

/// `GET /cdn-cgi/challenge-platform/widget/s/<sealed>`: a widget ticket's
/// own script, made afresh, for the visitor and host it was made for.
fn stage_script(waf: &Waf, ip: IpAddr, req: &Request<Body>, host: &str, sealed: &str) -> Response<Body> {
    let fail = |status: StatusCode, code: &str| {
        let mut r = challenge::script_response(format!("/* {code} */"));
        *r.status_mut() = status;
        r
    };
    if cross_site(req.headers(), host) {
        return fail(StatusCode::FORBIDDEN, "cross_origin");
    }
    let ua = &*super::header_text(req.headers(), &header::USER_AGENT);
    let Some(ticket) = WidgetTicket::open(waf, sealed) else { return fail(StatusCode::NOT_FOUND, "bad_ticket") };
    if ticket.ip != ip || ticket.ua != challenge::ua_digest(ua) || ticket.host != host {
        return fail(StatusCode::FORBIDDEN, "other_visitor");
    }
    let now = unix_now();
    // (one that is only late still gets its script: the answer brings a new ticket, see [`answer_step`])
    if if ticket.step().is_some() { ticket.gone(now) } else { ticket.expired(now) } {
        return fail(StatusCode::GONE, "expired");
    }
    if !challenge::may_fetch(&ticket.nonce, ticket.issued) {
        return fail(StatusCode::GONE, "fetched");
    }
    if let Some(plan) = ticket.check(waf) {
        let path = plan.path(ANSWER_BASE, sealed);
        return challenge::script_response(check::script(&plan, &check::Job { sealed, bits: ticket.bits, path: &path, wait_ms: challenge::pace().wait_ms() }));
    }
    let Some(plan) = ticket.plan(waf) else { return fail(StatusCode::GONE, "stale") };
    let path = plan.path(ANSWER_BASE, sealed);
    let job = super::poly::Job { sealed, bits: ticket.bits, click: ticket.click, path: &path, wait_ms: challenge::pace().wait_ms() };
    challenge::script_response(super::poly::script(&plan, &job))
}

enum ReadError {
    Unreadable,
    TooLarge,
}

/// A request body of at most `max` bytes, frame by frame (as the zone's
/// challenge reads its answer: http_body_util::Limited trips a
/// higher-ranked lifetime bug of rustc here).
async fn read_body(mut body: Body, max: usize) -> Result<Vec<u8>, ReadError> {
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ReadError::Unreadable)?;
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
        if bytes.len() > max {
            return Err(ReadError::TooLarge);
        }
    }
    Ok(bytes)
}

fn media_type(headers: &HeaderMap) -> String {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default();
    ct.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

/// `POST /cdn-cgi/challenge-platform/widget/v/…`: the answer of a widget ticket's script.
async fn answer_puzzle(edge: Arc<Edge>, ip: IpAddr, ssl: bool, req: Request<Body>, host: String, rest: String, ray: String) -> Response<Body> {
    if req.method() != Method::POST {
        return refuse(StatusCode::METHOD_NOT_ALLOWED, "post_only");
    }
    let (parts, body) = req.into_parts();
    if cross_site(&parts.headers, &host) {
        return refuse(StatusCode::FORBIDDEN, "cross_origin");
    }
    // JSON only: a page of another origin cannot send it without asking first
    if media_type(&parts.headers) != "application/json" {
        return refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "json_only");
    }
    let bytes = match read_body(body, MAX_ANSWER).await {
        Ok(bytes) => bytes,
        Err(ReadError::TooLarge) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        Err(ReadError::Unreadable) => return refuse(StatusCode::BAD_REQUEST, "unreadable"),
    };
    let Ok(body) = serde_json::from_slice::<Value>(&bytes) else { return refuse(StatusCode::BAD_REQUEST, "unreadable") };
    let Some((sealed, tag, tag_first)) = challenge::answer_parts(&rest) else { return refuse(StatusCode::NOT_FOUND, "bad_path") };
    let Some(ticket) = WidgetTicket::open(&edge.waf, sealed) else { return refuse(StatusCode::FORBIDDEN, "bad_ticket") };
    if ticket.step().is_some() {
        let ja4 = challenge::ja4_of(&parts.extensions);
        let visitor = Visitor { ip, ssl, host: &host, headers: &parts.headers, threat: 0, ja4: ja4.as_deref() };
        return answer_step(&edge.waf, &edge.store, used_tickets(), &visitor, &Answer { ticket: &ticket, sealed, tag, tag_first, body: &body }, &ray, unix_now());
    }
    let Some(stage) = ticket.stage() else { return refuse(StatusCode::FORBIDDEN, "stale") };
    let ua = &*super::header_text(&parts.headers, &header::USER_AGENT);
    if ticket.ip != ip || ticket.ua != challenge::ua_digest(ua) || ticket.host != host {
        return refuse(StatusCode::FORBIDDEN, "other_visitor");
    }
    let plans = super::poly::Plan::of(&edge.waf, &ticket.nonce, ticket.level, stage);
    let mut report = match challenge::open_report(&plans, tag, tag_first, &body) {
        Ok(r) => r,
        Err(code) => {
            // what the script did not make: the puzzle is spent and it counts against the address
            tracing::info!(%ray, client = %ip, code, "widget answer: not the ticket's script");
            let now = unix_now();
            if !ticket.expired(now) {
                let _ = used_tickets().first_use(&ticket.nonce, ticket.issued + u64::from(ticket.ttl) + SKEW_SECS, now);
                challenge::strike(&edge.waf, ip, ua);
            }
            return refuse(StatusCode::FORBIDDEN, code);
        }
    };
    report["t"] = Value::from(sealed);
    let ja4 = challenge::ja4_of(&parts.extensions);
    let visitor = Visitor { ip, ssl, host: &host, headers: &parts.headers, threat: 0, ja4: ja4.as_deref() };
    judge(&edge.waf, &edge.store, used_tickets(), &visitor, &report, &ray, unix_now())
}

/// An answer to a widget's ticket, as it came.
struct Answer<'a> {
    ticket: &'a WidgetTicket,
    sealed: &'a str,
    tag: &'a str,
    tag_first: bool,
    body: &'a Value,
}

/// The answer to a ticket of super::check: judged as the zone's challenge
/// judges it (challenge::decide), and a token instead of a cookie.
fn answer_step(waf: &Waf, store: &Store, tickets: &Replay, visitor: &Visitor, a: &Answer, ray: &str, now: u64) -> Response<Body> {
    let (ip, host, ticket) = (visitor.ip, visitor.host, a.ticket);
    let ua = &*visitor.user_agent();
    let Some(step) = ticket.step() else { return refuse(StatusCode::FORBIDDEN, "stale") };
    let more = |step: Step| {
        let next = ticket.next(step, now);
        answer(StatusCode::OK, json!({ "ok": false, "more": format!("{STAGE_BASE}/{}", next.seal(waf)), "k": next.reg(waf) }))
    };
    if ticket.ip != ip || ticket.ua != challenge::ua_digest(ua) {
        return refuse(StatusCode::FORBIDDEN, "other_visitor");
    }
    if ticket.host != host {
        return refuse(StatusCode::FORBIDDEN, "other_host");
    }
    // the widget may have been deleted, or the host taken off it, since
    if !store.get_challenge_widget(&ticket.sitekey).is_some_and(|w| w.allows(host)) {
        return refuse(StatusCode::FORBIDDEN, "not_allowed");
    }
    if ticket.gone(now) {
        return refuse(StatusCode::FORBIDDEN, "expired");
    }
    match tickets.first_use(&ticket.nonce, ticket.issued + u64::from(ticket.ttl).min(TICKET_SECS) + SKEW_SECS, now) {
        Use::First => {}
        Use::Again => return refuse(StatusCode::FORBIDDEN, "used"),
        Use::Full => return refuse(StatusCode::SERVICE_UNAVAILABLE, "busy"),
    }
    // late: the same once more, with everything in it new
    if ticket.expired(now) {
        return challenge::begun_again(step).map_or_else(|| refuse(StatusCode::FORBIDDEN, "expired"), more);
    }
    let failed = |code: &'static str| {
        challenge::strike(waf, ip, ua);
        refuse(StatusCode::FORBIDDEN, code)
    };
    let plans = check::Plan::of(waf, &ticket.nonce, ticket.level.probe_steps());
    let read = plans.iter().find(|p| p.tag == a.tag && p.tag_first == a.tag_first).ok_or("bad_path").and_then(|p| Ok((p, p.open(a.body)?)));
    let (plan, mut report) = match read {
        Ok(r) => r,
        Err(code) => {
            tracing::info!(%ray, client = %ip, code, ?step, "widget answer: not the ticket's script");
            return failed(code);
        }
    };
    if !report["n"].as_u64().is_some_and(|n| challenge::work_done(&plan.work_text(a.sealed), n, ticket.bits)) {
        return failed("bad_work");
    }
    let asked = challenge::Asked { plan, step, click: ticket.click, level: ticket.level, elapsed: now.saturating_sub(ticket.issued), own_strikes: challenge::own_strikes(waf, ip, ua) };
    let (next, score, why) = challenge::decide(&asked, &mut report, visitor.headers, visitor.ssl, visitor.ja4);
    tracing::info!(%ray, client = %ip, sitekey = %ticket.sitekey, score, ?step, signals = ?why, "widget answer: {next:?}");
    match next {
        Next::Pass { .. } => {
            challenge::forgive(waf, ip, ua);
            let token = Token { sitekey: ticket.sitekey.clone(), host: ticket.host.clone(), ip, issued: now, nonce: nonce() };
            answer(StatusCode::OK, json!({ "ok": true, "token": token.seal(waf) }))
        }
        Next::More(step) => more(step),
        Next::Fail(code) => failed(code),
    }
}

/// The verdict on the answer to a ticket of the build before: the zone challenge's checks, in its
/// order, and a token instead of a cookie. A puzzle is answered once: after
/// a pass or a failure it is spent (asking for a click does not spend it).
pub fn judge(waf: &Waf, store: &Store, tickets: &Replay, visitor: &Visitor, report: &Value, ray: &str, now: u64) -> Response<Body> {
    let (ip, host) = (visitor.ip, visitor.host);
    let sealed = report["t"].as_str().unwrap_or_default();
    let ua = &*visitor.user_agent();
    let Some(ticket) = WidgetTicket::open(waf, sealed) else { return refuse(StatusCode::FORBIDDEN, "bad_ticket") };
    let Some(stage) = ticket.stage() else { return refuse(StatusCode::FORBIDDEN, "stale") };
    if ticket.expired(now) {
        return refuse(StatusCode::FORBIDDEN, "expired");
    }
    if ticket.ip != ip || ticket.ua != challenge::ua_digest(ua) {
        return refuse(StatusCode::FORBIDDEN, "other_visitor");
    }
    if ticket.host != host {
        return refuse(StatusCode::FORBIDDEN, "other_host");
    }
    // the widget may have been deleted, or the host taken off it, since
    if !store.get_challenge_widget(&ticket.sitekey).is_some_and(|w| w.allows(host)) {
        return refuse(StatusCode::FORBIDDEN, "not_allowed");
    }
    if tickets.contains(&ticket.nonce) {
        return refuse(StatusCode::FORBIDDEN, "used");
    }
    if !report["n"].as_u64().is_some_and(|n| challenge::work_done(sealed, n, ticket.bits)) {
        return refuse(StatusCode::FORBIDDEN, "bad_work");
    }
    let clicked = report["m"] == "click";
    if ticket.click && !clicked {
        return answer(StatusCode::OK, json!({ "ok": false, "need": "click" }));
    }
    let (outcome, score, why) = challenge::assess_at(report, visitor.headers, visitor.ssl, clicked, ticket.level, visitor.ja4);
    tracing::info!(%ray, client = %ip, sitekey = %ticket.sitekey, score, clicked, ?stage, signals = ?why, "widget answer: {outcome:?}");
    // a click made for the first script counts for the second
    let outcome = if outcome == Outcome::NeedClick && ticket.clicked_before() { Outcome::Pass } else { outcome };
    if outcome == Outcome::NeedClick {
        return answer(StatusCode::OK, json!({ "ok": false, "need": "click" }));
    }
    match tickets.first_use(&ticket.nonce, ticket.issued + u64::from(ticket.ttl).min(TICKET_SECS) + SKEW_SECS, now) {
        Use::First => {}
        Use::Again => return refuse(StatusCode::FORBIDDEN, "used"),
        Use::Full => return refuse(StatusCode::SERVICE_UNAVAILABLE, "busy"),
    }
    // some first scripts are followed by a second, of another make
    if outcome == Outcome::Pass && stage == super::poly::Stage::First && ticket.plan(waf).is_some_and(|p| p.second) {
        let next = ticket.second(clicked, now);
        let sealed = next.seal(waf);
        let key = next.plan(waf).map(|p| p.reg).unwrap_or_default();
        return answer(StatusCode::OK, json!({ "ok": false, "more": format!("{STAGE_BASE}/{sealed}"), "k": key }));
    }
    match outcome {
        Outcome::Pass => challenge::forgive(waf, ip, ua),
        Outcome::Fail(_) => challenge::strike(waf, ip, ua),
        Outcome::NeedClick => {}
    }
    match outcome {
        Outcome::Pass => {
            let token = Token { sitekey: ticket.sitekey, host: ticket.host, ip, issued: now, nonce: nonce() };
            answer(StatusCode::OK, json!({ "ok": true, "token": token.seal(waf) }))
        }
        Outcome::Fail(code) => refuse(StatusCode::FORBIDDEN, code),
        Outcome::NeedClick => answer(StatusCode::OK, json!({ "ok": false, "need": "click" })),
    }
}

/// What a siteverify request carries.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct VerifyInput {
    pub secret: Option<String>,
    pub response: Option<String>,
    pub remoteip: Option<String>,
}

/// The fields of a siteverify body (`application/json` or
/// `application/x-www-form-urlencoded`), or `None` when it is neither, is
/// not text, gives a field twice or gives one as anything but a string.
/// Other fields (Turnstile's `idempotency_key`, for one) are not used.
pub fn parse_verify(media_type: &str, body: &[u8]) -> Option<VerifyInput> {
    let mut fields: HashMap<String, String> = HashMap::new();
    match media_type {
        "application/json" => {
            let Value::Object(map) = serde_json::from_slice::<Value>(body).ok()? else { return None };
            for (k, v) in map {
                match v {
                    Value::String(s) => {
                        fields.insert(k, s);
                    }
                    Value::Null => {}
                    _ if ["secret", "response", "remoteip"].contains(&k.as_str()) => return None,
                    _ => {}
                }
            }
        }
        "application/x-www-form-urlencoded" => {
            let text = std::str::from_utf8(body).ok()?;
            let decode = |s: &str| percent_encoding::percent_decode_str(&s.replace('+', " ")).decode_utf8().ok().map(|c| c.into_owned());
            for pair in text.split('&').filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                // a field given twice: which one counts would be a guess
                if fields.insert(decode(k)?, decode(v)?).is_some() {
                    return None;
                }
            }
        }
        _ => return None,
    }
    let mut take = |k: &str| fields.remove(k).filter(|v| !v.is_empty());
    Some(VerifyInput { secret: take("secret"), response: take("response"), remoteip: take("remoteip") })
}

/// The answer to a siteverify, Turnstile's shape.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub success: bool,
    pub errors: Vec<&'static str>,
    pub challenge_ts: Option<String>,
    pub hostname: Option<String>,
    /// The widget the secret named (for the log), once it is known.
    pub sitekey: Option<String>,
}

impl Verdict {
    fn fail(errors: Vec<&'static str>, sitekey: Option<&str>) -> Verdict {
        Verdict { success: false, errors, challenge_ts: None, hostname: None, sitekey: sitekey.map(str::to_string) }
    }

    pub fn json(&self) -> Value {
        let mut v = json!({ "success": self.success, "error-codes": self.errors });
        if let (Some(ts), Some(host)) = (&self.challenge_ts, &self.hostname) {
            v["challenge_ts"] = json!(ts);
            v["hostname"] = json!(host);
        }
        v
    }
}

/// Check a token for a site's backend. Nothing about the token is looked
/// at before the secret has named a widget, so without the secret nothing
/// is learnt (not whether a sitekey or a token exists). A token is spent
/// only when everything else about it holds.
pub fn check(store: &Store, waf: &Waf, tokens: &Replay, input: &VerifyInput, now: u64) -> Verdict {
    let mut missing = Vec::new();
    if input.secret.is_none() {
        missing.push("missing-input-secret");
    }
    if input.response.is_none() {
        missing.push("missing-input-response");
    }
    let (Some(secret), Some(response)) = (&input.secret, &input.response) else { return Verdict::fail(missing, None) };
    let remote = match &input.remoteip {
        None => None,
        Some(text) => match text.trim().parse::<IpAddr>() {
            Ok(ip) => Some(ip.to_canonical()),
            Err(_) => return Verdict::fail(vec!["bad-request"], None),
        },
    };
    if secret.len() > MAX_SECRET {
        return Verdict::fail(vec!["invalid-input-secret"], None);
    }
    let presented = digest(secret);
    let widgets = store.list_challenge_widgets();
    // every widget is compared, in constant time each, whichever matches
    let mut found: Option<&ChallengeWidget> = None;
    for w in &widgets {
        if crate::auth::ct_eq(w.secret_sha256.as_bytes(), presented.as_bytes()) && found.is_none() {
            found = Some(w);
        }
    }
    let Some(widget) = found else { return Verdict::fail(vec!["invalid-input-secret"], None) };
    let bad = |code: &'static str| Verdict::fail(vec![code], Some(&widget.id));
    let Some(token) = Token::open(waf, response) else { return bad("invalid-input-response") };
    if token.sitekey != widget.id || !widget.allows(&token.host) {
        return bad("invalid-input-response");
    }
    if remote.is_some_and(|r| r != token.ip.to_canonical()) {
        return bad("invalid-input-response");
    }
    if token.issued > now + SKEW_SECS || now.saturating_sub(token.issued) > TOKEN_SECS {
        return bad("timeout-or-duplicate");
    }
    match tokens.first_use(&token.key(), token.issued + TOKEN_SECS + SKEW_SECS, now) {
        Use::First => {}
        Use::Again => return bad("timeout-or-duplicate"),
        Use::Full => return bad("internal-error"),
    }
    let ts = chrono::DateTime::from_timestamp(token.issued as i64, 0).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)).unwrap_or_default();
    Verdict { success: true, errors: Vec::new(), challenge_ts: Some(ts), hostname: Some(token.host), sitekey: Some(widget.id.clone()) }
}

/// Is `host` one this node answers siteverify on: the panel's host, or a
/// proxied name of a zone (a site calls it on its own host)?
fn verify_host(edge: &Edge, host: &str) -> bool {
    edge.panel.get().is_some_and(|(panel, _)| panel == host) || edge.store.snapshot().find_zone(host).is_some_and(|z| Edge::serves(z, host))
}

fn verdict(status: StatusCode, errors: Vec<&'static str>) -> Response<Body> {
    answer(status, Verdict::fail(errors, None).json())
}

/// `POST /cdn-cgi/challenge-platform/siteverify`: a site's backend asks about a token.
async fn siteverify(edge: Arc<Edge>, ip: IpAddr, ssl: bool, req: Request<Body>, host: String, ray: String) -> Response<Body> {
    if !verify_host(&edge, &host) {
        return verdict(StatusCode::NOT_FOUND, vec!["bad-request"]);
    }
    // the secret travels in the request: never in the clear (a backend on the node itself aside)
    if !ssl && !ip.is_loopback() {
        return verdict(StatusCode::FORBIDDEN, vec!["bad-request"]);
    }
    if req.method() != Method::POST {
        return verdict(StatusCode::METHOD_NOT_ALLOWED, vec!["bad-request"]);
    }
    let (parts, body) = req.into_parts();
    let media = media_type(&parts.headers);
    let bytes = match read_body(body, MAX_SITEVERIFY).await {
        Ok(bytes) => bytes,
        Err(ReadError::TooLarge) => return verdict(StatusCode::PAYLOAD_TOO_LARGE, vec!["bad-request"]),
        Err(ReadError::Unreadable) => return verdict(StatusCode::BAD_REQUEST, vec!["bad-request"]),
    };
    let Some(input) = parse_verify(&media, &bytes) else { return verdict(StatusCode::BAD_REQUEST, vec!["bad-request"]) };
    let v = check(&edge.store, &edge.waf, used_tokens(), &input, unix_now());
    if let Some(sitekey) = &v.sitekey {
        // (the sitekey is public; neither the secret nor the token is logged)
        tracing::info!(%ray, %sitekey, success = v.success, errors = ?v.errors, "widget siteverify");
    }
    answer(StatusCode::OK, v.json())
}

/// A Worker's `fetch()` of [`SITEVERIFY_PATH`] on `host`, answered by this
/// node itself, as the same request from outside would be. A Worker is a
/// site's backend, and a subrequest to its own zone's host goes to the
/// origin (`/cdn-cgi/` is never a Worker's), where no siteverify is: without
/// this, a site whose backend is a Worker of the fleet could not check its
/// tokens. Nothing leaves the node, so `http://` is as good as `https://`.
/// `None`: `host` is not one siteverify is answered on, and the request goes
/// where it would have gone.
#[allow(clippy::type_complexity)]
pub fn for_worker(edge: &Edge, host: &str, method: &str, headers: &[(String, String)], body: &[u8]) -> Option<(u16, Vec<(String, String)>, bytes::Bytes)> {
    if !verify_host(edge, host) {
        return None;
    }
    let reply = |status: StatusCode, v: Value| {
        let headers = vec![("content-type".to_string(), "application/json".to_string()), ("cache-control".to_string(), "no-store".to_string())];
        Some((status.as_u16(), headers, bytes::Bytes::from(v.to_string())))
    };
    let failed = |status: StatusCode| reply(status, Verdict::fail(vec!["bad-request"], None).json());
    if !method.eq_ignore_ascii_case("POST") {
        return failed(StatusCode::METHOD_NOT_ALLOWED);
    }
    if body.len() > MAX_SITEVERIFY {
        return failed(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let media = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.split(';').next().unwrap_or_default().trim().to_ascii_lowercase())
        .unwrap_or_default();
    let Some(input) = parse_verify(&media, body) else { return failed(StatusCode::BAD_REQUEST) };
    let v = check(&edge.store, &edge.waf, used_tokens(), &input, unix_now());
    if let Some(sitekey) = &v.sitekey {
        tracing::info!(%sitekey, success = v.success, errors = ?v.errors, "widget siteverify from a Worker");
    }
    reply(StatusCode::OK, v.json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testutil::{rec, temp_store};

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const SHOP: &str = "shop.example.com";

    fn visitor() -> IpAddr {
        "198.51.100.7".parse().unwrap()
    }

    fn chrome_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_static(CHROME));
        h.insert("sec-ch-ua", HeaderValue::from_static("\"Chromium\";v=\"131\", \"Google Chrome\";v=\"131\""));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h
    }

    /// What a desktop Chrome a person uses answers to the puzzle `sealed` (as its script reads it at the edge).
    fn person(waf: &Waf, sealed: &str, n: u64, mode: &str) -> Value {
        let _ = waf;
        json!({
            "t": sealed, "n": n, "m": mode, "ms": 900,
            "s": {
                "wd": false, "auto": [], "ua": CHROME, "uad": { "m": false, "p": "Windows", "b": ["Chromium", "Google Chrome"] },
                "langs": 3, "plug": 5, "hc": 8, "scr": [1920, 1080, 1920, 1040, 24], "win": [1536, 760, 1550, 870],
                "tz": "Europe/Berlin", "touch": 0, "chrome": true, "own": 0, "wdp": true, "nat": 0,
                "gl": "Google Inc. (NVIDIA) / ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                "cdp": false, "notif": "default", "perm": "prompt"
            },
            "c": if mode == "click" { json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse" }) } else { Value::Null },
            "ev": { "moves": 23, "dist": 640, "first": 300, "keys": 0, "touch": 0, "scroll": 0, "age": 900 }
        })
    }

    fn solve(waf: &Waf, sealed: &str) -> u64 {
        let bits = WidgetTicket::open(waf, sealed).map(|t| t.bits).or_else(|| challenge::Ticket::open(waf, sealed).map(|t| t.bits)).unwrap();
        (0u64..).find(|n| challenge::work_done(sealed, *n, bits)).unwrap()
    }

    /// A store with a zone whose `shop` and `www` are proxied (`direct` is not), and a widget for `shop`.
    async fn site() -> (Store, ChallengeWidget, String) {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        for (name, proxied) in [("shop", true), ("www", true), ("direct", false)] {
            let mut r = rec(name, "A", "192.0.2.10");
            r.proxied = proxied;
            store.create_record(&zone, r).unwrap();
        }
        let (secret, kept) = new_secret().unwrap();
        let w = store.save_challenge_widget_async(None, json!({ "name": "signup", "domains": [SHOP, "direct.example.com"] }), Some(kept)).await.unwrap();
        (store, w, secret)
    }

    async fn body_json(resp: Response<Body>) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// The test visitor, over HTTPS, at `host`.
    fn at<'a>(host: &'a str, headers: &'a HeaderMap, threat: i64) -> Visitor<'a> {
        Visitor { ip: visitor(), ssl: true, host, headers, threat, ja4: None }
    }

    fn token(waf: &Waf, sitekey: &str, host: &str, issued: u64) -> String {
        Token { sitekey: sitekey.into(), host: host.into(), ip: visitor(), issued, nonce: nonce() }.seal(waf)
    }

    fn input(secret: &str, response: &str) -> VerifyInput {
        VerifyInput { secret: Some(secret.into()), response: Some(response.into()), remoteip: None }
    }

    #[test]
    fn host_names_are_exact_lowercase_dns_names() {
        for good in ["example.com", "shop.example.com", "a-b.example.test", "xn--bcher-kva.example", "1.example.com"] {
            assert_eq!(check_host(good), Ok(()), "{good}");
        }
        for bad in [
            "", "com", "*.example.com", "shop.*.example.com", "https://example.com", "example.com:443", "example.com/path", "example.com.",
            ".example.com", "-a.example.com", "a-.example.com", "a..example.com", "exa_mple.com", "Example.com", "192.0.2.1", "2001:db8::1",
            "example.123", "shop example.com",
        ] {
            assert!(check_host(bad).is_err(), "{bad}");
        }
        assert!(check_host(&format!("{}.example.com", "a".repeat(64))).is_err());
        assert!(check_host(&format!("{}example.com", "a.".repeat(125))).is_err(), "longer than 253");
        // what a request gives is tidied first: case and surrounding spaces
        assert_eq!(domains(&json!([" Shop.Example.COM "])).unwrap(), vec![SHOP]);
        assert!(domains(&json!([])).is_err());
        assert!(domains(&json!([SHOP, "SHOP.example.com"])).is_err(), "twice");
        assert!(domains(&json!((0..=MAX_DOMAINS).map(|i| format!("h{i}.example.com")).collect::<Vec<_>>())).is_err());
        assert!(domains(&json!((0..MAX_DOMAINS).map(|i| format!("h{i}.example.com")).collect::<Vec<_>>())).is_ok());
        assert!(domains(&json!("example.com")).is_err());
        assert!(domains(&json!([42])).is_err());
    }

    #[test]
    fn a_widget_is_checked_and_its_secret_cannot_be_set_from_outside() {
        let kept = digest("test-secret");
        let new = |body: Value| ChallengeWidget::build(None, body, Some(kept.clone()), 0);
        let w = new(json!({ "name": " signup ", "domains": [SHOP] })).unwrap();
        assert_eq!((w.name.as_str(), w.mode.as_str(), w.secret_sha256.as_str()), ("signup", "managed", kept.as_str()));
        assert_eq!((w.difficulty.as_str(), w.public()["difficulty"].clone()), ("auto", json!("auto")));
        let max = new(json!({ "name": "x", "domains": [SHOP], "difficulty": "MAX" })).unwrap();
        assert_eq!((max.difficulty.as_str(), max.public()["difficulty"].clone()), ("max", json!("max")));
        assert!(serde_json::to_value(&w).unwrap().get("difficulty").is_none(), "kept as before when not set");
        assert_eq!(serde_json::from_value::<ChallengeWidget>(json!({ "id": "a", "name": "x" })).unwrap().public()["difficulty"], json!("auto"));
        assert!(new(json!({ "name": "x", "domains": [SHOP], "difficulty": "hard" })).is_err());
        // Cloudflare's defaults are fine, anything else is refused, never left out
        assert!(new(json!({ "name": "x", "domains": [SHOP], "mode": "managed", "region": "world", "bot_fight_mode": false, "clearance_level": "no_clearance", "offlabel": false, "ephemeral_id": false })).is_ok());
        for body in [
            json!({ "domains": [SHOP] }),
            json!({ "name": "", "domains": [SHOP] }),
            json!({ "name": "a\u{7}b", "domains": [SHOP] }),
            json!({ "name": "x".repeat(255), "domains": [SHOP] }),
            json!({ "name": "x" }),
            json!({ "name": "x", "domains": [] }),
            json!({ "name": "x", "domains": [SHOP], "mode": "invisible" }),
            json!({ "name": "x", "domains": [SHOP], "mode": "non-interactive" }),
            json!({ "name": "x", "domains": [SHOP], "region": "china" }),
            json!({ "name": "x", "domains": [SHOP], "clearance_level": "interactive" }),
            json!({ "name": "x", "domains": [SHOP], "bot_fight_mode": true }),
            json!({ "name": "x", "domains": [SHOP], "secret": "test-secret" }),
            json!({ "name": "x", "domains": [SHOP], "secret_sha256": kept }),
            json!({ "name": "x", "domains": [SHOP], "id": "0".repeat(32) }),
            json!({ "name": "x", "domains": [SHOP], "sitekey": "0".repeat(32) }),
            json!({ "name": "x", "domains": [SHOP], "unknown": 1 }),
            json!({ "name": 7, "domains": [SHOP] }),
            json!(["not", "an", "object"]),
        ] {
            assert!(new(body.clone()).is_err(), "{body}");
        }
        assert!(ChallengeWidget::build(None, json!({ "name": "x", "domains": [SHOP] }), None, 0).is_err(), "a new widget has a secret");
        assert!(ChallengeWidget::build(None, json!({ "name": "x", "domains": [SHOP] }), Some("short".into()), 0).is_err());
        assert!(ChallengeWidget::build(None, json!({ "name": "x", "domains": [SHOP] }), Some(kept.clone()), MAX_WIDGETS).is_err());

        // a change keeps the secret unless it is rotated; what was shown, sent back, is fine
        let mut w = w;
        w.id = "a".repeat(32);
        let shown = w.public();
        let changed = ChallengeWidget::build(Some(&w), json!({ "name": "renamed", "id": shown["id"], "sitekey": shown["sitekey"], "created_on": "x", "modified_on": "y" }), None, MAX_WIDGETS).unwrap();
        assert_eq!((changed.name.as_str(), changed.secret_sha256.as_str(), changed.domains.clone()), ("renamed", kept.as_str(), vec![SHOP.to_string()]));
        assert!(ChallengeWidget::build(Some(&w), json!({ "id": "b".repeat(32) }), None, 1).is_err());
        let rotated = ChallengeWidget::build(Some(&w), json!({}), Some(digest("test-secret-2")), 1).unwrap();
        assert_eq!(rotated.secret_sha256, digest("test-secret-2"));
    }

    #[test]
    fn the_secret_shows_once_and_never_in_what_is_listed_or_read() {
        let (secret, kept) = new_secret().unwrap();
        assert!(secret.starts_with(SECRET_PREFIX) && secret.len() == SECRET_PREFIX.len() + 64);
        assert_eq!(kept, digest(&secret));
        assert_ne!(new_secret().unwrap().0, secret, "random each time");
        let mut w = ChallengeWidget::build(None, json!({ "name": "x", "domains": [SHOP] }), Some(kept.clone()), 0).unwrap();
        w.id = "a".repeat(32);
        let public = w.public().to_string();
        assert!(!public.contains(&secret) && !public.contains(&kept) && !public.contains("secret"), "{public}");
        let once = w.with_secret(&secret);
        assert_eq!(once["secret"], json!(secret));
        assert!(!once.to_string().contains(&kept));
        // the stored form has the digest only
        let stored = serde_json::to_string(&w).unwrap();
        assert!(stored.contains(&kept) && !stored.contains(&secret));
    }

    #[test]
    fn tokens_are_sealed_and_cannot_be_changed_or_made_elsewhere() {
        let waf = Waf::new();
        let t = Token { sitekey: "a".repeat(32), host: SHOP.into(), ip: visitor(), issued: 1_700_000_000, nonce: nonce() };
        let sealed = t.seal(&waf);
        assert!(sealed.starts_with("fcfw1."));
        assert_eq!(Token::open(&waf, &sealed), Some(t.clone()));
        assert_eq!(Token::open(&Waf::new(), &sealed), None, "another fleet's key");
        let (_, rest) = sealed.split_once('.').unwrap();
        let (_, mac) = rest.split_once('.').unwrap();
        for forged in [
            format!("fcfw1.{}.{mac}", b64(&t.payload().replace(SHOP, "evil.example.net"))),
            format!("fcfw1.{}.{mac}", b64(&t.payload().replace("198.51.100.7", "203.0.113.9"))),
            format!("fcfw1.{}.{mac}", b64(&t.payload().replace("1700000000", "1900000000"))),
            format!("fcfw2.{rest}"),
            rest.to_string(),
            format!("fcfw1.{rest}.x"),
            format!("fcfw1.{rest}").replace(mac, &"0".repeat(64)),
            format!("fcfw1.{}", &rest[..rest.len() - 2]),
            "fcfw1".to_string(),
            "fcfw1..".to_string(),
            String::new(),
            "fcfw1.!!!.zz".to_string(),
            format!("fcfw1.{}.{}", b64("1|a|b"), waf.mac(&format!("{TOKEN_MAC}1|a|b"))),
            format!("fcfw1.{}.{}", b64("1|s|h|not-an-ip|1|n"), waf.mac(&format!("{TOKEN_MAC}1|s|h|not-an-ip|1|n"))),
            format!("fcfw1.{}.{}", b64("2|s|h|192.0.2.1|1|n"), waf.mac(&format!("{TOKEN_MAC}2|s|h|192.0.2.1|1|n"))),
            format!("fcfw1.{}.{}", b64("1|s|h|192.0.2.1|1|n|extra"), waf.mac(&format!("{TOKEN_MAC}1|s|h|192.0.2.1|1|n|extra"))),
            format!("{sealed}{}", "A".repeat(MAX_RESPONSE)),
        ] {
            assert_eq!(Token::open(&waf, &forged), None, "{forged}");
        }
    }

    #[test]
    fn nothing_else_signed_with_the_fleet_key_passes_for_a_token_and_back() {
        let waf = Waf::new();
        let ip = visitor();
        let zone_ticket = challenge::Ticket::at("zone1", ip, CHROME, false, Level::Medium).seal(&waf);
        let widget_ticket = WidgetTicket::at(&"a".repeat(32), SHOP, ip, CHROME, false, Level::Medium, 1_700_000_000).seal(&waf);
        let clearance = waf.clearance_token("zone1", ip);
        let tok = token(&waf, &"a".repeat(32), SHOP, 1_700_000_000);
        // as a widget token: the zone's puzzle, the widget's puzzle, a clearance cookie, and the same MACs rewrapped
        for other in [zone_ticket.clone(), widget_ticket.clone(), clearance.clone(), format!("fcfw1.{zone_ticket}"), format!("fcfw1.{}", widget_ticket.trim_start_matches("fcfwt1."))] {
            assert_eq!(Token::open(&waf, &other), None, "{other}");
        }
        let (_, clear_mac) = clearance.split_once('.').unwrap();
        let clearance_payload = format!("zone1|{ip}|{}", clearance.split_once('.').unwrap().0);
        assert_eq!(Token::open(&waf, &format!("fcfw1.{}.{clear_mac}", b64(&clearance_payload))), None);
        // and the other way: a token is neither puzzle, nor a clearance (whose MAC covers zone|ip|expiry)
        assert_eq!(challenge::Ticket::open(&waf, &tok), None);
        assert_eq!(challenge::Ticket::open(&waf, tok.trim_start_matches("fcfw1.")), None);
        assert_eq!(WidgetTicket::open(&waf, &tok), None);
        assert_eq!(WidgetTicket::open(&waf, &format!("fcfwt1.{}", tok.trim_start_matches("fcfw1."))), None);
        assert_eq!(Token::open(&waf, &format!("fcfw1.{}", tok.trim_start_matches("fcfw1."))).is_some(), true);
        let tok_mac = tok.rsplit_once('.').unwrap().1;
        let expiry = unix_now() + 600;
        assert!(!waf.mac_ok(&format!("zone1|{ip}|{expiry}"), tok_mac));
        // the widget's puzzle is no zone puzzle either (it would earn a clearance cookie at the zone's verify)
        assert_eq!(challenge::Ticket::open(&waf, &widget_ticket), None);
        assert_eq!(challenge::Ticket::open(&waf, widget_ticket.trim_start_matches("fcfwt1.")), None);
        assert_eq!(WidgetTicket::open(&waf, &format!("fcfwt1.{zone_ticket}")), None);
    }

    #[tokio::test]
    async fn a_token_as_a_clearance_cookie_does_not_pass_the_zones_challenge() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        store.update_setting(&zone, "security_level", json!("under_attack")).unwrap();
        let waf = Waf::new();
        let ip = visitor();
        let snap = store.snapshot();
        let zs = snap.find_zone("example.com").unwrap();
        let tok = token(&waf, &"a".repeat(32), "example.com", unix_now());
        let tok_mac = tok.rsplit_once('.').unwrap().1.to_string();
        let with_cookie = |value: &str| crate::expr::ReqInfo {
            ip: Some(ip),
            host: "example.com".into(),
            path: "/".into(),
            method: "GET".into(),
            headers: vec![("cookie".into(), format!("{}={value}", super::super::waf::CLEARANCE_COOKIE))],
            ..Default::default()
        };
        let challenged = |value: &str| matches!(waf.check(zs, &with_cookie(value), None, "ray"), super::super::waf::Verdict::Challenge { .. });
        assert!(!challenged(&waf.clearance_token(&zone, ip)), "a real clearance passes");
        assert!(challenged(&tok));
        assert!(challenged(&format!("{}.{tok_mac}", unix_now() + 600)));
        assert!(challenged(tok.trim_start_matches("fcfw1.")));
    }

    #[tokio::test]
    async fn a_token_is_checked_once_for_its_widget_its_host_and_its_time() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let tokens = Replay::new(100);
        let now = 1_700_000_000;
        let tok = token(&waf, &w.id, SHOP, now);
        let v = check(&store, &waf, &tokens, &input(&secret, &tok), now + 10);
        assert!(v.success, "{v:?}");
        assert_eq!(v.json(), json!({ "success": true, "error-codes": [], "challenge_ts": "2023-11-14T22:13:20.000Z", "hostname": SHOP }));
        // the same token again: refused, as a duplicate
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &tok), now + 11).errors, vec!["timeout-or-duplicate"]);
        // the same payload written another way (the MAC in upper case) is the same token
        let (head, mac) = tok.rsplit_once('.').unwrap();
        let upper = format!("{head}.{}", mac.to_ascii_uppercase());
        assert!(Token::open(&waf, &upper).is_some());
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &upper), now + 12).errors, vec!["timeout-or-duplicate"]);

        // five minutes, no more; and not from the future
        let old = token(&waf, &w.id, SHOP, now);
        assert!(check(&store, &waf, &tokens, &input(&secret, &old), now + TOKEN_SECS).success);
        let older = token(&waf, &w.id, SHOP, now);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &older), now + TOKEN_SECS + 1).errors, vec!["timeout-or-duplicate"]);
        let ahead = token(&waf, &w.id, SHOP, now + 60);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &ahead), now).errors, vec!["timeout-or-duplicate"]);

        // a host the widget does not list (or no longer lists)
        let elsewhere = token(&waf, &w.id, "www.example.com", now);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &elsewhere), now).errors, vec!["invalid-input-response"]);
        let fresh = token(&waf, &w.id, SHOP, now);
        store.save_challenge_widget_async(Some(&w.id), json!({ "domains": ["www.example.com"] }), None).await.unwrap();
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &fresh), now).errors, vec!["invalid-input-response"]);
        let www = token(&waf, &w.id, "www.example.com", now);
        assert!(check(&store, &waf, &tokens, &input(&secret, &www), now).success, "the stored secret still works after the change");

        // a token of another widget, checked with this widget's secret, and the other way
        let (other_secret, other_kept) = new_secret().unwrap();
        let other = store.save_challenge_widget_async(None, json!({ "name": "other", "domains": ["www.example.com"] }), Some(other_kept)).await.unwrap();
        let theirs = token(&waf, &other.id, "www.example.com", now);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &theirs), now).errors, vec!["invalid-input-response"]);
        assert!(check(&store, &waf, &tokens, &input(&other_secret, &theirs), now).success, "not spent by the wrong secret");
        let ours = token(&waf, &w.id, "www.example.com", now);
        assert_eq!(check(&store, &waf, &tokens, &input(&other_secret, &ours), now).errors, vec!["invalid-input-response"]);
        assert!(check(&store, &waf, &tokens, &input(&secret, &ours), now).success);

        // signed by another fleet
        let foreign = token(&Waf::new(), &w.id, "www.example.com", now);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &foreign), now).errors, vec!["invalid-input-response"]);

        // a deleted widget's secret names nothing
        store.delete_challenge_widget_async(&w.id).await.unwrap();
        let after = token(&waf, &w.id, "www.example.com", now);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &after), now).errors, vec!["invalid-input-secret"]);
    }

    #[tokio::test]
    async fn without_the_secret_nothing_about_a_token_or_a_sitekey_is_told() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let tokens = Replay::new(100);
        let now = 1_700_000_000;
        let tok = token(&waf, &w.id, SHOP, now);
        for wrong in ["test-secret", "", &secret[..secret.len() - 1], &format!("{secret}0"), &secret.to_ascii_uppercase(), &format!(" {secret}"), &"x".repeat(MAX_SECRET + 1)] {
            for response in [tok.as_str(), "garbage", "fcfw1.x.y"] {
                let v = check(&store, &waf, &tokens, &VerifyInput { secret: Some(wrong.to_string()).filter(|s| !s.is_empty()), response: Some(response.into()), remoteip: None }, now);
                let expected = if wrong.is_empty() { vec!["missing-input-secret"] } else { vec!["invalid-input-secret"] };
                assert_eq!((v.success, v.errors.clone(), v.sitekey.clone()), (false, expected, None), "{wrong} {response}");
                assert_eq!(v.json().as_object().unwrap().len(), 2, "no time or host name on a failure");
            }
        }
        // the token was not spent by any of that
        assert!(check(&store, &waf, &tokens, &input(&secret, &tok), now).success);
        // what is missing
        let none = VerifyInput::default();
        assert_eq!(check(&store, &waf, &tokens, &none, now).errors, vec!["missing-input-secret", "missing-input-response"]);
        let no_response = VerifyInput { secret: Some(secret.clone()), ..Default::default() };
        assert_eq!(check(&store, &waf, &tokens, &no_response, now).errors, vec!["missing-input-response"]);
    }

    #[tokio::test]
    async fn malformed_tokens_of_every_sort_are_refused() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let tokens = Replay::new(100);
        let now = 1_700_000_000;
        let good = token(&waf, &w.id, SHOP, now);
        let zone_ticket = challenge::Ticket::at("zone1", visitor(), CHROME, false, Level::Medium).seal(&waf);
        let widget_ticket = WidgetTicket::at(&w.id, SHOP, visitor(), CHROME, false, Level::Medium, now).seal(&waf);
        for bad in [
            "x".to_string(),
            "fcfw1".to_string(),
            "fcfw1.".to_string(),
            "fcfw1..".to_string(),
            good.replace("fcfw1.", "fcfw1.A"),
            good[..good.len() - 1].to_string(),
            format!("{good}0"),
            format!("{good}.0"),
            good.replace('.', "_"),
            format!(" {good}"),
            "\u{0}".repeat(64),
            "é".repeat(500),
            "A".repeat(MAX_RESPONSE + 1),
            zone_ticket,
            widget_ticket,
            waf.clearance_token("zone1", visitor()),
        ] {
            assert_eq!(check(&store, &waf, &tokens, &input(&secret, &bad), now).errors, vec!["invalid-input-response"], "{bad}");
        }
        assert!(check(&store, &waf, &tokens, &input(&secret, &good), now).success);
    }

    #[tokio::test]
    async fn the_address_is_checked_when_the_backend_gives_one() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let tokens = Replay::new(100);
        let now = 1_700_000_000;
        let with_ip = |tok: &str, ip: &str| VerifyInput { remoteip: Some(ip.into()), ..input(&secret, tok) };
        let a = token(&waf, &w.id, SHOP, now);
        assert_eq!(check(&store, &waf, &tokens, &with_ip(&a, "203.0.113.9"), now).errors, vec!["invalid-input-response"]);
        assert!(check(&store, &waf, &tokens, &with_ip(&a, "198.51.100.7"), now).success, "not spent by the mismatch");
        let b = token(&waf, &w.id, SHOP, now);
        assert!(check(&store, &waf, &tokens, &with_ip(&b, "::ffff:198.51.100.7"), now).success, "the same address in IPv6 form");
        let c = token(&waf, &w.id, SHOP, now);
        assert_eq!(check(&store, &waf, &tokens, &with_ip(&c, "not-an-address"), now).errors, vec!["bad-request"]);
        assert!(check(&store, &waf, &tokens, &input(&secret, &c), now).success, "without remoteip the address is not asked about");
    }

    #[test]
    fn the_replay_memory_is_bounded_and_refuses_rather_than_forgets() {
        let r = Replay::new(3);
        assert_eq!(r.first_use("a", 100, 0), Use::First);
        assert_eq!(r.first_use("a", 100, 0), Use::Again);
        assert_eq!(r.first_use("b", 10, 0), Use::First);
        assert_eq!(r.first_use("c", 100, 0), Use::First);
        // full of unexpired entries: nothing is forgotten to make room
        assert_eq!(r.first_use("d", 100, 5), Use::Full);
        assert_eq!(r.len(), 3);
        assert_eq!(r.first_use("a", 100, 5), Use::Again);
        // once one has expired, it makes room
        assert_eq!(r.first_use("d", 100, 11), Use::First);
        assert_eq!(r.len(), 3);
        assert!(!r.contains("b") && r.contains("d") && r.contains("a"));
        for i in 0..1000 {
            let _ = r.first_use(&format!("k{i}"), 50, 200);
        }
        assert!(r.len() <= 3);
    }

    #[tokio::test]
    async fn a_full_replay_memory_fails_closed() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let tokens = Replay::new(1);
        let now = 1_700_000_000;
        assert!(check(&store, &waf, &tokens, &input(&secret, &token(&waf, &w.id, SHOP, now)), now).success);
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &token(&waf, &w.id, SHOP, now)), now).errors, vec!["internal-error"]);
        // after the first one's time, there is room again
        assert!(check(&store, &waf, &tokens, &input(&secret, &token(&waf, &w.id, SHOP, now + 400)), now + 400).success);
    }

    #[test]
    fn siteverify_takes_json_or_a_form_and_nothing_ambiguous() {
        let want = VerifyInput { secret: Some("test-secret".into()), response: Some("fcfw1.a.b".into()), remoteip: Some("192.0.2.1".into()) };
        let json_body = br#"{"secret":"test-secret","response":"fcfw1.a.b","remoteip":"192.0.2.1","idempotency_key":"x"}"#;
        assert_eq!(parse_verify("application/json", json_body), Some(want.clone()));
        assert_eq!(parse_verify("application/x-www-form-urlencoded", b"secret=test-secret&response=fcfw1.a.b&remoteip=192.0.2.1"), Some(want.clone()));
        assert_eq!(parse_verify("application/x-www-form-urlencoded", b"secret=test%2Dsecret&response=fcfw1.a.b&remoteip=192.0.2.1&"), Some(want));
        assert_eq!(parse_verify("application/x-www-form-urlencoded", b"secret=&response="), Some(VerifyInput::default()), "empty is missing");
        assert_eq!(parse_verify("application/json", br#"{"secret":null}"#), Some(VerifyInput::default()));
        for (media, body) in [
            ("application/x-www-form-urlencoded", &b"secret=a&secret=b"[..]),
            ("application/x-www-form-urlencoded", &b"secret=%ff"[..]),
            ("application/x-www-form-urlencoded", &b"\xff"[..]),
            ("application/json", &br#"{"secret":1}"#[..]),
            ("application/json", &br#"{"response":["x"]}"#[..]),
            ("application/json", &br#"["x"]"#[..]),
            ("application/json", &b"not json"[..]),
            ("multipart/form-data", &b"--x"[..]),
            ("text/plain", &b"secret=a"[..]),
            ("", &b"secret=a"[..]),
        ] {
            assert_eq!(parse_verify(media, body), None, "{media} {}", String::from_utf8_lossy(body));
        }
    }

    #[tokio::test]
    async fn the_puzzle_is_for_a_proxied_host_of_the_widget_only() {
        let (store, w, _) = site().await;
        let waf = Waf::new();
        let now = 1_700_000_000;
        let h = chrome_headers();
        let cfg = ticket_config(&store, &waf, &w.id, &at(SHOP, &h, 0), now).unwrap();
        let t = WidgetTicket::open(&waf, cfg["t"].as_str().unwrap()).unwrap();
        assert_eq!((t.sitekey.as_str(), t.host.as_str(), t.ip, t.bits, t.click, t.level), (w.id.as_str(), SHOP, visitor(), 19, false, Level::Medium));
        assert_eq!(t.step(), Some(Step::FIRST));
        assert_eq!(cfg["s"], format!("{STAGE_BASE}/{}", cfg["t"].as_str().unwrap()));
        assert_eq!(cfg["k"].as_str(), t.check(&waf).map(|p| p.reg).as_deref());
        assert_eq!(t.ua, challenge::ua_digest(CHROME));
        // an unknown sitekey, a host the widget does not list, a host that is not proxied, a name of no zone: all alike
        for (key, host) in [("b".repeat(32), SHOP), (w.id.clone(), "www.example.com"), (w.id.clone(), "direct.example.com"), (w.id.clone(), "shop.example.net"), ("short".into(), SHOP), (w.id.to_ascii_uppercase(), SHOP)] {
            assert_eq!(ticket_config(&store, &waf, &key, &at(host, &h, 0), now), Err("not_allowed"), "{key} {host}");
        }
        // a doubtful address clicks; the zone's level counts, but never below medium
        assert_eq!(ticket_config(&store, &waf, &w.id, &at(SHOP, &h, 90), now).unwrap()["c"], json!(true));
        let zone = store.snapshot().find_zone(SHOP).unwrap().zone.id.clone();
        store.update_setting(&zone, "security_level", json!("off")).unwrap();
        let off = ticket_config(&store, &waf, &w.id, &at(SHOP, &h, 90), now).unwrap();
        assert_eq!((WidgetTicket::open(&waf, off["t"].as_str().unwrap()).unwrap().bits, off["c"].clone()), (19, json!(true)));
        store.update_setting(&zone, "security_level", json!("under_attack")).unwrap();
        let hard = ticket_config(&store, &waf, &w.id, &at(SHOP, &h, 0), now).unwrap();
        assert_eq!(WidgetTicket::open(&waf, hard["t"].as_str().unwrap()).unwrap().level, Level::UnderAttack);
        assert_eq!(widget_level(Level::Off), Level::Medium);
        assert_eq!(widget_level(Level::Low), Level::Medium);
        assert_eq!(widget_level(Level::High), Level::High);
        // the widget's own difficulty on top
        assert_eq!(widget_level_for(Level::Off, "high"), Level::High);
        assert_eq!(widget_level_for(Level::UnderAttack, "high"), Level::UnderAttack);
        assert_eq!(widget_level_for(Level::Low, "max"), Level::UnderAttack);
        assert_eq!(widget_level_for(Level::High, "auto"), Level::High);
    }

    #[tokio::test]
    async fn a_browser_that_passes_gets_a_token_its_backend_accepts_once() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let (tickets, tokens) = (Replay::new(100), Replay::new(100));
        let now = unix_now();
        let h = chrome_headers();
        // (a ticket of the build before: those of now go through answer_step)
        let sealed = WidgetTicket::at(&w.id, SHOP, visitor(), CHROME, false, Level::Medium, now).seal(&waf);
        let n = solve(&waf, &sealed);
        let (status, r) = body_json(judge(&waf, &store, &tickets, &at(SHOP, &h, 0), &person(&waf, &sealed, n, "auto"), "ray", now + 1)).await;
        assert_eq!((status, r["ok"].clone()), (StatusCode::OK, json!(true)), "{r}");
        let tok = r["token"].as_str().unwrap().to_string();
        let v = check(&store, &waf, &tokens, &VerifyInput { remoteip: Some("198.51.100.7".into()), ..input(&secret, &tok) }, now + 2);
        assert_eq!((v.success, v.hostname.as_deref()), (true, Some(SHOP)), "{v:?}");
        assert_eq!(check(&store, &waf, &tokens, &input(&secret, &tok), now + 3).errors, vec!["timeout-or-duplicate"]);
        // the puzzle is spent: answering it again gets no second token
        let (status, r) = body_json(judge(&waf, &store, &tickets, &at(SHOP, &h, 0), &person(&waf, &sealed, n, "auto"), "ray", now + 4)).await;
        assert_eq!((status, r["code"].clone()), (StatusCode::FORBIDDEN, json!("used")));
    }

    /// Tickets of now: one script for who is not doubted, a click and what follows it for the rest.
    #[tokio::test]
    async fn a_check_goes_from_script_to_script() {
        let (store, w, secret) = site().await;
        let waf = Waf::new();
        let (tickets, tokens) = (Replay::new(100), Replay::new(100));
        let now = unix_now();
        let h = chrome_headers();
        let send = |sealed: &str, when: u64, change: &dyn Fn(&mut Value)| {
            let ticket = WidgetTicket::open(&waf, sealed).unwrap();
            let plan = ticket.check(&waf).unwrap();
            let mut report = check::persons_report(&plan, sealed, ticket.bits, &person(&waf, sealed, 0, "auto")["s"]);
            change(&mut report);
            let body = plan.seal_report(&report, None);
            let a = Answer { ticket: &ticket, sealed, tag: &plan.tag, tag_first: plan.tag_first, body: &body };
            body_json(answer_step(&waf, &store, &tickets, &at(SHOP, &h, 0), &a, "ray", when))
        };
        let fresh = |click: bool| {
            let mut t = WidgetTicket::begin(&w.id, SHOP, visitor(), CHROME, click, Level::Medium, now);
            t.bits = 8;
            t.seal(&waf)
        };
        let next = |r: &Value| r["more"].as_str().unwrap_or_else(|| panic!("{r}")).strip_prefix(&format!("{STAGE_BASE}/")).unwrap().to_string();
        let step = |sealed: &str| WidgetTicket::open(&waf, sealed).unwrap().step().unwrap();
        // nothing to doubt: one script, seen by nobody
        let sealed = fresh(false);
        let (status, r) = send(&sealed, now + 1, &|_| ()).await;
        assert_eq!(status, StatusCode::OK, "{r}");
        assert!(check(&store, &waf, &tokens, &input(&secret, r["token"].as_str().unwrap()), now + 2).success);
        assert_eq!(send(&sealed, now + 2, &|_| ()).await.1["code"], "used");
        // a click is asked for: a script of its own, with time for a person
        let click = next(&send(&fresh(true), now, &|_| ()).await.1);
        assert_eq!(step(&click), Step { kind: Kind::Click, round: 0, moved: true, clicked: false });
        assert!(send(&click, now + 40, &|_| ()).await.1["token"].is_string());
        // by the keyboard: the browser is looked at once more, nothing is asked
        let click = next(&send(&fresh(true), now, &|_| ()).await.1);
        let keyed = send(&click, now, &|r| r["c"] = json!({ "trusted": true, "dt": 1200, "detail": 0, "pt": "", "x": 0, "y": 0, "hold": -1, "ctr": false })).await.1;
        let last = next(&keyed);
        assert_eq!((step(&last).kind, step(&last).clicked), (Kind::Machine, true));
        assert!(send(&last, now, &|_| ()).await.1["token"].is_string());
        // a click made by a script is none
        let click = next(&send(&fresh(true), now, &|_| ()).await.1);
        assert_eq!(send(&click, now, &|r| r["c"]["trusted"] = json!(false)).await.1["code"], "untrusted_click");
        // late: begun again with a new script, but not for ever
        let mut sealed = fresh(false);
        for round in 1..check::ROUNDS {
            let r = send(&sealed, now + 400 * u64::from(round), &|_| ()).await.1;
            sealed = next(&r);
            assert_eq!(step(&sealed).round, round);
        }
        let r = send(&sealed, now + 400 * u64::from(check::ROUNDS), &|_| ()).await.1;
        assert_eq!(r["code"], "expired", "{r}");
        // an engine that gets half its questions wrong is none
        let r = send(&fresh(false), now, &|r| r["q"] = Value::Null).await.1;
        assert_eq!(r["code"], "automated", "{r}");
    }

    #[tokio::test]
    async fn a_second_script_may_follow_and_a_ticket_of_before_is_stale() {
        let (store, w, _) = site().await;
        let waf = Waf::new();
        let tickets = Replay::new(100);
        let now = unix_now();
        let h = chrome_headers();
        let mut t = WidgetTicket::at(&w.id, SHOP, visitor(), CHROME, true, Level::Medium, now);
        t.bits = 8;
        t.nonce.replace_range(..1, "u");
        let sealed = t.seal(&waf);
        let n = solve(&waf, &sealed);
        let (status, r) = body_json(judge(&waf, &store, &tickets, &at(SHOP, &h, 0), &person(&waf, &sealed, n, "click"), "ray", now)).await;
        assert_eq!((status, r["ok"].clone()), (StatusCode::OK, json!(false)), "{r}");
        let more = r["more"].as_str().unwrap().strip_prefix(&format!("{STAGE_BASE}/")).unwrap().to_string();
        let next = WidgetTicket::open(&waf, &more).unwrap();
        assert_eq!(r["k"].as_str(), next.plan(&waf).map(|p| p.reg).as_deref());
        assert!(next.clicked_before() && !next.click && next.host == SHOP && next.stage() == Some(super::super::poly::Stage::Second));
        // the second answer: a click before settles doubt now
        let n = solve(&waf, &more);
        let mut doubtful = person(&waf, &more, n, "auto");
        doubtful["s"]["cdp"] = json!(true);
        let (_, r) = body_json(judge(&waf, &store, &tickets, &at(SHOP, &h, 0), &doubtful, "ray", now)).await;
        assert!(r["token"].is_string(), "{r}");
        // a ticket of the pages of before
        let mut old = WidgetTicket::at(&w.id, SHOP, visitor(), CHROME, false, Level::Medium, now);
        old.nonce.replace_range(..1, "p");
        let old = old.seal(&waf);
        let (_, r) = body_json(judge(&waf, &store, &tickets, &at(SHOP, &h, 0), &person(&waf, &old, 0, "auto"), "ray", now)).await;
        assert_eq!(r["code"], "stale");
    }

    #[tokio::test]
    async fn a_puzzle_answered_wrongly_or_elsewhere_gets_no_token() {
        let (store, w, _) = site().await;
        let waf = Waf::new();
        let tickets = Replay::new(100);
        let now = unix_now();
        let h = chrome_headers();
        let fresh = |threat: i64| {
            let sealed = WidgetTicket::at(&w.id, SHOP, visitor(), CHROME, threat > 80, Level::Medium, now).seal(&waf);
            let n = solve(&waf, &sealed);
            (sealed, n)
        };
        let judge_at = |headers: &HeaderMap, ip: IpAddr, host: &str, report: &Value, when: u64| {
            judge(&waf, &store, &tickets, &Visitor { ip, ssl: true, host, headers, threat: 0, ja4: None }, report, "ray", when)
        };
        let code = |r: (StatusCode, Value)| r.1["code"].as_str().unwrap_or_default().to_string();

        let (sealed, n) = fresh(0);
        let wrong = (0u64..).find(|m| !challenge::work_done(&sealed, *m, 17)).unwrap();
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, wrong, "auto"), now)).await), "bad_work");
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "auto"), now + TICKET_SECS + 1)).await), "expired");
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "auto"), now - 60)).await), "expired", "from the future");
        assert_eq!(code(body_json(judge_at(&h, "203.0.113.9".parse().unwrap(), SHOP, &person(&waf, &sealed, n, "auto"), now)).await), "other_visitor");
        let mut other_ua = h.clone();
        other_ua.insert(header::USER_AGENT, HeaderValue::from_static("curl/8"));
        assert_eq!(code(body_json(judge_at(&other_ua, visitor(), SHOP, &person(&waf, &sealed, n, "auto"), now)).await), "other_visitor");
        assert_eq!(code(body_json(judge_at(&h, visitor(), "direct.example.com", &person(&waf, &sealed, n, "auto"), now)).await), "other_host");
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, "fcfwt1.x.y", n, "auto"), now)).await), "bad_ticket");
        let zone_ticket = challenge::Ticket::at("zone1", visitor(), CHROME, false, Level::Medium).seal(&waf);
        let zone_n = solve(&waf, &zone_ticket);
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &zone_ticket, zone_n, "auto"), now)).await), "bad_ticket");
        // none of that spent the puzzle; automation does
        let mut bot = person(&waf, &sealed, n, "auto");
        bot["s"]["wd"] = json!(true);
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &bot, now)).await), "webdriver");
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "auto"), now)).await), "used");

        // doubt asks for a click, which does not spend the puzzle; a real click then passes
        let (sealed, n) = fresh(0);
        let mut doubtful = person(&waf, &sealed, n, "auto");
        doubtful["s"]["cdp"] = json!(true);
        let (status, r) = body_json(judge_at(&h, visitor(), SHOP, &doubtful, now)).await;
        assert_eq!((status, r["need"].clone()), (StatusCode::OK, json!("click")));
        let mut clicked = person(&waf, &sealed, n, "click");
        clicked["s"]["cdp"] = json!(true);
        let (_, r) = body_json(judge_at(&h, visitor(), SHOP, &clicked, now)).await;
        assert_eq!(r["ok"], json!(true), "{r}");
        // an untrusted click fails, and spends the puzzle
        let (sealed, n) = fresh(0);
        let mut untrusted = person(&waf, &sealed, n, "click");
        untrusted["c"]["trusted"] = json!(false);
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &untrusted, now)).await), "untrusted_click");
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "click"), now)).await), "used");

        // a puzzle that asks for a click is not passed without one
        let (sealed, n) = fresh(90);
        assert_eq!(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "auto"), now)).await.1["need"], json!("click"));
        assert_eq!(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "click"), now)).await.1["ok"], json!(true));

        // a widget taken off the host since the puzzle was handed out
        let (sealed, n) = fresh(0);
        store.save_challenge_widget_async(Some(&w.id), json!({ "domains": ["www.example.com"] }), None).await.unwrap();
        assert_eq!(code(body_json(judge_at(&h, visitor(), SHOP, &person(&waf, &sealed, n, "auto"), now)).await), "not_allowed");
    }

    #[test]
    fn the_browser_says_when_it_comes_from_another_page() {
        let mut h = HeaderMap::new();
        assert!(!cross_site(&h, SHOP), "not a browser: judged by the challenge");
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(!cross_site(&h, SHOP));
        for site in ["cross-site", "same-site", "none"] {
            h.insert("sec-fetch-site", HeaderValue::from_static(site));
            assert!(cross_site(&h, SHOP), "{site}");
        }
        h.remove("sec-fetch-site");
        h.insert(header::ORIGIN, HeaderValue::from_static("https://shop.example.com"));
        assert!(!cross_site(&h, SHOP));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://shop.example.com:8443"));
        assert!(!cross_site(&h, SHOP));
        for origin in ["https://evil.example.net", "null", "https://shop.example.com.example.net", "not an origin"] {
            h.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
            assert!(cross_site(&h, SHOP), "{origin}");
        }
    }

    #[test]
    fn the_endpoints_are_known_by_their_exact_paths() {
        for e in ["challenge-platform/widget.js", "challenge-platform/widget/ticket", "challenge-platform/widget/verify", "challenge-platform/siteverify", "challenge-platform/widget/s/x.y", "challenge-platform/widget/v/a/b"] {
            assert!(handles(e), "{e}");
        }
        for e in ["challenge-platform/verify", "challenge-platform/fcf.js", "challenge-platform/ticket", "challenge-platform/widget", "challenge-platform/siteverify/", "challenge-platform/widget.js.map", "challenge-platform/widget/s", "challenge-platform/widget/sx/y", "challenge-platform/s/x"] {
            assert!(!handles(e), "{e}");
        }
        assert_eq!(query_param(Some("a=1&sitekey=abc"), "sitekey"), Some("abc"));
        assert_eq!(query_param(Some("xsitekey=abc"), "sitekey"), None);
        assert_eq!(query_param(None, "sitekey"), None);
        let js = script_text();
        assert!(js.contains("fcf-challenge-response") && js.contains("data-sitekey") && js.contains(TICKET_PATH) && js.contains(STAGE_BASE) && js.contains("fc-ring"));
    }

    /// The whole way, through the edge's `/cdn-cgi/` dispatch.
    #[tokio::test]
    async fn the_edge_serves_the_script_the_puzzle_and_siteverify() {
        let (store, w, secret) = site().await;
        let store = Arc::new(store);
        let cache = Arc::new(crate::edge::cache::Cache::new(1 << 20));
        let edge = Arc::new(Edge::new(store.clone(), cache, Arc::new(Waf::new()), vec![]).unwrap());
        let req = |method: &str, uri: &str, headers: &[(&str, &str)], body: &str| {
            let mut b = Request::builder().method(method).uri(uri);
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            b.body(full(body.to_string())).unwrap()
        };
        let call = |endpoint: &str, ssl: bool, ip: IpAddr, r: Request<Body>, host: &str| {
            let edge = edge.clone();
            let (endpoint, host) = (endpoint.to_string(), host.to_string());
            async move {
                let resp = edge.cdn_cgi(&endpoint, ip, ssl, r, &host, "ray").await.unwrap_or_else(|e| {
                    let mut resp = Response::new(full(String::new()));
                    *resp.status_mut() = StatusCode::from_u16(e.status).unwrap();
                    resp
                });
                let status = resp.status();
                let ct = resp.headers().get(header::CONTENT_TYPE).map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                (status, ct, String::from_utf8_lossy(&bytes).to_string())
            }
        };
        let (status, ct, js) = call("challenge-platform/widget.js", true, visitor(), req("GET", "/cdn-cgi/challenge-platform/widget.js", &[], ""), SHOP).await;
        assert_eq!((status, ct.as_str()), (StatusCode::OK, "text/javascript; charset=utf-8"));
        assert!(js.contains("\"fcf-challenge-response\""));

        let ticket_uri = format!("{TICKET_PATH}?sitekey={}", w.id);
        let (status, _, body) = call("challenge-platform/widget/ticket", true, visitor(), req("GET", &ticket_uri, &[("user-agent", CHROME), ("sec-fetch-site", "same-origin")], ""), SHOP).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let cfg: Value = serde_json::from_str(&body).unwrap();
        assert!(cfg["t"].as_str().unwrap().starts_with("fcfwt1."));
        let (status, _, body) = call("challenge-platform/widget/ticket", true, visitor(), req("GET", &ticket_uri, &[("user-agent", CHROME), ("sec-fetch-site", "cross-site")], ""), SHOP).await;
        assert!(status == StatusCode::FORBIDDEN && body.contains("cross_origin"), "{body}");
        let (status, _, _) = call("challenge-platform/widget/ticket", true, visitor(), req("GET", &ticket_uri, &[], ""), "www.example.com").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = call("challenge-platform/widget/ticket", true, visitor(), req("POST", &ticket_uri, &[], ""), SHOP).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // the ticket's own script: for this browser on this host only, afresh every time
        let sealed = cfg["t"].as_str().unwrap().to_string();
        let waf = &edge.waf;
        let stage_uri = format!("{STAGE_BASE}/{sealed}");
        let stage_endpoint = stage_uri.trim_start_matches("/cdn-cgi/").to_string();
        let page = [("user-agent", CHROME), ("sec-fetch-site", "same-origin")];
        let (status, ct, js) = call(&stage_endpoint, true, visitor(), req("GET", &stage_uri, &page, ""), SHOP).await;
        assert_eq!((status, ct.as_str()), (StatusCode::OK, "text/javascript; charset=utf-8"), "{js}");
        assert_ne!(js, call(&stage_endpoint, true, visitor(), req("GET", &stage_uri, &page, ""), SHOP).await.2);
        assert_eq!(call(&stage_endpoint, true, visitor(), req("GET", &stage_uri, &[("user-agent", "curl/8")], ""), SHOP).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&stage_endpoint, true, visitor(), req("GET", &stage_uri, &page, ""), "www.example.com").await.0, StatusCode::FORBIDDEN);

        // the answer: JSON only, same origin only, bounded, sealed as the script seals it
        let ticket = WidgetTicket::open(waf, &sealed).unwrap();
        let plan = ticket.check(waf).unwrap();
        let canonical = check::persons_report(&plan, &sealed, ticket.bits, &person(waf, &sealed, 0, "auto")["s"]);
        let report = plan.seal_report(&canonical, None).to_string();
        let answer_uri = plan.path(ANSWER_BASE, &sealed);
        let answer_endpoint = answer_uri.trim_start_matches("/cdn-cgi/").to_string();
        assert!(handles(&answer_endpoint) && handles(&stage_endpoint));
        let browser = [("user-agent", CHROME), ("content-type", "application/json"), ("accept-language", "en-US,en;q=0.9"), ("sec-ch-ua", "\"Chromium\";v=\"131\""), ("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "cors"), ("origin", "https://shop.example.com")];
        let as_text: Vec<(&str, &str)> = browser.iter().map(|(k, v)| if *k == "content-type" { (*k, "text/plain") } else { (*k, *v) }).collect();
        let (status, _, _) = call(&answer_endpoint, true, visitor(), req("POST", &answer_uri, &as_text, &report), SHOP).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let foreign: Vec<(&str, &str)> = browser.iter().map(|(k, v)| if *k == "origin" { (*k, "https://evil.example.net") } else { (*k, *v) }).collect();
        let (status, _, _) = call(&answer_endpoint, true, visitor(), req("POST", &answer_uri, &foreign, &report), SHOP).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = call(&answer_endpoint, true, visitor(), req("POST", &answer_uri, &browser, &"x".repeat(MAX_ANSWER + 1)), SHOP).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _, body) = call("challenge-platform/widget/verify", true, visitor(), req("POST", ANSWER_PATH, &browser, &report), SHOP).await;
        assert!(status == StatusCode::FORBIDDEN && body.contains("stale"), "the old way of answering: {body}");
        let (status, _, body) = call(&answer_endpoint, true, visitor(), req("POST", &answer_uri, &browser, &report), SHOP).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tok = serde_json::from_str::<Value>(&body).unwrap()["token"].as_str().unwrap().to_string();

        // siteverify: over HTTPS (or from the node itself), on a proxied host or the panel's, POST, bounded
        let form = format!("secret={secret}&response={tok}&remoteip=198.51.100.7");
        let backend: IpAddr = "203.0.113.20".parse().unwrap();
        let form_ct = [("content-type", "application/x-www-form-urlencoded")];
        let sv = "challenge-platform/siteverify";
        let (status, _, body) = call(sv, false, backend, req("POST", SITEVERIFY_PATH, &form_ct, &form), SHOP).await;
        assert!(status == StatusCode::FORBIDDEN && body.contains("bad-request"), "{body}");
        let (status, _, _) = call(sv, true, backend, req("POST", SITEVERIFY_PATH, &form_ct, &form), "unknown.example.net").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, body) = call(sv, true, backend, req("GET", SITEVERIFY_PATH, &form_ct, ""), SHOP).await;
        assert!(status == StatusCode::METHOD_NOT_ALLOWED && body.contains("bad-request"), "{body}");
        let (status, _, _) = call(sv, true, backend, req("POST", SITEVERIFY_PATH, &form_ct, &"a".repeat(MAX_SITEVERIFY + 1)), SHOP).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _, body) = call(sv, true, backend, req("POST", SITEVERIFY_PATH, &[("content-type", "text/plain")], &form), SHOP).await;
        assert!(status == StatusCode::BAD_REQUEST && body.contains("bad-request"), "{body}");
        let (status, ct, body) = call(sv, true, backend, req("POST", SITEVERIFY_PATH, &form_ct, &form), SHOP).await;
        assert_eq!((status, ct.as_str()), (StatusCode::OK, "application/json"));
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["success"].clone(), v["hostname"].clone()), (json!(true), json!(SHOP)), "{body}");
        let again = json!({ "secret": secret, "response": tok }).to_string();
        let (_, _, body) = call(sv, false, "127.0.0.1".parse().unwrap(), req("POST", SITEVERIFY_PATH, &[("content-type", "application/json")], &again), "www.example.com").await;
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({ "success": false, "error-codes": ["timeout-or-duplicate"] }));
    }
}
