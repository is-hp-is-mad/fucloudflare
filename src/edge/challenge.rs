//! The edge's own human check, in the manner of Cloudflare's challenge
//! platform: a page that proves work, looks at the browser, and (for a
//! managed challenge, or when the browser looks doubtful) asks for one click.
//!
//! 1. The page carries a signed ticket: zone, visitor address, a digest of
//!    the User-Agent, when it was issued, the work to do, whether a click is
//!    required. It is signed with the fleet's secret (any node checks it,
//!    nothing is stored).
//! 2. The ticket comes with a script of its own (super::check): it answers
//!    questions only a browser can, does some work, and writes down what the
//!    browser is like and what automation tends to give away:
//!    `navigator.webdriver`, the globals that Selenium, Playwright, Puppeteer,
//!    PhantomJS and others leave, a debugger protocol client asking for the
//!    stack of what is logged, patched native functions, a window without an
//!    outer frame, software WebGL, notification permissions that contradict
//!    each other, a User-Agent that differs from the one sent. For a click:
//!    was it a real (trusted) event, how soon after the box appeared, how did
//!    the pointer get there.
//! 3. `POST /cdn-cgi/challenge-platform/v/…` checks the ticket, the answers
//!    and the work, adds the request headers' story (client hints a Chromium
//!    browser sends, `Accept-Language`) and scores it all ([`decide`]). A
//!    clean browser passes at once; a doubtful one is asked to click, which
//!    is a ticket and a script of its own; an automated one fails. What real
//!    browsers show too (a virtual machine without a GPU, a remote desktop,
//!    privacy settings, DevTools open) only ever asks for a click: failing
//!    takes a sign of a driven or disguised browser. Passing sets the
//!    clearance cookie (HttpOnly, for this zone and address).

use super::check::{self, Kind, Step};
use super::waf::{Waf, CLEARANCE_COOKIE, CLEARANCE_COOKIE_JS};
use super::{bi, escape, full, Body, EdgeError, Lang, LANG_SCRIPT, PAGE_CSS, PAGE_MARK};
use base64::Engine;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{json, Value};
use std::net::IpAddr;

/// Where a page that is told to pass the check (a link in the JSON answer,
/// see [`for_script`]) can send the visitor: the check on its own, then back
/// to `?to=` (a path on the same site).
pub const PAGE_PATH: &str = "/cdn-cgi/challenge-platform/page";

/// A path on this site to send the visitor back to: one slash and no more
/// (`//host` and `/\host` are other sites to a browser), nothing a header
/// or a page could be split with.
pub fn same_site_path(to: &str) -> Option<&str> {
    (to.len() <= 2048 && same_site(to)).then_some(to)
}

/// The same, however long.
pub(super) fn same_site(to: &str) -> bool {
    to.starts_with('/') && !to.starts_with("//") && !to.starts_with("/\\") && !to.chars().any(|c| c.is_control() || c == '\\')
}

/// The value of `name` in a query, percent-decoded.
pub fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    let raw = query?.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))?;
    let raw = raw.replace('+', " ");
    percent_encoding::percent_decode_str(&raw).decode_utf8().ok().map(|v| v.into_owned())
}

/// The link to the check on its own page, coming back to `back`.
pub fn page_link(back: &str, click: bool) -> String {
    let back = same_site_path(back).unwrap_or("/");
    let to = percent_encoding::utf8_percent_encode(back, percent_encoding::NON_ALPHANUMERIC);
    format!("{PAGE_PATH}?to={to}{}", if click { "&c=1" } else { "" })
}

/// Where pages of before the per-ticket scripts sent their answer: refused as stale.
pub const VERIFY_PATH: &str = "/cdn-cgi/challenge-platform/verify";
/// Where a ticket's own script comes from: `…/s/<sealed ticket>`.
pub const SCRIPT_BASE: &str = "/cdn-cgi/challenge-platform/s";
/// Where a ticket's script sends its answer: `…/v/<tag>/<sealed>` or `…/v/<sealed>/<tag>` (see super::poly).
pub const ANSWER_BASE: &str = "/cdn-cgi/challenge-platform/v";
/// The longest a ticket may be answered in, however loaded the node and the network.
const TICKET_SECS: u64 = 1200;

/// The zone's security level (Cloudflare's names): who is challenged at all
/// (by the threat score of their address, see super::reputation), how much
/// work the browser does, and how much doubt it may leave before it has to
/// click or fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Off,
    Low,
    Medium,
    High,
    UnderAttack,
}

impl Level {
    pub fn of(setting: &str) -> Level {
        match setting {
            "off" | "essentially_off" => Level::Off,
            "low" => Level::Low,
            "high" => Level::High,
            "under_attack" => Level::UnderAttack,
            _ => Level::Medium,
        }
    }

    /// One letter for the level, as tickets carry it.
    pub(super) fn code(self) -> char {
        match self {
            Level::Off => 'o',
            Level::Low => 'l',
            Level::Medium => 'm',
            Level::High => 'h',
            Level::UnderAttack => 'u',
        }
    }

    pub(super) fn from_code(c: &str) -> Option<Level> {
        Some(match c {
            "o" => Level::Off,
            "l" => Level::Low,
            "m" => Level::Medium,
            "h" => Level::High,
            "u" => Level::UnderAttack,
            _ => return None,
        })
    }

    /// Work for a browser: the page hashes about a million times a second on
    /// a desktop and a few hundred thousand on a phone (the ticket's own
    /// blocks are hashed once), so 2^19 is half a second to two seconds.
    pub fn bits(self) -> u8 {
        match self {
            Level::Off | Level::Low => 18,
            Level::Medium => 19,
            Level::High => 20,
            Level::UnderAttack => 21,
        }
    }

    /// Steps of the browser probe (see super::probe).
    pub fn probe_steps(self) -> usize {
        match self {
            Level::Off | Level::Low => 6,
            Level::Medium => 8,
            Level::High => 10,
            Level::UnderAttack => 12,
        }
    }

    /// One level stricter (for an address that keeps failing).
    pub fn up(self) -> Level {
        match self {
            Level::Off | Level::Low => Level::Medium,
            Level::Medium => Level::High,
            Level::High | Level::UnderAttack => Level::UnderAttack,
        }
    }

    /// Doubt at or above which a browser is taken for automation.
    fn fail_score(self) -> u32 {
        match self {
            Level::Off | Level::Low => 7,
            Level::Medium => 5,
            Level::High => 4,
            Level::UnderAttack => 3,
        }
    }

    /// Doubt above which a click is asked for.
    fn click_above(self) -> u32 {
        match self {
            Level::Off | Level::Low => 2,
            _ => 0,
        }
    }

    /// Is a visitor with this threat score challenged, and must they click?
    /// (`None`: let through.)
    pub fn challenge(self, threat: i64) -> Option<bool> {
        match self {
            Level::Off => None,
            Level::Low => (threat >= 80).then_some(false),
            Level::Medium => (threat >= 50).then_some(threat >= 80),
            Level::High => (threat >= 25).then_some(threat >= 50),
            Level::UnderAttack => Some(threat >= 50),
        }
    }
}
/// The work of a script and the seconds its ticket has (before [`Pace`]
/// stretches them): the harder levels get more time, and who was too slow
/// gets less work each time it is begun again.
pub(super) fn terms(level: Level, step: Step) -> (u8, u32) {
    let bits = level.bits() - if step.kind == Kind::Machine && !step.clicked { 0 } else { 4 } - 2 * step.round.min(3);
    let secs = step.kind.secs();
    (bits.max(12), if step.kind == Kind::Click { secs } else { secs * [1, 2, 3][usize::from(bits.clamp(19, 21) - 19)] })
}

/// What a ticket that was answered too late is begun again with. After a
/// click, with the click: the same late ticket could be sent once more, and
/// one click is good for one pass.
pub(super) fn begun_again(step: Step) -> Option<Step> {
    (step.round + 1 < check::ROUNDS).then(|| Step { kind: if step.clicked { Kind::Click } else { step.kind }, clicked: false, ..step.again() })
}

/// The answer is small; anything larger is not ours.
const MAX_ANSWER: usize = 32 * 1024;

/// How the box looks (and moves) on the page, over a site's page and in the widget.
pub(super) const MARK_CSS: &str = include_str!("challenge-mark.css");

/// What the page, the injected script and the widget share (challenge-host.js), then `own`.
pub(super) fn host_script(own: &str) -> String {
    let css = serde_json::to_string(MARK_CSS).unwrap_or_else(|_| "\"\"".into()).replace('<', "\\u003c");
    format!("{}{own}", include_str!("challenge-host.js").replace("__FCF_MARK_CSS__", &css))
}

/// The challenge page's script (a ticket's own script follows it in the page).
fn page_script() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| host_script(include_str!("challenge-page.js")))
}

/// What is put into a site's pages (`/cdn-cgi/challenge-platform/fcf.js`).
fn injected() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| host_script(include_str!("challenge-inject.js")))
}

/// `/cdn-cgi/challenge-platform/fcf.js`.
pub fn injected_script() -> Response<Body> {
    let mut resp = Response::new(full(injected()));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=600"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    resp
}

/// Is the visitor at `ip` the one the check at `from` was made for? The
/// browser may have gone from one address family to the other in between
/// (from HTTP/3 to TCP): an address of the same family is another visitor's.
fn same_visitor(from: IpAddr, ip: IpAddr) -> bool {
    from == ip || from.is_ipv4() != ip.is_ipv4()
}

/// `/cdn-cgi/challenge-platform/ticket`: a ticket for passing quietly (no click asked).
pub fn ticket_answer(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, level: Level) -> Response<Body> {
    answer(StatusCode::OK, config(waf, zone_id, ip, ua, false, level, None))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What a ticket keeps of the User-Agent it was issued to.
pub(super) fn ua_digest(ua: &str) -> String {
    crate::release::sha256_hex(ua.as_bytes())[..16].to_string()
}

/// What the page is asked to do, signed.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticket {
    pub zone: String,
    pub ip: IpAddr,
    pub ua: String,
    pub issued: u64,
    pub bits: u8,
    pub click: bool,
    pub nonce: String,
    pub level: Level,
    /// How long it may be answered in, in seconds (see [`Pace`]).
    pub ttl: u32,
}

impl Ticket {
    #[cfg(test)]
    pub fn new(zone: &str, ip: IpAddr, ua: &str, click: bool) -> Ticket {
        Ticket::at(zone, ip, ua, click, Level::Medium)
    }

    #[cfg(test)]
    pub fn at(zone: &str, ip: IpAddr, ua: &str, click: bool, level: Level) -> Ticket {
        Ticket::once(zone, ip, ua, click, level, None)
    }

    /// The first ticket of a check. `once`: the rule it also answers for,
    /// one that challenges every time (see [`once_cookie`]).
    pub fn begin(zone: &str, ip: IpAddr, ua: &str, click: bool, level: Level, once: Option<&str>) -> Ticket {
        let first = Step::FIRST;
        Ticket {
            zone: zone.to_string(),
            ip,
            ua: ua_digest(ua),
            issued: now(),
            bits: terms(level, first).0,
            click,
            nonce: format!("{}{}{}", first.prefix(), random_hex(), once_suffix(once)),
            level,
            ttl: pace().secs(terms(level, first).1),
        }
    }

    /// Where in the check this ticket is; `None` for one of the build before.
    pub fn step(&self) -> Option<Step> {
        Step::of(&self.nonce)
    }

    /// The ticket of the script that comes next.
    pub fn next(&self, step: Step) -> Ticket {
        let once = self.once_rule().map(str::to_string);
        Ticket {
            nonce: format!("{}{}{}", step.prefix(), random_hex(), once_suffix(once.as_deref())),
            issued: now(),
            bits: terms(self.level, step).0,
            ttl: pace().secs(terms(self.level, step).1),
            ..self.clone()
        }
    }

    /// A ticket as the build before made them (nodes on it still do while an update is rolled out).
    #[cfg(test)]
    pub fn once(zone: &str, ip: IpAddr, ua: &str, click: bool, level: Level, once: Option<&str>) -> Ticket {
        let nonce = format!("v{}{}", random_hex(), once_suffix(once));
        Ticket { zone: zone.to_string(), ip, ua: ua_digest(ua), issued: now(), bits: level.bits(), click, nonce, level, ttl: pace().ttl(click) }
    }

    /// The ticket of the second script, after this one's was answered
    /// (`clicked`: with a click; that is remembered for the clearance).
    pub fn second(&self, clicked: bool) -> Ticket {
        let once = self.once_rule().map(str::to_string);
        Ticket {
            nonce: format!("w{}{}{}", if clicked || self.clicked_before() { 'm' } else { 'j' }, random_hex(), once_suffix(once.as_deref())),
            issued: now(),
            bits: self.bits.saturating_sub(4).max(8),
            click: false,
            ttl: pace().ttl(false),
            ..self.clone()
        }
    }

    /// Which script of the ticket this is; `None` for a ticket made for
    /// pages of before the per-ticket scripts (it is not answered any more).
    pub fn stage(&self) -> Option<super::poly::Stage> {
        match self.nonce.as_bytes().first() {
            Some(b'v' | b'u') => Some(super::poly::Stage::First),
            Some(b'w') => Some(super::poly::Stage::Second),
            _ => None,
        }
    }

    /// So long past its time (or from the future) that it is not even begun again.
    pub(super) fn gone(&self) -> bool {
        let t = now();
        self.issued > t + 5 || t.saturating_sub(self.issued) > TICKET_SECS
    }

    /// Past the time it may be answered in (or issued in the future)?
    pub fn expired(&self) -> bool {
        let t = now();
        let age = t.saturating_sub(self.issued);
        self.issued > t + 5 || age > u64::from(self.ttl) + 5 || age > TICKET_SECS
    }

    /// A second script's ticket after a first one answered with a click.
    pub fn clicked_before(&self) -> bool {
        self.nonce.starts_with("wm")
    }

    /// The rule that challenges every time this ticket also answers for.
    pub fn once_rule(&self) -> Option<&str> {
        self.nonce.split_once("-o").map(|(_, r)| r).filter(|r| rule_id_ok(r))
    }

    fn payload(&self) -> String {
        format!("3|{}|{}|{}|{}|{}|{}|{}|{}|{}", self.zone, self.ip, self.ua, self.issued, self.bits, self.click as u8, self.nonce, self.level.code(), self.ttl)
    }

    pub fn seal(&self, waf: &Waf) -> String {
        let payload = self.payload();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
        format!("{b64}.{}", waf.mac(&format!("challenge|{payload}")))
    }

    pub fn open(waf: &Waf, sealed: &str) -> Option<Ticket> {
        let (b64, mac) = sealed.split_once('.')?;
        let payload = String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64).ok()?).ok()?;
        if !waf.mac_ok(&format!("challenge|{payload}"), mac) {
            return None;
        }
        let f: Vec<&str> = payload.split('|').collect();
        // tickets of before (versions 1 and 2) open, to be told they are stale
        let (level, ttl) = match (f.len(), f.first().copied()) {
            (8, Some("1")) => (Level::Medium, 600),
            (9, Some("2")) => (Level::from_code(f[8])?, 600),
            (10, Some("3")) => (Level::from_code(f[8])?, f[9].parse().ok()?),
            _ => return None,
        };
        Some(Ticket {
            zone: f[1].to_string(),
            ip: f[2].parse().ok()?,
            ua: f[3].to_string(),
            issued: f[4].parse().ok()?,
            bits: f[5].parse().ok()?,
            click: f[6] == "1",
            nonce: f[7].to_string(),
            level,
            ttl,
        })
    }
}

/// Does `n` do the work the ticket asks for?
pub fn work_done(sealed: &str, n: u64, bits: u8) -> bool {
    let digest = ring::digest::digest(&ring::digest::SHA256, format!("{sealed}:{n}").as_bytes());
    let mut zeros = 0u32;
    for b in digest.as_ref() {
        zeros += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    zeros >= bits as u32
}

/// 11 random hex digits, for a nonce.
pub(super) fn random_hex() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..11].to_string()
}

fn once_suffix(once: Option<&str>) -> String {
    once.filter(|r| rule_id_ok(r)).map(|r| format!("-o{r}")).unwrap_or_default()
}

/// A rule id as it may go into a nonce (no `|`, nothing long).
fn rule_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// ---- how long a check waits ----

/// How long tickets last and how long a browser waits for the edge's
/// answer, by how loaded this node is (load average per CPU) and how slow
/// the visitors' network is now (an average of their handshake round
/// trips): a busy node or a slow network gets more time, not failures.
pub struct Pace {
    /// Round trip, in microseconds, averaged (0: none seen yet).
    rtt_us: std::sync::atomic::AtomicU64,
    /// Load average per CPU, in thousandths, and when it was read (seconds).
    load_milli: std::sync::atomic::AtomicU64,
    load_at: std::sync::atomic::AtomicU64,
}

/// The node's [`Pace`].
pub fn pace() -> &'static Pace {
    static P: Pace = Pace {
        rtt_us: std::sync::atomic::AtomicU64::new(0),
        load_milli: std::sync::atomic::AtomicU64::new(0),
        load_at: std::sync::atomic::AtomicU64::new(0),
    };
    &P
}

/// A round trip this slow is how a good network looks; more than it stretches the waits.
const PACE_RTT_OK_MS: f64 = 120.0;
/// Load per CPU from which a node counts as busy.
const PACE_LOAD_OK: f64 = 0.75;
/// The most the waits are stretched by.
const PACE_MAX: f64 = 5.0;

impl Pace {
    /// A visitor's handshake took `rtt` (one round trip).
    pub fn note_rtt(&self, rtt: std::time::Duration) {
        use std::sync::atomic::Ordering::Relaxed;
        let us = rtt.as_micros().min(10_000_000) as u64;
        let old = self.rtt_us.load(Relaxed);
        // an average that moves by an eighth of each sample
        let new = if old == 0 { us } else { old - old / 8 + us / 8 };
        self.rtt_us.store(new.max(1), Relaxed);
    }

    /// Load average (one minute) per CPU, read at most every 5 seconds.
    fn load(&self) -> f64 {
        use std::sync::atomic::Ordering::Relaxed;
        let t = now();
        if t.saturating_sub(self.load_at.load(Relaxed)) >= 5 {
            self.load_at.store(t, Relaxed);
            let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            let one = std::fs::read_to_string("/proc/loadavg").ok().and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()));
            if let Some(one) = one {
                self.load_milli.store((one / cpus * 1000.0) as u64, Relaxed);
            }
        }
        self.load_milli.load(Relaxed) as f64 / 1000.0
    }

    /// How much the waits are stretched now (1: not at all).
    pub fn factor(&self) -> f64 {
        Self::factor_of(self.load(), self.rtt_us.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1000.0)
    }

    fn factor_of(load: f64, rtt_ms: f64) -> f64 {
        let cpu = 1.0 + (load - PACE_LOAD_OK).clamp(0.0, 3.0);
        let net = (rtt_ms / PACE_RTT_OK_MS).clamp(1.0, 3.0);
        (cpu * net).min(PACE_MAX)
    }

    /// How long a ticket may be answered in, in seconds: more when a person has to click.
    pub fn ttl(&self, click: bool) -> u32 {
        Self::ttl_at(self.factor(), click)
    }

    /// `base` seconds, stretched.
    pub fn secs(&self, base: u32) -> u32 {
        ((f64::from(base) * self.factor()) as u64).min(TICKET_SECS) as u32
    }

    fn ttl_at(factor: f64, click: bool) -> u32 {
        let base = if click { 300.0 } else { 180.0 };
        ((base * factor) as u64).min(TICKET_SECS) as u32
    }

    /// How long a browser waits for a script or the edge's answer, in milliseconds.
    pub fn wait_ms(&self) -> u32 {
        (10_000.0 * self.factor()) as u32
    }
}

// ---- addresses that keep failing ----

/// Failures remembered per address (and IPv6 /64), for this long.
const STRIKE_SECS: u64 = 600;
/// Entries remembered at most; the oldest go first when full.
const STRIKE_CAP: usize = 50_000;

pub(super) fn strike_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
        v4 => v4,
    }
}

/// The two counts a failure goes into: the address's (shared by everyone
/// behind it: a VPN exit such as Cloudflare WARP, a carrier's NAT, an
/// office) and the visitor's own there (the address and its User-Agent).
fn strike_keys(ip: IpAddr, ua: &str) -> [String; 2] {
    let at = strike_key(ip).to_string();
    let own = format!("{at}|{}", ua_digest(ua));
    [at, own]
}

fn count(waf: &Waf, key: &str) -> u32 {
    let t = waf.strikes.lock().unwrap();
    t.get(key).filter(|(_, at)| now().saturating_sub(*at) < STRIKE_SECS).map_or(0, |(n, _)| *n)
}

/// Failed answers from the address in the last [`STRIKE_SECS`] (on this node).
pub fn strikes(waf: &Waf, ip: IpAddr) -> u32 {
    count(waf, &strike_key(ip).to_string())
}

/// Failed answers from this visitor (the address with this User-Agent) in the last [`STRIKE_SECS`].
pub fn own_strikes(waf: &Waf, ip: IpAddr, ua: &str) -> u32 {
    count(waf, &strike_keys(ip, ua)[1])
}

/// Count a failed answer, for the address and for the visitor.
pub fn strike(waf: &Waf, ip: IpAddr, ua: &str) {
    let mut t = waf.strikes.lock().unwrap();
    let now = now();
    for key in strike_keys(ip, ua) {
        if t.len() >= STRIKE_CAP {
            t.retain(|_, (_, at)| now.saturating_sub(*at) < STRIKE_SECS);
            if t.len() >= STRIKE_CAP {
                let oldest = t.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    t.remove(&k);
                }
            }
        }
        let e = t.entry(key).or_insert((0, now));
        if now.saturating_sub(e.1) >= STRIKE_SECS {
            e.0 = 0;
        }
        e.0 += 1;
        e.1 = now;
    }
}

/// A pass forgives the address (and the visitor).
pub fn forgive(waf: &Waf, ip: IpAddr, ua: &str) {
    let mut t = waf.strikes.lock().unwrap();
    for key in strike_keys(ip, ua) {
        t.remove(&key);
    }
}

/// The check a visitor gets after failures: from two at its address on it
/// has to click; from four the level is one stricter, from eight two. An
/// address many people share (a VPN exit, a carrier's NAT) fails often for
/// what others behind it do, so its count alone makes the level at most one
/// stricter; only the visitor's own failures there make it two.
pub fn escalate(level: Level, click: bool, at_address: u32, own: u32) -> (Level, bool) {
    let steps = |n: u32| match n {
        0..=3 => 0,
        4..=7 => 1,
        _ => 2,
    };
    let level = match steps(at_address).min(1).max(steps(own)) {
        0 => level,
        1 => level.up(),
        _ => level.up().up(),
    };
    (level, click || at_address >= 2 || own >= 2)
}

/// What the page (or the script injected into a site's pages) is told: the
/// sealed ticket, whether to ask for a click, where the ticket's own script
/// comes from and the key it registers under, and how long to wait for it
/// (the page carries the script in it). An address that keeps failing is
/// asked for more (see [`escalate`]).
pub fn config(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, level: Level, once: Option<&str>) -> Value {
    issue(waf, zone_id, ip, ua, click, level, once).0
}

/// The config and the ticket it is for.
fn issue(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, level: Level, once: Option<&str>) -> (Value, Ticket, String) {
    let (level, click) = escalate(level, click, strikes(waf, ip), own_strikes(waf, ip, ua));
    let ticket = Ticket::begin(zone_id, ip, ua, click, level, once);
    let sealed = ticket.seal(waf);
    let mut config = json!({
        "t": sealed,
        "s": format!("{SCRIPT_BASE}/{sealed}"),
        "k": name_of(waf, &ticket),
        "c": click,
        "w": pace().wait_ms(),
    });
    // the rule whose pass is good for one request: the page's script does not take another check for it
    if let Some(rule) = ticket.once_rule() {
        config["o"] = json!(rule);
    }
    (config, ticket, sealed)
}

/// The plan a ticket's script is made from (this node's own key).
fn check_of(waf: &Waf, ticket: &Ticket) -> Option<check::Plan> {
    check::Plan::of(waf, &ticket.nonce, ticket.level.probe_steps()).into_iter().next()
}

/// The name a ticket's script goes by with the page.
fn name_of(waf: &Waf, ticket: &Ticket) -> String {
    match check_of(waf, ticket) {
        Some(plan) => plan.reg,
        None => plan_of(waf, ticket).map(|p| p.reg).unwrap_or_default(),
    }
}

/// The same for a ticket of the build before.
fn plan_of(waf: &Waf, ticket: &Ticket) -> Option<super::poly::Plan> {
    super::poly::Plan::of(waf, &ticket.nonce, ticket.level, ticket.stage()?).into_iter().next()
}

/// A ticket's own script, made afresh (see super::poly), answering under `answer_base`.
pub(super) fn script_for(waf: &Waf, ticket: &Ticket, sealed: &str, answer_base: &str) -> Option<String> {
    if let Some(plan) = check_of(waf, ticket) {
        let path = plan.path(answer_base, sealed);
        return Some(check::script(&plan, &check::Job { sealed, bits: ticket.bits, path: &path, wait_ms: pace().wait_ms() }));
    }
    let plan = plan_of(waf, ticket)?;
    let path = plan.path(answer_base, sealed);
    let job = super::poly::Job { sealed, bits: ticket.bits, click: ticket.click, path: &path, wait_ms: pace().wait_ms() };
    Some(super::poly::script(&plan, &job))
}

/// A script as a response: never stored, never sniffed.
pub(super) fn script_response(js: String) -> Response<Body> {
    let mut resp = Response::new(full(js));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store, max-age=0"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    resp
}

/// `GET /cdn-cgi/challenge-platform/s/<sealed ticket>`: the ticket's own
/// script, for the visitor it was made for while it may be answered.
pub fn stage_script(waf: &Waf, ip: IpAddr, headers: &HeaderMap, sealed: &str) -> Response<Body> {
    let ua = &*super::header_text(headers, &header::USER_AGENT);
    let refuse = |status: StatusCode, code: &str| {
        let mut r = script_response(format!("/* {code} */"));
        *r.status_mut() = status;
        r
    };
    let Some(ticket) = Ticket::open(waf, sealed) else { return refuse(StatusCode::NOT_FOUND, "bad_ticket") };
    if !same_visitor(ticket.ip, ip) || ticket.ua != ua_digest(ua) {
        return refuse(StatusCode::FORBIDDEN, "other_visitor");
    }
    // (one that is only late still gets its script: the answer brings a new ticket, see [`answer_step`])
    if if ticket.step().is_some() { ticket.gone() } else { ticket.expired() } {
        return refuse(StatusCode::GONE, "expired");
    }
    if !may_fetch(&ticket.nonce, ticket.issued) {
        return refuse(StatusCode::GONE, "fetched");
    }
    match script_for(waf, &ticket, sealed, ANSWER_BASE) {
        Some(js) => script_response(js),
        None => refuse(StatusCode::GONE, "stale"),
    }
}

/// The answer to a request that is not a page load (fetch, XHR, an API
/// client): JSON instead of a page, with `fcf-mitigated: challenge` and what
/// the injected script needs to settle it without leaving the page. `back`
/// is the refused request's path and query: `page` in the answer is the
/// check on its own page, coming back there, for a page without the fcf
/// script (see docs/challenge.md).
#[allow(clippy::too_many_arguments)]
pub fn for_script(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, level: Level, ray: &str, once: Option<&str>, back: &str) -> Response<Body> {
    let body = json!({
        "success": false,
        "errors": [{ "code": 1020, "message": "a human check is needed: load the page in a browser, or pass the challenge" }],
        "challenge": config(waf, zone_id, ip, ua, click, level, once),
        "page": page_link(back, click),
        "ray": ray,
    });
    let mut resp = answer(StatusCode::FORBIDDEN, body);
    resp.headers_mut().insert("fcf-mitigated", HeaderValue::from_static("challenge"));
    resp.headers_mut().insert("fcf-challenge", HeaderValue::from_static(ANSWER_BASE));
    resp
}

/// Is this request a page load (rather than fetch / XHR / an API client)?
pub fn is_navigation(headers: &HeaderMap) -> bool {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !h("x-requested-with").is_empty() {
        return false;
    }
    match h("sec-fetch-mode") {
        // older browsers and plain clients: by what they accept
        "" => h("accept").is_empty() || h("accept").contains("text/html"),
        mode => mode == "navigate",
    }
}

/// The challenge page for a visitor of `zone_id`.
#[cfg(test)]
pub fn page(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, ray: &str, lang: Lang, colo: &str) -> Response<Body> {
    page_at(waf, zone_id, ip, ua, click, ray, lang, colo, Level::Medium, None, None, None)
}

/// The challenge page, at a security level. With `to`, it is the check on
/// its own ([`PAGE_PATH`]): once passed, the page goes there instead of
/// loading itself again. With `ask`, a risky visitor is asked to confirm on
/// the same page (super::pentestguard): the box is the one to tick, so there is
/// always one, and once it is passed a button goes on.
#[allow(clippy::too_many_arguments)]
pub fn page_at(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, ray: &str, lang: Lang, colo: &str, level: Level, once: Option<&str>, to: Option<&str>, ask: Option<&super::pentestguard::Ask>) -> Response<Body> {
    let (mut config, ticket, sealed) = issue(waf, zone_id, ip, ua, click || ask.is_some(), level, once);
    if let Some(to) = to.and_then(same_site_path) {
        config["r"] = json!(to);
    }
    // the page asks for what the ticket asks for (an address that keeps failing is asked to click)
    let click = ticket.click;
    // in a flood of requests the page names its script instead of bringing it: making one takes the edge some
    // milliseconds, and most of what floods never runs a page
    let brought = bring_script(now());
    if !brought {
        config["l"] = json!(true);
    }
    // in a <script> element: nothing in it may close the element
    let config = config.to_string().replace('<', "\\u003c");
    // the ticket's own script comes in the page (made so that it cannot close the element)
    let stage = if brought { script_for(waf, &ticket, &sealed, ANSWER_BASE).unwrap_or_default() } else { String::new() };
    let script = page_script();
    let (html_lang, lang) = match lang {
        Lang::En => ("en", "en"),
        Lang::Zh => ("zh-CN", "zh"),
    };
    let heading = if click { bi("请确认你是真人", "Verify you are human") } else { bi("正在检查你的浏览器", "Checking your browser") };
    let lead = if click {
        bi("在继续访问之前，请点一下下面的方框。", "Click the box below to continue.")
    } else {
        bi("这通常只需要一两秒，完成后会自动继续。", "This usually takes a second or two, and continues by itself.")
    };
    let (heading, lead, body, more_css) = match ask {
        Some(ask) => (super::pentestguard::Ask::title(), ask.statement(), "<body class=\"gd\"><main role=\"dialog\" aria-modal=\"true\">", super::pentestguard::CSS),
        None => (heading, format!("<p>{lead}</p>"), "<body><main>", ""),
    };
    let form = ask.map(|a| a.form(true)).unwrap_or_default();
    let html = format!(
        "<!doctype html><html lang=\"{html_lang}\" data-lang=\"{lang}\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex,nofollow\">\
         <title>{title}</title><style>{PAGE_CSS}{CSS}{MARK_CSS}{more_css}</style></head>{body}\
         <button type=\"button\" id=\"lang\" class=\"lang\" aria-label=\"Language / 语言\"><span data-l=\"zh\">English</span><span data-l=\"en\">中文</span></button>\
         {PAGE_MARK}<h1>{heading}</h1>{lead}\
         <div class=\"fc\" id=\"box\" data-state=\"working\" aria-live=\"polite\">\
           <label class=\"fc-hit\"><input type=\"checkbox\" id=\"cb\" tabindex=\"0\" disabled>{MARK_SVG}\
             <span class=\"fc-say\"><span class=\"s-working\">{working}</span><span class=\"s-ready\">{ready}</span>\
             <span class=\"s-verifying\">{verifying}</span><span class=\"s-done\">{done}</span><span class=\"s-fail\">{fail}</span></span></label>\
           <span class=\"fc-brand\">fucf<small>{privacy}</small></span><span class=\"fc-bar\"></span>\
         </div>\
         <p class=\"fc-msg\"><code id=\"msg\"></code></p>\
         <div class=\"acts fc-retry\"><button type=\"button\" id=\"retry\">{again}</button></div>{form}\
         <noscript><p>{noscript}</p></noscript>\
         <footer><span>Ray ID <code>{ray}</code></span><span>{node} <code>{colo}</code></span><span>fucf</span></footer>\
         </main><script type=\"application/json\" id=\"fc\">{config}</script><script>{script}{stage}</script>{LANG_SCRIPT}</body></html>",
        title = if click { "请稍候… · Just a moment..." } else { "请稍候… · Just a moment..." },
        working = bi("正在验证…", "Verifying…"),
        ready = if ask.is_some() { super::pentestguard::Ask::promise() } else { bi("确认您是真人", "Verify you are human") },
        verifying = bi("正在验证…", "Verifying…"),
        done = bi("成功！", "Success!"),
        fail = bi("验证失败", "Verification failed"),
        privacy = bi("人机验证", "human check"),
        again = bi("重试", "Try again"),
        noscript = bi("请启用 JavaScript 后继续。", "Enable JavaScript to continue."),
        node = bi("节点", "Node"),
        colo = escape(colo),
        ray = escape(ray),
    );
    let mut resp = Response::new(full(html));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store, max-age=0"));
    h.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // what Cloudflare sends with a challenge: clients that cannot run it can tell
    h.insert("fcf-mitigated", HeaderValue::from_static("challenge"));
    resp
}

/// The box's mark (its look and motion are in challenge-mark.css; the same as `MARK` in challenge-host.js).
const MARK_SVG: &str = "<span class=\"fc-mk\" aria-hidden=\"true\"><svg viewBox=\"0 0 28 28\"><rect class=\"fc-sq\" x=\"2\" y=\"2\" width=\"24\" height=\"24\" rx=\"6\"/>\
<circle class=\"fc-ring\" cx=\"14\" cy=\"14\" r=\"11\"/><circle class=\"fc-dot\" cx=\"14\" cy=\"14\" r=\"13\"/>\
<path class=\"fc-ok\" d=\"M8.6 14.6l3.6 3.6 7.2-7.8\"/><path class=\"fc-no\" d=\"M10.2 10.2l7.6 7.6M17.8 10.2l-7.6 7.6\"/></svg></span>";

const CSS: &str = "\
.fc{position:relative;overflow:hidden;display:flex;align-items:center;justify-content:space-between;gap:12px;margin:1.75rem 0 .5rem;padding:14px 16px;min-height:66px;\
border:1px solid var(--line);border-radius:.75rem;background:var(--chip);max-width:22rem;--fc-accent:var(--clay);--fc-bg:var(--bg);--fc-line:var(--sub);\
transition:border-color .3s,box-shadow .3s}\
.fc[data-state=ready]{border-color:var(--sub)}.fc[data-state=done]{border-color:#2f7a52}.fc[data-state=fail]{border-color:#b5462a}\
.fc-hit{display:flex;align-items:center;gap:12px;font-size:15px;color:var(--fg);cursor:default}\
.fc-hit input{position:absolute;opacity:0;width:1px;height:1px}\
.fc-brand{display:flex;flex-direction:column;align-items:flex-end;font:600 13px/1.2 ui-monospace,'SF Mono',Consolas,monospace;color:var(--clay)}\
.fc-brand small{font:11px/1.3 inherit;font-family:inherit;color:var(--faint);font-weight:400}\
.fc-msg{min-height:1.5em;font-size:13px}.fc-msg code{font:12.5px ui-monospace,'SF Mono',Consolas,monospace;color:var(--faint)}\
.fc-retry{display:none}.fc[data-state=fail]~.fc-retry{display:flex;animation:fc-in .3s ease-out}\
@keyframes fc-in{from{opacity:0;transform:translateY(-4px)}}";

/// How a browser's answer is judged.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    Pass,
    /// Doubtful: one click (a trusted, human-paced one) settles it.
    NeedClick,
    Fail(&'static str),
}

/// Judge what a browser sent (`answer`: the page's report) together with the
/// headers of its request. `clicked`: the report comes with a click.
/// Returns the outcome, the doubt score and what added to it.
#[cfg(test)]
pub fn assess(answer: &Value, headers: &HeaderMap, ssl: bool, clicked: bool) -> (Outcome, u32, Vec<&'static str>) {
    assess_at(answer, headers, ssl, clicked, Level::Medium, None)
}

/// The TLS fingerprint (JA4) of the connection a request came on, when this
/// node made it: none behind a front or without TLS. Over HTTP/3 there is
/// one (crate::edge::quic_hello), but browsers offer other ciphers over QUIC
/// than the families below know, so it is left out of these checks.
pub(super) fn ja4_of(ext: &hyper::http::Extensions) -> Option<String> {
    if ext.get::<super::front::ViaFront>().is_some() {
        return None;
    }
    ext.get::<super::TlsInfo>().map(|t| t.ja4.clone()).filter(|j| j.starts_with('t'))
}

/// The browser family a JA4's cipher hash belongs to (the cipher suites a
/// browser offers have stayed the same for years; extensions are shuffled,
/// so only this part is compared): `v8` for Chromium-based browsers, `sm`
/// for Firefox, `jsc` for Safari and everything on iOS.
pub(super) fn tls_family(ja4: &str) -> Option<&'static str> {
    match ja4.split('_').nth(1)? {
        "8daaf6152771" => Some("v8"),
        "5b57614c22b0" => Some("sm"),
        "a09f3c656075" => Some("jsc"),
        _ => None,
    }
}

/// The JavaScript engine a User-Agent claims: `v8`, `sm` (Firefox) or `jsc` (Safari, and everything on iOS).
pub(super) fn claimed_engine(ua: &str) -> Option<&'static str> {
    if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
        return Some("jsc");
    }
    if ua.contains("Firefox/") {
        Some("sm")
    } else if ua.contains("Chrome/") || ua.contains("Chromium/") || ua.contains("Edg/") {
        Some("v8")
    } else if ua.contains("Safari/") && ua.contains("Version/") {
        Some("jsc")
    } else {
        None
    }
}

/// The platform `navigator.platform` should name for a User-Agent, as a test.
fn platform_fits(ua: &str, platform: &str) -> bool {
    let p = platform.to_ascii_lowercase();
    if ua.contains("Windows") {
        p.starts_with("win")
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        p.starts_with("iphone") || p.starts_with("ipad") || p.starts_with("macintel")
    } else if ua.contains("Macintosh") {
        p.starts_with("mac")
    } else if ua.contains("Android") || ua.contains("Linux") || ua.contains("CrOS") {
        p.contains("linux") || p.contains("android") || p.starts_with("arm") || p.contains("cros")
    } else {
        true
    }
}

/// `ja4`: the fingerprint of the TLS connection the answer came on, if known.
pub fn assess_at(answer: &Value, headers: &HeaderMap, ssl: bool, clicked: bool, level: Level, ja4: Option<&str>) -> (Outcome, u32, Vec<&'static str>) {
    assess_more(answer, headers, ssl, clicked, level, ja4, &[])
}

/// The same, with what the edge found out by itself (see [`decide`]).
fn assess_more(answer: &Value, headers: &HeaderMap, ssl: bool, clicked: bool, level: Level, ja4: Option<&str>, tells: &[check::trace::Tell]) -> (Outcome, u32, Vec<&'static str>) {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let ua = &*super::header_text(headers, &header::USER_AGENT);
    let s = &answer["s"];
    let mut why: Vec<&'static str> = Vec::new();
    let fail = |code: &'static str, why: Vec<&'static str>| (Outcome::Fail(code), 0, why);

    if !s.is_object() {
        return fail("no_signals", why);
    }
    let lower = ua.to_ascii_lowercase();
    if ["headlesschrome", "phantomjs", "headless", "electron/", "puppeteer", "playwright", "selenium"].iter().any(|m| lower.contains(m)) {
        return fail("headless", why);
    }
    if s["wd"] == true {
        return fail("webdriver", why);
    }
    if s["auto"].as_array().is_some_and(|a| !a.is_empty()) {
        return fail("automation", why);
    }
    if s["ua"].as_str() != Some(ua) {
        return fail("user_agent_mismatch", why);
    }
    // what a page's frames and workers say must be what the page says (spoofing only the top is common)
    if s["ifr"].as_str().is_some_and(|f| f != ua) || s["wk"].as_str().is_some_and(|w| w != ua) {
        return fail("user_agent_spoofed", why);
    }
    if s["ifwd"] == true {
        return fail("webdriver", why);
    }
    // a worker that says another browser, or that it is driven
    let wk = &s["wk"];
    if wk["ua"].as_str().is_some_and(|w| w != ua) {
        return fail("user_agent_spoofed", why);
    }
    if wk["wd"] == true {
        return fail("webdriver", why);
    }
    // Chrome's headless mode names itself in its brands, even with a desktop User-Agent
    let brands_headless = s["uad"]["b"].as_array().is_some_and(|b| b.iter().any(|x| x.as_str().is_some_and(|x| x.to_ascii_lowercase().contains("headless"))));
    if brands_headless || header("sec-ch-ua").to_ascii_lowercase().contains("headless") {
        return fail("headless", why);
    }
    if clicked {
        let c = &answer["c"];
        if c["trusted"] != true {
            return fail("untrusted_click", why);
        }
        if c["dt"].as_u64().unwrap_or(0) < 150 {
            return fail("too_fast", why);
        }
    }

    // Two kinds of doubt. A sign of automation (`doubt`) is what a browser a person drives does not
    // show: a patched or driven browser, a page that says one browser and a TLS client, engine or
    // worker that says another. A quirk (`quirk`) is what real browsers show too, in a virtual
    // machine or behind a remote desktop (software WebGL, no GPU, no sound devices), with privacy
    // settings (Firefox's resistFingerprinting: noisy canvas, coarse timers, UTC, two CPUs), with
    // DevTools open, or with a click on a box that loaded under the pointer. Quirks may ask for a
    // click but never fail a browser on their own: they add at most 2 to the signs of automation.
    // Between the two (`backing`): what automation does to a page and people's browsers have done to
    // them as well, by extensions (password managers, translators, blockers of canvas reading wrap the
    // page's functions and put properties on navigator) or by a tab opened in the background. It asks
    // for a click and is no reason to fail anyone, however much of it there is; beside a sign of
    // automation it counts in full. (A hand that moves oddly is no such sign: see LOOK_FOR.)
    let (mut signs, mut quirks, mut backing, mut told) = (0u32, 0u32, 0u32, false);
    let mut note = |points: u32, sign: bool, reason: &'static str| {
        if sign {
            signs += points;
            told |= !LOOK_FOR.contains(&reason);
        } else {
            quirks += points;
        }
        why.push(reason);
    };
    macro_rules! doubt {
        ($p:expr, $r:expr) => {
            note($p, true, $r)
        };
    }
    macro_rules! quirk {
        ($p:expr, $r:expr) => {
            note($p, false, $r)
        };
    }
    for (points, sign, reason) in tells {
        note(*points, *sign, reason);
    }
    let win = |i: usize| s["win"].get(i).and_then(Value::as_i64);
    let no_window = win(2) == Some(0) || win(3) == Some(0);
    let desktop_chromium = ua.contains("Chrome/") && !ua.contains("Mobile") && !ua.contains("Android");
    if desktop_chromium {
        if s["plug"].as_i64() == Some(0) {
            quirk!(2, "no_plugins");
        }
        if s["chrome"] == false {
            quirk!(1, "no_window_chrome");
        }
        // Chromium sends client hints on secure pages, and has navigator.userAgentData there
        if ssl && headers.get("sec-ch-ua").is_none() {
            doubt!(2, "no_client_hints");
        }
        if ssl && s["uad"].is_null() {
            doubt!(1, "no_user_agent_data");
        }
    }
    if s["langs"].as_i64() == Some(0) {
        doubt!(3, "no_languages");
    }
    if wk.is_object() {
        // A worker that names a platform the User-Agent does not, or no languages, tells another
        // story than the page (a spoofed top window). Privacy settings (Firefox's fingerprinting
        // protection, Brave) round or make up the CPU count, the platform's wording and the
        // languages, not always the same way in a page and in its workers: a difference that
        // still fits the User-Agent is a quirk.
        let wk_plat = wk["plat"].as_str().unwrap_or_default();
        if (wk["plat"] != s["plat"] && !wk_plat.is_empty() && !platform_fits(ua, wk_plat)) || (wk["langs"].as_i64() == Some(0) && s["langs"].as_i64().unwrap_or(0) > 0) {
            doubt!(2, "worker_mismatch");
        } else if wk["plat"] != s["plat"] || wk["langs"] != s["langs"] {
            quirk!(1, "worker_differs");
        } else if wk["hc"] != s["hc"] {
            quirk!(1, "worker_cpu_count");
        }
    }
    // the engine behind the page, from how it words errors and prints functions
    // (an engine the page could not tell, "", is no evidence: browsers reword their errors)
    let claimed = claimed_engine(ua);
    let seen = s["eng"].as_str().filter(|e| !e.is_empty());
    let expected_eval = match claimed {
        Some("sm") => Some(37),
        Some("v8") | Some("jsc") => Some(33),
        _ => None,
    };
    // the page proved, both ways, that it runs the engine its User-Agent names
    let engine_shown = claimed.is_some() && seen == claimed && expected_eval.is_some() && s["evl"].as_i64() == expected_eval;
    // the TLS client behind the page: browsers always offer HTTP/2 or 1.1 by ALPN, and a browser's
    // cipher suites give its family away (a script with a browser's User-Agent keeps its own).
    // Where the page has shown the engine it claims, another TLS client is one in between that
    // opens HTTPS to look inside: a company's or a VPN's filter (Cloudflare Zero Trust with WARP,
    // Zscaler), an antivirus. That is a person's browser all the same: a quirk, not a sign.
    if let Some(ja4) = ja4.filter(|_| ssl) {
        if claimed.is_some() && ja4.split('_').next().is_some_and(|a| a.ends_with("00")) {
            if engine_shown {
                quirk!(1, "tls_without_alpn");
            } else {
                doubt!(3, "tls_without_alpn");
            }
        }
        match (claimed, tls_family(ja4)) {
            (Some(c), Some(f)) if c != f && engine_shown => quirk!(1, "tls_other_client"),
            (Some(c), Some(f)) if c != f => doubt!(3, "tls_mismatch"),
            (Some("v8") | Some("sm"), None) => quirk!(1, "tls_unusual"),
            _ => {}
        }
    }
    // (where nothing was clicked, a tab that was opened in the background and never shown has none yet)
    if no_window && clicked {
        doubt!(3, "no_outer_window");
    }
    if s["scr"].get(0).and_then(Value::as_i64) == Some(0) {
        doubt!(3, "no_screen");
    }
    // headless Chromium's own contradiction (Firefox and Safari word their permissions otherwise)
    if claimed_engine(ua) == Some("v8") && s["notif"] == "denied" && s["perm"] == "prompt" {
        doubt!(3, "permissions_contradict");
    }
    if s["wdp"] == false {
        doubt!(3, "patched_webdriver");
    }
    let gl = s["gl"].as_str().unwrap_or_default().to_ascii_lowercase();
    if ["swiftshader", "llvmpipe", "softpipe", "mesa offscreen"].iter().any(|m| gl.contains(m)) {
        quirk!(2, "software_webgl");
    }
    if s["cdp"] == true {
        quirk!(2, "debugger_attached");
    }
    if s["hc"].as_i64() == Some(0) {
        quirk!(1, "no_cpu_count");
    }
    if s["tz"].as_str() == Some("") {
        quirk!(1, "no_time_zone");
    }
    if header("accept-language").is_empty() {
        doubt!(2, "no_accept_language");
    }
    if clicked && answer["c"]["pt"] == "mouse" && answer["ev"]["moves"].as_u64() == Some(0) {
        quirk!(2, "click_without_moving");
    }
    // how the button was pressed (a click from the keyboard or a screen reader has no press, and is not judged)
    if clicked && answer["c"]["pt"] == "mouse" {
        if answer["c"]["hold"].as_i64().is_some_and(|h| (0..8).contains(&h)) {
            quirk!(1, "instant_press");
        }
        if answer["c"]["ctr"] == true {
            quirk!(1, "center_click");
        }
    }
    if let (Some(claimed), Some(seen)) = (claimed, seen) {
        if claimed != seen {
            doubt!(4, "engine_mismatch");
        }
    }
    let mut wrapped_eval = false;
    if let (Some(len), Some(e)) = (s["evl"].as_i64(), expected_eval) {
        // (the right engine and a length no engine has: eval was wrapped, as other functions are)
        if e != len && (seen != claimed || [33, 37].contains(&len)) {
            doubt!(2, "native_code_mismatch");
        } else if e != len {
            wrapped_eval = true;
        }
    }
    if s["plat"].as_str().is_some_and(|p| !platform_fits(ua, p)) {
        doubt!(3, "platform_mismatch");
    }
    let mobile = ua.contains("Mobile") || ua.contains("Android") || ua.contains("iPhone");
    if mobile && s["touch"].as_i64() == Some(0) {
        doubt!(2, "mobile_without_touch");
    }
    if s["cnv"] == false {
        // the same drawing twice, two different pictures: canvas noise of an anti-detect browser
        quirk!(2, "canvas_noise");
    }
    if !mobile && desktop_chromium && win(0).is_some() && win(0) == win(2) && win(1) == win(3) && win(1).unwrap_or(0) > 0 {
        // a desktop browser window has toolbars: outer taller than inner
        quirk!(1, "window_without_toolbars");
    }
    if desktop_chromium && ssl && headers.get("sec-fetch-site").is_none() && headers.get("sec-fetch-mode").is_none() {
        doubt!(2, "no_fetch_metadata");
    }
    if s["dev"].as_i64() == Some(0) && desktop_chromium {
        quirk!(1, "no_media_devices");
    }
    if let (Some(n), Some(ms)) = (answer["n"].as_u64(), answer["ms"].as_u64()) {
        // a page's script does well under a few million hashes a second: faster work was done elsewhere
        // (with 100 ms to spare: Firefox's resistFingerprinting makes the page's clock that coarse)
        if n > 20_000 && (ms + 100) * 8_000 < n {
            doubt!(3, "work_off_page");
        }
    }
    if answer["ev"]["lin"] == true {
        doubt!(2, "linear_pointer");
    }
    let first_lang = header("accept-language").split([',', ';']).next().unwrap_or("").trim().to_ascii_lowercase();
    if let Some(l0) = s["l0"].as_str() {
        let l0 = l0.to_ascii_lowercase();
        if !first_lang.is_empty() && !l0.is_empty() && first_lang.split('-').next() != l0.split('-').next() {
            quirk!(1, "language_mismatch");
        }
    }

    for (is, points, reason) in [
        (no_window && !clicked, 3, "no_outer_window"),
        (s["nat"].as_i64().unwrap_or(0) > 0, 3, "patched_natives"),
        (s["own"].as_i64().unwrap_or(0) > 0, 2, "navigator_own_properties"),
        (wrapped_eval, 2, "wrapped_eval"),
    ] {
        if is {
            backing += points;
            why.push(reason);
        }
    }

    let score = signs + quirks + backing;
    let outcome = if signs + quirks.min(2) + if told { backing } else { 0 } >= level.fail_score() {
        Outcome::Fail("automated")
    } else if score > level.click_above() && !clicked {
        Outcome::NeedClick
    } else {
        Outcome::Pass
    };
    (outcome, score, why)
}

fn answer(status: StatusCode, body: Value) -> Response<Body> {
    let mut resp = Response::new(full(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `POST /cdn-cgi/challenge-platform/v/…`: the answer of a ticket's script
/// (and `…/verify`, where pages of before those scripts answered: stale).
pub fn verify(
    waf: std::sync::Arc<Waf>,
    ip: IpAddr,
    ssl: bool,
    req: Request<Body>,
    ray: String,
    me: String,
) -> impl std::future::Future<Output = Result<Response<Body>, EdgeError>> + Send + 'static {
    async move { Ok(answer_of(waf, ip, ssl, req, ray, me).await) }
}

/// The sealed ticket in an answer's path (what follows the base), the tag
/// beside it and whether the tag came first; a sealed ticket has a dot, a
/// tag does not.
pub(super) fn answer_parts(rest: &str) -> Option<(&str, &str, bool)> {
    let (a, b) = rest.split_once('/')?;
    let tag_ok = |t: &str| !t.is_empty() && t.len() <= 16 && t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    if tag_ok(a) && b.contains('.') && !b.contains('/') {
        Some((b, a, true))
    } else if tag_ok(b) && a.contains('.') {
        Some((a, b, false))
    } else {
        None
    }
}

/// The report in an answer's body, read by the plan its path names (of `plans`).
pub(super) fn open_report(plans: &[super::poly::Plan], tag: &str, tag_first: bool, body: &Value) -> Result<Value, &'static str> {
    let plan = plans.iter().find(|p| p.tag == tag && p.tag_first == tag_first).ok_or("bad_path")?;
    plan.open(body)
}

/// A request body of at most `max` bytes, frame by frame (http_body_util::Limited
/// trips a higher-ranked lifetime bug of rustc here), as JSON.
pub(super) async fn read_json(mut body: Body, max: usize) -> Result<Value, (StatusCode, &'static str)> {
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else { return Err((StatusCode::BAD_REQUEST, "unreadable")) };
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
        if bytes.len() > max {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
        }
    }
    serde_json::from_slice::<Value>(&bytes).map_err(|_| (StatusCode::BAD_REQUEST, "unreadable"))
}

async fn answer_of(waf: std::sync::Arc<Waf>, ip: IpAddr, ssl: bool, req: Request<Body>, ray: String, me: String) -> Response<Body> {
    if req.method() != Method::POST {
        return answer(StatusCode::METHOD_NOT_ALLOWED, json!({ "ok": false, "code": "post_only" }));
    }
    let refuse = |status: StatusCode, code: &'static str| answer(status, json!({ "ok": false, "code": code }));
    let path = req.uri().path().to_string();
    // a page of before the per-ticket scripts: loading it again gets one
    if path == VERIFY_PATH {
        return refuse(StatusCode::FORBIDDEN, "stale");
    }
    let Some((sealed, tag, tag_first)) = path.strip_prefix(ANSWER_BASE).and_then(|r| r.strip_prefix('/')).and_then(answer_parts) else {
        return refuse(StatusCode::NOT_FOUND, "bad_path");
    };
    let sealed = sealed.to_string();
    let Some(ticket) = Ticket::open(&waf, &sealed) else { return refuse(StatusCode::FORBIDDEN, "bad_ticket") };
    if ticket.step().is_none() && ticket.stage().is_none() {
        return refuse(StatusCode::FORBIDDEN, "stale");
    }
    let (parts, body) = req.into_parts();
    let body = match read_json(body, MAX_ANSWER).await {
        Ok(v) => v,
        Err((status, code)) => return refuse(status, code),
    };
    let ua = &*super::header_text(&parts.headers, &header::USER_AGENT);
    if !same_visitor(ticket.ip, ip) || ticket.ua != ua_digest(ua) {
        return refuse(StatusCode::FORBIDDEN, "other_visitor");
    }
    if let Some(step) = ticket.step() {
        let ja4 = ja4_of(&parts.extensions);
        return answer_step(&waf, &Answer { ip, ssl, headers: &parts.headers, body: &body, sealed: &sealed, tag, tag_first, ray: &ray, ja4: ja4.as_deref(), me: &me }, &ticket, step);
    }
    let Some(stage) = ticket.stage() else { return refuse(StatusCode::FORBIDDEN, "stale") };
    let plans = super::poly::Plan::of(&waf, &ticket.nonce, ticket.level, stage);
    let mut report = match open_report(&plans, tag, tag_first, &body) {
        Ok(r) => r,
        Err(code) => {
            // what the script did not make: the ticket is spent and it counts against the address
            tracing::info!(%ray, client = %ip, code, "challenge answer: not the ticket's script");
            if !ticket.expired() {
                spend(&ticket);
                for at in [Some(ip), (ticket.ip != ip).then_some(ticket.ip)].into_iter().flatten() {
                    strike(&waf, at, ua);
                }
            }
            return refuse(StatusCode::FORBIDDEN, code);
        }
    };
    report["t"] = Value::from(sealed);
    let ja4 = ja4_of(&parts.extensions);
    judge(&waf, ip, ssl, &parts.headers, &report, &ray, ja4.as_deref(), &me)
}

/// Tickets answered already (on this node): a ticket is good for one verdict.
fn spent_tickets() -> &'static super::widget::Replay {
    static SPENT: std::sync::OnceLock<super::widget::Replay> = std::sync::OnceLock::new();
    SPENT.get_or_init(|| super::widget::Replay::new(500_000))
}

/// How many challenge pages a second bring their script with them on this node.
const BROUGHT: u64 = 40;

fn bring_script(second: u64) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    // the second in the upper bits, how many it had in the lower
    static SEEN: AtomicU64 = AtomicU64::new(0);
    brings(&SEEN, second, Ordering::Relaxed)
}

fn brings(seen: &std::sync::atomic::AtomicU64, second: u64, order: std::sync::atomic::Ordering) -> bool {
    let next = |v: u64| if v >> 20 == second { v + u64::from(v & 0xf_ffff < 0xf_ffff) } else { second << 20 };
    let before = seen.fetch_update(order, order, |v| Some(next(v))).unwrap_or(0);
    next(before) & 0xf_ffff < BROUGHT
}

/// How often a ticket's script may be fetched: a browser needs it once, and
/// once or twice more on a bad network. (The scripts differ each time, what
/// they do does not: side by side they would tell what is only disguise.)
const FETCHES: usize = 3;

pub(super) fn may_fetch(nonce: &str, issued: u64) -> bool {
    static FETCHED: std::sync::OnceLock<Fetched> = std::sync::OnceLock::new();
    FETCHED.get_or_init(|| Fetched { cap: 200_000, seen: Default::default() }).again(nonce, issued, now())
}

/// How often each ticket's script was fetched on this node. Bounded, and
/// when it is full (a flood of tickets) everybody is let through: that a
/// script is fetched a fourth time matters less than a visitor without one.
struct Fetched {
    cap: usize,
    /// By nonce: when the ticket was made and how often it came; and when the old ones were last dropped.
    seen: std::sync::Mutex<(std::collections::HashMap<String, (u64, usize)>, u64)>,
}

impl Fetched {
    fn again(&self, nonce: &str, issued: u64, now: u64) -> bool {
        let mut guard = self.seen.lock().unwrap();
        let (seen, dropped) = &mut *guard;
        if let Some((_, times)) = seen.get_mut(nonce) {
            *times += 1;
            return *times <= FETCHES;
        }
        if now >= *dropped + 60 || (seen.len() >= self.cap && now > *dropped) {
            *dropped = now;
            seen.retain(|_, (issued, _)| *issued + TICKET_SECS + 5 > now);
        }
        if seen.len() < self.cap {
            seen.insert(nonce.to_string(), (issued, 1));
        }
        true
    }
}

/// Spend a ticket; false when it was spent before (or no more can be told apart).
fn spend(ticket: &Ticket) -> bool {
    let key = format!("{}|{}|{}", ticket.zone, ticket.ip, ticket.nonce);
    spent_tickets().first_use(&key, ticket.issued + u64::from(ticket.ttl).min(TICKET_SECS) + 5, now()) == super::widget::Use::First
}

/// An answer to a ticket, as it came.
struct Answer<'a> {
    ip: IpAddr,
    ssl: bool,
    headers: &'a HeaderMap,
    body: &'a Value,
    sealed: &'a str,
    tag: &'a str,
    tag_first: bool,
    ray: &'a str,
    ja4: Option<&'a str>,
    me: &'a str,
}

/// The answer to a ticket of super::check: read, judged, and what comes of
/// it (a pass, the next script, or a failure that says no more than that).
fn answer_step(waf: &Waf, a: &Answer, ticket: &Ticket, step: Step) -> Response<Body> {
    let ua = &*super::header_text(a.headers, &header::USER_AGENT);
    let refuse = |code: &'static str| answer(StatusCode::FORBIDDEN, json!({ "ok": false, "code": code }));
    let more = |step: Step| {
        let next = ticket.next(step);
        let sealed = next.seal(waf);
        answer(StatusCode::OK, json!({ "ok": false, "more": format!("{SCRIPT_BASE}/{sealed}"), "k": name_of(waf, &next) }))
    };
    if ticket.gone() {
        return refuse("expired");
    }
    if !spend(ticket) {
        return refuse("ticket_used");
    }
    // late (a tab that slept, a slow network): the same once more, with everything in it new
    if ticket.expired() {
        return begun_again(step).map_or_else(|| refuse("expired"), more);
    }
    let failed = |code: &'static str| {
        // (also of the address it was begun from, in the other family)
        for at in [Some(a.ip), (ticket.ip != a.ip).then_some(ticket.ip)].into_iter().flatten() {
            strike(waf, at, ua);
        }
        refuse(code)
    };
    let plans = check::Plan::of(waf, &ticket.nonce, ticket.level.probe_steps());
    let read = plans.iter().find(|p| p.tag == a.tag && p.tag_first == a.tag_first).ok_or("bad_path").and_then(|p| Ok((p, p.open(a.body)?)));
    let (plan, mut report) = match read {
        Ok(r) => r,
        Err(code) => {
            tracing::info!(ray = %a.ray, client = %a.ip, code, ?step, "challenge answer: not the ticket's script");
            return failed(code);
        }
    };
    if !report["n"].as_u64().is_some_and(|n| work_done(&plan.work_text(a.sealed), n, ticket.bits)) {
        return failed("bad_work");
    }
    let asked = Asked { plan, step, click: ticket.click, level: ticket.level, elapsed: now().saturating_sub(ticket.issued), own_strikes: own_strikes(waf, a.ip, ua) };
    let (next, score, why) = decide(&asked, &mut report, a.headers, a.ssl, a.ja4);
    tracing::info!(ray = %a.ray, client = %a.ip, score, ?step, signals = ?why, "challenge answer: {next:?}");
    match next {
        Next::Pass { clicked } => pass(waf, ticket, a.ip, a.ssl, a.headers, clicked, a.me),
        Next::More(step) => more(step),
        Next::Fail(code) => failed(code),
    }
}

/// What an answer is judged against.
pub(super) struct Asked<'a> {
    pub plan: &'a check::Plan,
    pub step: Step,
    /// Must the visitor click, whatever the browser looks like?
    pub click: bool,
    pub level: Level,
    /// Seconds since the ticket was made, by the edge's clock.
    pub elapsed: u64,
    pub own_strikes: u32,
}

/// What comes after an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Next {
    /// `clicked`: with a click somewhere on the way.
    Pass { clicked: bool },
    More(Step),
    Fail(&'static str),
}

/// Signs of how the box was clicked that a browser is looked at once more
/// for: what a hand does otherwise, and people's browsers show only now and then.
const LOOK_FOR: [&str; 4] = ["pointer_faster_than_a_screen", "linear_pointer", "press_off_the_screen", "click_without_moving"];

/// Does a click that passed still have one more script to answer (behind the
/// box: the visitor sees "verifying" a moment longer)? `by_key`: pressed
/// with the keyboard or by a screen reader, where there is no way of the
/// pointer to look at; nothing else is different for them.
fn once_more(level: Level, score: u32, why: &[&str], own_strikes: u32, by_key: bool) -> bool {
    let from = match level {
        Level::Off | Level::Low => 6,
        Level::Medium => 4,
        Level::High => 2,
        Level::UnderAttack => 1,
    };
    by_key || score >= from || own_strikes >= 3 || why.iter().any(|w| LOOK_FOR.contains(w))
}

/// Judge the answer to a script of super::check: the next step, the doubt score and what added to it.
pub(super) fn decide(asked: &Asked, report: &mut Value, headers: &HeaderMap, ssl: bool, ja4: Option<&str>) -> (Next, u32, Vec<&'static str>) {
    let ua = &*super::header_text(headers, &header::USER_AGENT);
    let step = asked.step;
    let clicked = step.kind == Kind::Click;
    if clicked != (report["m"] == "click") {
        return (Next::Fail("bad_answer"), 0, vec!["another_mode"]);
    }
    let found = asked.plan.found(report, ua);
    let mut tells: Vec<check::trace::Tell> = Vec::new();
    // the engine's answers: one may go wrong in a browser that is set up in an odd way, half of them only where there is no engine
    let (all, bad) = (found.engine.asked, found.engine.wrong + found.engine.missing);
    if bad > 0 {
        tracing::info!(families = ?found.engine.families, wrong = found.engine.wrong, missing = found.engine.missing, asked = all, "human check: the engine's answers");
    }
    if all >= 3 && bad * 2 >= all {
        return (Next::Fail("automated"), 0, vec!["no_browser_engine"]);
    }
    match bad {
        0 => {}
        1 => tells.push((1, false, "engine_answer")),
        _ => tells.push((3, true, "engine_answers")),
    }
    let claimed = claimed_engine(ua);
    match found.features {
        // (Safari counts for nothing: an iPhone's User-Agent no longer says which one it is, and Lockdown Mode takes features away)
        _ if claimed == Some("jsc") => {}
        (known, wrong) if known >= 6 && wrong * 4 >= known => tells.push((3, true, "features_of_another_browser")),
        (_, 0 | 1) => {}
        _ => tells.push((1, false, "features_unusual")),
    }
    // by the edge's own clock: a page's script does well under a few million hashes a second
    if report["n"].as_u64().is_some_and(|n| n > (asked.elapsed + 2) * 8_000_000) {
        tells.push((3, true, "work_off_page"));
    }
    if clicked {
        let mobile = ua.contains("Mobile") || ua.contains("Android");
        tells.extend(check::trace::judge(report, claimed == Some("v8"), mobile));
        // the pointer moved while the script before this one ran
        if step.moved && report["ev"]["moves"].as_u64() == Some(0) {
            report["ev"]["moves"] = json!(1);
        }
    }
    let (outcome, score, why) = assess_more(report, headers, ssl, clicked, asked.level, ja4, &tells);
    let moved = step.moved || report["ev"]["moves"].as_u64().is_some_and(|m| m > 3);
    let next = match (outcome, step.kind) {
        (Outcome::Fail(code), _) => Next::Fail(code),
        // (after a click: the browser once more)
        (_, Kind::Machine) if step.clicked => Next::Pass { clicked: true },
        (outcome, Kind::Machine) if asked.click || outcome == Outcome::NeedClick => Next::More(Step { kind: Kind::Click, round: 0, moved, clicked: false }),
        (_, Kind::Machine) => Next::Pass { clicked: false },
        (_, Kind::Click) if once_more(asked.level, score, &why, asked.own_strikes, report["c"]["pt"] == "") => Next::More(Step { kind: Kind::Machine, round: 0, moved, clicked: true }),
        (_, Kind::Click) => Next::Pass { clicked: true },
    };
    (next, score, why)
}

/// The passes of a visitor who made it. `clicked`: with a click. `me`: this node.
fn pass(waf: &Waf, ticket: &Ticket, ip: IpAddr, ssl: bool, headers: &HeaderMap, clicked: bool, me: &str) -> Response<Body> {
    let ua = &*super::header_text(headers, &header::USER_AGENT);
    forgive(waf, ip, ua);
    forgive(waf, ticket.ip, ua);
    let mut resp = answer(StatusCode::OK, json!({ "ok": true }));
    let secure = if ssl { "; Secure" } else { "" };
    // the script in the site's pages passes quietly from time to time: that takes no pass with a click away
    let has_click = || {
        let info = crate::expr::ReqInfo { ip: Some(ip), headers: super::header_pairs(headers), ..Default::default() };
        waf.holds_click(&ticket.zone, &info)
    };
    let name = if !clicked && has_click() { CLEARANCE_COOKIE_JS } else { CLEARANCE_COOKIE };
    // a pass with a click is the managed challenge's, good for the JS one too; one without, the JS challenge's
    // (the check begun from an address of the other family: that one is the visitor's too)
    let also = (ticket.ip != ip).then_some(ticket.ip);
    let (clearance, pair) = waf.clearance_pair(&ticket.zone, ip, also, ua, clicked, me);
    let mut cookies: Vec<String> = [(name.to_string(), clearance), (super::waf::pair_cookie_name(name), pair)]
        .into_iter()
        .map(|(name, value)| format!("{name}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}", super::waf::CLEARANCE_SECS))
        .collect();
    if let Some(rule) = ticket.once_rule() {
        let (name, value) = waf.once_cookie(&ticket.zone, rule, ip, also, ua, me);
        cookies.push(format!("{name}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}", super::waf::ONCE_SECS));
    }
    for cookie in cookies {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

/// The verdict on a page's answer (no awaiting from here on). `me`: this node, for the pass.
#[allow(clippy::too_many_arguments)]
fn judge(waf: &Waf, ip: IpAddr, ssl: bool, headers: &HeaderMap, report: &Value, ray: &str, ja4: Option<&str>, me: &str) -> Response<Body> {
    let sealed = report["t"].as_str().unwrap_or_default();
    let ua = &*super::header_text(headers, &header::USER_AGENT);
    fn refuse(code: &'static str) -> Response<Body> {
        answer(StatusCode::FORBIDDEN, json!({ "ok": false, "code": code }))
    }
    let Some(ticket) = Ticket::open(waf, sealed) else { return refuse("bad_ticket") };
    let Some(stage) = ticket.stage() else { return refuse("stale") };
    if ticket.expired() {
        return refuse("expired");
    }
    if !same_visitor(ticket.ip, ip) || ticket.ua != ua_digest(ua) {
        return refuse("other_visitor");
    }
    if spent_tickets().contains(&format!("{}|{}|{}", ticket.zone, ticket.ip, ticket.nonce)) {
        return refuse("ticket_used");
    }
    if !report["n"].as_u64().is_some_and(|n| work_done(sealed, n, ticket.bits)) {
        return refuse("bad_work");
    }
    let clicked = report["m"] == "click";
    if ticket.click && !clicked {
        return answer(StatusCode::OK, json!({ "ok": false, "need": "click" }));
    }
    // a failed answer spends the ticket and counts against the address
    let failed = |code: &'static str| {
        spend(&ticket);
        // (also of the address it was begun from, in the other family)
        for at in [Some(ip), (ticket.ip != ip).then_some(ticket.ip)].into_iter().flatten() {
            strike(waf, at, ua);
        }
        refuse(code)
    };
    let (outcome, score, why) = assess_at(report, headers, ssl, clicked, ticket.level, ja4);
    tracing::info!(%ray, client = %ip, score, clicked, ?stage, signals = ?why, "challenge answer: {outcome:?}");
    // a click made for the first script counts for the second
    let outcome = if outcome == Outcome::NeedClick && ticket.clicked_before() { Outcome::Pass } else { outcome };
    let clicked = clicked || ticket.clicked_before();
    match outcome {
        Outcome::Pass => {
            if !spend(&ticket) {
                return refuse("ticket_used");
            }
            // some first scripts are followed by a second, of another make
            if stage == super::poly::Stage::First && plan_of(waf, &ticket).is_some_and(|p| p.second) {
                let next = ticket.second(clicked);
                let sealed = next.seal(waf);
                let key = plan_of(waf, &next).map(|p| p.reg).unwrap_or_default();
                return answer(StatusCode::OK, json!({ "ok": false, "more": format!("{SCRIPT_BASE}/{sealed}"), "k": key }));
            }
            pass(waf, &ticket, ip, ssl, headers, clicked, me)
        }
        Outcome::NeedClick => answer(StatusCode::OK, json!({ "ok": false, "need": "click" })),
        Outcome::Fail(code) => failed(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn chrome_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_static(CHROME));
        h.insert("sec-ch-ua", HeaderValue::from_static("\"Chromium\";v=\"131\", \"Google Chrome\";v=\"131\""));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN,zh;q=0.9,en;q=0.8"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h
    }

    /// What a desktop Chrome that a person uses reports.
    fn person() -> Value {
        json!({
            "m": "auto",
            "s": {
                "wd": false, "auto": [], "ua": CHROME, "uad": { "m": false, "p": "Windows", "b": ["Chromium", "Google Chrome"] },
                "langs": 3, "plug": 5, "hc": 8, "scr": [1920, 1080, 1920, 1040, 24], "win": [1536, 760, 1550, 870],
                "tz": "Asia/Shanghai", "touch": 0, "chrome": true, "own": 0, "wdp": true, "nat": 0,
                "gl": "Google Inc. (NVIDIA) / ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                "cdp": false, "notif": "default", "perm": "prompt"
            },
            "ev": { "moves": 23, "dist": 640, "first": 300, "keys": 0, "touch": 0, "scroll": 0, "age": 900 }
        })
    }

    #[test]
    fn a_person_passes_at_once_and_automation_does_not() {
        let h = chrome_headers();
        assert_eq!(assess(&person(), &h, true, false).0, Outcome::Pass);

        let with = |path: &str, value: Value| {
            let mut a = person();
            a["s"][path] = value;
            a
        };
        assert_eq!(assess(&with("wd", json!(true)), &h, true, false).0, Outcome::Fail("webdriver"));
        assert_eq!(assess(&with("auto", json!(["__playwright__binding__"])), &h, true, false).0, Outcome::Fail("automation"));
        assert_eq!(assess(&with("ua", json!("Mozilla/5.0 something else")), &h, true, false).0, Outcome::Fail("user_agent_mismatch"));
        let mut headless = h.clone();
        headless.insert(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0 Safari/537.36"));
        assert_eq!(assess(&person(), &headless, true, false).0, Outcome::Fail("headless"));

        // doubtful: asked to click
        let (outcome, score, why) = assess(&with("cdp", json!(true)), &h, true, false);
        assert_eq!((outcome, score, why), (Outcome::NeedClick, 2, vec!["debugger_attached"]));
        // what a headless browser in disguise looks like: no plugins, software WebGL, contradicting permissions
        let mut stealth = person();
        stealth["s"]["plug"] = json!(0);
        stealth["s"]["gl"] = json!("Google Inc. (Google) / ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)");
        stealth["s"]["notif"] = json!("denied");
        let (outcome, score, _) = assess(&stealth, &h, true, false);
        assert_eq!((outcome, score), (Outcome::Fail("automated"), 7));
        let mut no_hints = h.clone();
        no_hints.remove("sec-ch-ua");
        no_hints.remove(header::ACCEPT_LANGUAGE);
        assert_eq!(assess(&person(), &no_hints, true, false).1, 4, "no client hints, no Accept-Language");
        assert_eq!(assess(&with("plug", json!(0)), &no_hints, true, false).0, Outcome::Fail("automated"));
        assert_eq!(assess(&json!({}), &h, true, false).0, Outcome::Fail("no_signals"));
    }

    #[test]
    fn the_tls_client_the_worker_and_the_press_tell_on_a_script() {
        let h = chrome_headers();
        let chrome_tls = "t13d1516h2_8daaf6152771_02713d6af862";
        let ok = |ja4| assess_at(&person(), &h, true, false, Level::Medium, Some(ja4));
        assert_eq!(ok(chrome_tls).0, Outcome::Pass);
        // another browser's TLS, or a TLS library's, behind Chrome's User-Agent
        assert_eq!(ok("t13d1312h2_5b57614c22b0_3d5424432f57").2, vec!["tls_mismatch"]);
        assert_eq!(ok("t13d1810h2_e8a523a41297_7f5ac2cf3bad").2, vec!["tls_unusual"]);
        assert_eq!(ok("t13i181100_85036bcba153_d41ae481755e").2, vec!["tls_without_alpn", "tls_unusual"]);
        assert_eq!(assess_at(&person(), &h, false, false, Level::Medium, Some("t13i181100_85036bcba153_d41ae481755e")).2, Vec::<&str>::new(), "not judged without TLS");
        // Safari's own: not judged for what WebKit shares with others
        let mut safari = h.clone();
        safari.insert(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"));
        let mut iphone = person();
        iphone["s"]["ua"] = json!(safari[header::USER_AGENT].to_str().unwrap());
        iphone["s"]["plat"] = json!("iPhone");
        iphone["s"]["eng"] = json!("jsc");
        iphone["s"]["touch"] = json!(5);
        assert!(!assess_at(&iphone, &safari, true, false, Level::Medium, Some("t13d2014h2_a09f3c656075_14788d8d241b")).2.iter().any(|w| w.starts_with("tls")));
        assert!(!assess_at(&iphone, &safari, true, false, Level::Medium, Some("t13d2014h2_e8a523a41297_14788d8d241b")).2.iter().any(|w| w.starts_with("tls")));

        // the worker's navigator
        let mut a = person();
        a["s"]["wk"] = json!({ "ua": CHROME, "hc": a["s"]["hc"], "plat": a["s"]["plat"], "langs": a["s"]["langs"], "wd": false });
        assert_eq!(assess(&a, &h, true, false).0, Outcome::Pass);
        a["s"]["wk"]["wd"] = json!(true);
        assert_eq!(assess(&a, &h, true, false).0, Outcome::Fail("webdriver"));
        a["s"]["wk"]["wd"] = json!(false);
        a["s"]["wk"]["hc"] = json!(2);
        assert_eq!(assess(&a, &h, true, false).2, vec!["worker_cpu_count"], "privacy settings make up CPU counts");
        a["s"]["wk"]["plat"] = json!("Linux x86_64");
        assert_eq!(assess(&a, &h, true, false).2, vec!["worker_mismatch"]);
        a["s"]["wk"]["ua"] = json!("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0");
        assert_eq!(assess(&a, &h, true, false).0, Outcome::Fail("user_agent_spoofed"));
        // headless Chrome names itself in its brands
        let mut b = person();
        b["s"]["uad"] = json!({ "m": false, "p": "Windows", "b": ["HeadlessChrome", "Chromium"] });
        assert_eq!(assess(&b, &h, true, false).0, Outcome::Fail("headless"));
        let mut hh = h.clone();
        hh.insert("sec-ch-ua", HeaderValue::from_static("\"HeadlessChrome\";v=\"131\""));
        assert_eq!(assess(&person(), &hh, true, false).0, Outcome::Fail("headless"));

        // the press: a button let go at once, on the exact centre (a keyboard's click has no press)
        let mut c = person();
        c["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 1, "ctr": true });
        let (_, score, why) = assess(&c, &h, true, true);
        assert_eq!((score, why), (2, vec!["instant_press", "center_click"]));
        c["c"] = json!({ "trusted": true, "dt": 900, "detail": 0, "pt": "", "hold": -1, "ctr": false });
        assert_eq!(assess(&c, &h, true, true).0, Outcome::Pass);
        c["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 95, "ctr": false });
        assert_eq!(assess(&c, &h, true, true).0, Outcome::Pass);
    }

    #[test]
    fn an_address_that_keeps_failing_is_asked_for_more() {
        assert_eq!(escalate(Level::Low, false, 0, 0), (Level::Low, false));
        assert_eq!(escalate(Level::Low, false, 2, 2), (Level::Low, true));
        assert_eq!(escalate(Level::Low, false, 4, 4), (Level::Medium, true));
        assert_eq!(escalate(Level::Medium, false, 9, 9), (Level::UnderAttack, true));
        // what others behind a shared address (a VPN exit, a carrier's NAT) failed: a click and one level, no more
        assert_eq!(escalate(Level::Medium, false, 30, 0), (Level::High, true));
        assert_eq!(escalate(Level::Medium, false, 30, 8), (Level::UnderAttack, true));
        let ip: IpAddr = "2001:db8:77::1".parse().unwrap();
        let neighbour: IpAddr = "2001:db8:77::ffff".parse().unwrap();
        let waf = Waf::new();
        for _ in 0..3 {
            strike(&waf, ip, CHROME);
        }
        assert_eq!(strikes(&waf, neighbour), 3, "an IPv6 /64 is one address");
        assert_eq!((own_strikes(&waf, neighbour, CHROME), own_strikes(&waf, neighbour, "Mozilla/5.0 Firefox/150.0")), (3, 0));
        let cfg = config(&waf, "z", neighbour, CHROME, false, Level::Medium, None);
        assert_eq!(cfg["c"], true);
        forgive(&waf, ip, CHROME);
        assert_eq!(strikes(&waf, neighbour), 0);
        let cfg = config(&waf, "z", neighbour, CHROME, false, Level::Medium, None);
        let t = Ticket::open(&waf, cfg["t"].as_str().unwrap()).unwrap();
        assert_eq!((cfg["c"].clone(), t.bits, t.step()), (json!(false), 19, Some(Step::FIRST)));
        assert_eq!(cfg["s"], format!("{SCRIPT_BASE}/{}", cfg["t"].as_str().unwrap()));
        assert_eq!(cfg["k"].as_str(), check_of(&waf, &t).map(|p| p.reg).as_deref());
        assert!(cfg["w"].as_u64().is_some_and(|w| (10_000..=50_000).contains(&w)));
    }

    #[test]
    fn spoofed_browsers_give_themselves_away() {
        let h = chrome_headers();
        let with = |k: &str, v: Value| {
            let mut a = person();
            a["s"][k] = v;
            a
        };
        assert_eq!(assess(&with("eng", json!("v8")), &h, true, false).0, Outcome::Pass);
        assert_eq!(assess(&with("eng", json!("sm")), &h, true, false), (Outcome::NeedClick, 4, vec!["engine_mismatch"]));
        assert_eq!(assess(&with("plat", json!("Linux x86_64")), &h, true, false).2, vec!["platform_mismatch"]);
        assert_eq!(assess(&with("plat", json!("Win32")), &h, true, false).0, Outcome::Pass);
        assert_eq!(assess(&with("ifr", json!("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131")), &h, true, false).0, Outcome::Fail("user_agent_spoofed"));
        assert_eq!(assess(&with("cnv", json!(false)), &h, true, false).2, vec!["canvas_noise"]);
        let mut fast = person();
        fast["n"] = json!(1_000_000);
        fast["ms"] = json!(3);
        assert_eq!(assess(&fast, &h, true, false).2, vec!["work_off_page"]);
        // the level decides how much doubt is too much
        let doubtful = with("eng", json!("sm"));
        assert_eq!(assess_at(&doubtful, &h, true, false, Level::High, None).0, Outcome::Fail("automated"));
        assert_eq!(assess_at(&with("plat", json!("Linux x86_64")), &h, true, false, Level::Low, None).0, Outcome::NeedClick);
        assert_eq!(assess_at(&with("cnv", json!(false)), &h, true, false, Level::Low, None).0, Outcome::Pass);
        assert_eq!(Level::Medium.challenge(30), None);
        assert_eq!(Level::High.challenge(30), Some(false));
        assert_eq!(Level::Medium.challenge(85), Some(true));
        assert_eq!(Level::UnderAttack.challenge(0), Some(false));
        assert_eq!(Level::Off.challenge(100), None);
        let waf = Waf::new();
        let t = Ticket::at("z", "198.51.100.7".parse().unwrap(), CHROME, false, Level::High);
        let opened = Ticket::open(&waf, &t.seal(&waf)).unwrap();
        assert_eq!((opened.level, opened.bits), (Level::High, 20));
        assert!(opened.stage() == Some(super::super::poly::Stage::First) && opened.once_rule().is_none());
        let mut nav = HeaderMap::new();
        nav.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        assert!(is_navigation(&nav));
        nav.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        assert!(!is_navigation(&nav));
        let mut old = HeaderMap::new();
        old.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(!is_navigation(&old));
        let r = for_script(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, true, Level::Medium, "ray", None, "/api/login?x=1");
        assert_eq!((r.status(), r.headers().get("fcf-mitigated").unwrap().to_str().unwrap()), (StatusCode::FORBIDDEN, "challenge"));
        assert_eq!(r.headers().get("fcf-challenge").unwrap(), ANSWER_BASE);
        let body: Value = serde_json::from_slice(&futures_body(r)).unwrap();
        assert_eq!(body["page"], "/cdn-cgi/challenge-platform/page?to=%2Fapi%2Flogin%3Fx%3D1&c=1");
        assert!(body["challenge"]["t"].is_string() && body["challenge"]["c"] == true);
    }

    fn futures_body(resp: Response<Body>) -> Vec<u8> {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(resp.into_body().collect()).unwrap().to_bytes().to_vec()
    }

    #[test]
    fn the_page_on_its_own_only_goes_back_to_this_site() {
        for bad in ["//evil.example/", "/\\evil.example", "https://evil.example/", "evil", "/a\nb", "/a\\b"] {
            assert_eq!(same_site_path(bad), None, "{bad}");
        }
        for good in ["/", "/api/login", "/a?b=c&d=%2F"] {
            assert_eq!(same_site_path(good), Some(good));
        }
        assert_eq!(query_value(Some("u=%2Fws%3Fa%3D1&ws=1"), "u").as_deref(), Some("/ws?a=1"));
        assert_eq!(query_value(Some("xu=1"), "u"), None);
        assert_eq!(page_link("//evil.example/", false), "/cdn-cgi/challenge-platform/page?to=%2F");
        let waf = Waf::new();
        let html = String::from_utf8(futures_body(page_at(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, false, "ray", Lang::En, "SIN", Level::Medium, None, Some("/back"), None))).unwrap();
        assert!(html.contains("\"r\":\"/back\""));
        let html = String::from_utf8(futures_body(page_at(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, false, "ray", Lang::En, "SIN", Level::Medium, None, Some("//evil"), None))).unwrap();
        let config: Value = serde_json::from_str(html.split("id=\"fc\">").nth(1).unwrap().split("</script>").next().unwrap()).unwrap();
        assert!(config.get("r").is_none());
    }

    #[test]
    fn firefox_behind_warp_and_a_filter_that_opens_https_passes_and_disguises_do_not() {
        // a person's Firefox (desktop and Android) on a Cloudflare WARP exit: many people share
        // the address, others behind it failed lately, and a filter on the way (Zero Trust's,
        // an antivirus) opens HTTPS, so the TLS fingerprint is the filter's (Chromium's family),
        // fingerprinting protection on (a CPU count of its own in workers, a noisy canvas)
        const FX_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0";
        const FX_ANDROID: &str = "Mozilla/5.0 (Android 15; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0";
        let filter_tls = Some("t13d1516h2_8daaf6152771_02713d6af862");
        let warp: IpAddr = "104.28.42.7".parse().unwrap();
        let waf = Waf::new();
        for _ in 0..30 {
            strike(&waf, warp, "python-requests/2.32");
        }
        let firefox = |ua: &str, plat: &str, touch: i64, pt: &str| {
            json!({
                "m": "click", "n": 600_000, "ms": 700,
                "s": {
                    "wd": false, "auto": [], "ua": ua, "uad": null, "langs": 2, "plug": 5, "hc": 4,
                    "scr": [1536, 864, 1536, 816, 24], "win": [1536, 730, 1536, 816], "tz": "Asia/Shanghai", "touch": touch,
                    "chrome": false, "own": 0, "wdp": true, "nat": 0, "gl": "Google Inc. (Intel) / ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0)",
                    "cdp": true, "notif": "default", "perm": "prompt", "eng": "sm", "evl": 37, "plat": plat,
                    "l0": "zh-CN", "cnv": false, "dev": 3,
                    "wk": { "ua": ua, "hc": 8, "plat": plat, "langs": 2, "wd": false }
                },
                "c": { "trusted": true, "dt": 1100, "detail": 1, "pt": pt, "hold": 90, "ctr": false },
                "ev": { "moves": 30, "dist": 600, "first": 200, "keys": 0, "touch": touch, "scroll": 0, "age": 2000, "lin": false }
            })
        };
        for (ua, plat, touch, pt) in [(FX_WIN, "Win32", 0, "mouse"), (FX_ANDROID, "Linux aarch64", 5, "touch")] {
            let mut h = HeaderMap::new();
            h.insert(header::USER_AGENT, HeaderValue::from_str(ua).unwrap());
            h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN,zh;q=0.8,en-US;q=0.5,en;q=0.3"));
            h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
            h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
            // the address's failures ask for a click and one level more, not the strictest
            let cfg = config(&waf, "z", warp, ua, false, Level::Medium, None);
            let t = Ticket::open(&waf, cfg["t"].as_str().unwrap()).unwrap();
            assert_eq!((cfg["c"].clone(), t.level), (json!(true), Level::High));
            let a = firefox(ua, plat, touch, pt);
            for level in [Level::Medium, Level::High, Level::UnderAttack] {
                let (outcome, score, why) = assess_at(&a, &h, true, true, level, filter_tls);
                assert_eq!(outcome, Outcome::Pass, "{ua} {level:?}: {score} {why:?}");
                assert!(why.contains(&"tls_other_client") && why.contains(&"worker_cpu_count"), "{why:?}");
            }
            // without a filter in between, the same
            assert_eq!(assess_at(&a, &h, true, true, Level::UnderAttack, Some("t13d1715h2_5b57614c22b0_5c2c66f702b0")).0, Outcome::Pass);

            // what is driven or disguised there still fails
            let fails = |patch: &dyn Fn(&mut Value), level: Level| {
                let mut b = a.clone();
                patch(&mut b);
                assess_at(&b, &h, true, true, level, filter_tls).0
            };
            // Chromium with a Firefox User-Agent: its engine shows, and so the TLS counts again
            assert_eq!(fails(&|b| b["s"]["eng"] = json!("v8"), Level::Medium), Outcome::Fail("automated"));
            assert_eq!(fails(&|b| b["s"]["evl"] = json!(33), Level::High), Outcome::Fail("automated"));
            // an engine the page could not tell proves nothing: Chromium's TLS stays a sign
            assert_eq!(fails(&|b| b["s"]["eng"] = json!(""), Level::High), Outcome::Fail("automated"));
            assert_eq!(fails(&|b| b["s"]["wd"] = json!(true), Level::Low), Outcome::Fail("webdriver"));
            // (functions that an extension wrapped are no reason; beside a worker that contradicts they count)
            assert_eq!(fails(&|b| b["s"]["nat"] = json!(1), Level::UnderAttack), Outcome::Pass);
            assert_eq!(fails(&|b| (b["s"]["nat"], b["s"]["wk"]["plat"]) = (json!(1), json!("MacIntel")), Level::Medium), Outcome::Fail("automated"));
            assert_eq!(fails(&|b| b["s"]["wk"]["plat"] = json!("MacIntel"), Level::High), Outcome::Fail("automated"));
        }
        // a visitor's own failures there still count in full
        for _ in 0..8 {
            strike(&waf, warp, FX_WIN);
        }
        let cfg = config(&waf, "z", warp, FX_WIN, false, Level::Medium, None);
        assert_eq!(Ticket::open(&waf, cfg["t"].as_str().unwrap()).unwrap().level, Level::UnderAttack);
    }

    #[test]
    fn firefox_whose_workers_word_things_otherwise_passes_and_a_worker_that_contradicts_does_not() {
        // plain WARP (its own TLS), fingerprinting protection on: the page and its worker round
        // the CPU count, word the platform and count the languages each their own way
        const FX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0";
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_static(FX));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN,zh;q=0.8,en-US;q=0.5,en;q=0.3"));
        let tls = Some("t13d1715h2_5b57614c22b0_5c2c66f702b0");
        let a = json!({
            "m": "click", "n": 300_000, "ms": 400,
            "s": {
                "wd": false, "auto": [], "ua": FX, "uad": null, "langs": 1, "plug": 5, "hc": 4,
                "scr": [1920, 1080, 1920, 1080, 24], "win": [1920, 960, 1920, 1080], "tz": "UTC", "touch": 0,
                "chrome": false, "own": 0, "wdp": true, "nat": 0, "gl": "Mozilla / Mozilla", "cdp": true,
                "notif": "default", "perm": "prompt", "eng": "sm", "evl": 37, "plat": "Linux x86_64", "l0": "zh-CN", "cnv": false,
                "wk": { "ua": FX, "hc": 16, "plat": "Linux aarch64", "langs": 3, "wd": false }
            },
            "c": { "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 80, "ctr": false },
            "ev": { "moves": 20, "dist": 400, "first": 100, "keys": 0, "touch": 0, "scroll": 0, "age": 1500, "lin": false }
        });
        for level in [Level::Medium, Level::High, Level::UnderAttack] {
            let (outcome, score, why) = assess_at(&a, &h, true, true, level, tls);
            assert_eq!(outcome, Outcome::Pass, "{level:?}: {score} {why:?}");
            assert!(why.contains(&"worker_differs"), "{why:?}");
        }
        // a worker on another platform than the User-Agent's, or one with no languages: a spoofed page
        for patch in [json!({ "plat": "Win32" }), json!({ "langs": 0 })] {
            let mut b = a.clone();
            for (k, v) in patch.as_object().unwrap() {
                b["s"]["wk"][k] = v.clone();
            }
            let (outcome, _, why) = assess_at(&b, &h, true, true, Level::High, tls);
            assert_eq!(outcome, Outcome::Fail("automated"), "{patch} {why:?}");
            assert!(why.contains(&"worker_mismatch"), "{why:?}");
        }
    }

    #[test]
    fn real_browsers_in_odd_places_pass_with_a_click_and_disguised_ones_still_fail() {
        // Firefox on Linux in a virtual machine, seen through noVNC: no GPU (llvmpipe), DevTools
        // open, resistFingerprinting on (noisy canvas, coarse clock, UTC, two CPUs), the box
        // loaded under the pointer, and the press timed by that coarse clock
        const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0";
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_static(FIREFOX));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN,zh;q=0.9,en;q=0.5"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        let firefox_tls = Some("t13d1715h2_5b57614c22b0_5c2c66f702b0");
        let vm = json!({
            "m": "click", "n": 300_000, "ms": 0,
            "s": {
                "wd": false, "auto": [], "ua": FIREFOX, "uad": null, "langs": 1, "plug": 5, "hc": 2,
                "scr": [1920, 1080, 1920, 1080, 24], "win": [1920, 960, 1920, 960], "tz": "UTC", "touch": 0,
                "chrome": false, "own": 0, "wdp": true, "nat": 0, "gl": "Mesa / llvmpipe (LLVM 19.1.7, 256 bits)",
                "cdp": true, "notif": "denied", "perm": "prompt", "eng": "sm", "evl": 37, "plat": "Linux x86_64",
                "l0": "en-US", "cnv": false, "dev": 0,
                "wk": { "ua": FIREFOX, "hc": 2, "plat": "Linux x86_64", "langs": 1, "wd": false }
            },
            "c": { "trusted": true, "dt": 1400, "detail": 1, "pt": "mouse", "hold": 0, "ctr": false },
            "ev": { "moves": 0, "dist": 0, "first": 0, "keys": 0, "touch": 0, "scroll": 0, "age": 1500 }
        });
        for level in [Level::Low, Level::Medium, Level::High, Level::UnderAttack] {
            let (outcome, score, why) = assess_at(&vm, &h, true, true, level, firefox_tls);
            assert_eq!(outcome, Outcome::Pass, "{level:?}: {score} {why:?}");
            assert!(score >= 7, "every quirk is still noted (and asks for a click): {why:?}");
            let (outcome, _, _) = assess_at(&vm, &h, true, false, level, firefox_tls);
            assert_eq!(outcome, Outcome::NeedClick, "{level:?}: without a click it is asked for one");
        }
        // and with an engine the page could not tell (a browser that rewords its errors)
        let mut odd = vm.clone();
        odd["s"]["eng"] = json!("");
        assert_eq!(assess_at(&odd, &h, true, true, Level::UnderAttack, firefox_tls).0, Outcome::Pass);

        // what is driven or disguised still fails, whatever the machine
        let fails = |patch: &dyn Fn(&mut Value), level: Level| {
            let mut a = vm.clone();
            patch(&mut a);
            assess_at(&a, &h, true, true, level, firefox_tls).0
        };
        assert_eq!(fails(&|a| a["s"]["wd"] = json!(true), Level::Low), Outcome::Fail("webdriver"), "geckodriver / Marionette");
        assert_eq!(fails(&|a| a["s"]["eng"] = json!("v8"), Level::Medium), Outcome::Fail("automated"), "Chrome with a Firefox User-Agent");
        assert_eq!(fails(&|a| a["s"]["nat"] = json!(2), Level::UnderAttack), Outcome::Pass, "functions wrapped by an extension");
        assert_eq!(fails(&|a| (a["s"]["nat"], a["s"]["wdp"]) = (json!(2), json!(false)), Level::Medium), Outcome::Fail("automated"), "navigator.webdriver patched, too");
        assert_eq!(fails(&|a| a["s"]["wk"]["plat"] = json!("Win32"), Level::High), Outcome::Fail("automated"), "a worker that tells another story");
        assert_eq!(fails(&|a| a["c"]["trusted"] = json!(false), Level::Low), Outcome::Fail("untrusted_click"));
        let mut not_firefox = h.clone();
        not_firefox.insert(header::USER_AGENT, HeaderValue::from_static(FIREFOX));
        // Chrome's TLS where the page showed Firefox's engine: a filter that opens HTTPS in between, not a lie
        assert_eq!(assess_at(&vm, &not_firefox, true, true, Level::Medium, Some("t13d1516h2_8daaf6152771_02713d6af862")).0, Outcome::Pass, "a filter's TLS");
        let mut unproven = vm.clone();
        unproven["s"]["eng"] = json!("");
        assert_eq!(assess_at(&unproven, &not_firefox, true, true, Level::Medium, Some("t13d1516h2_8daaf6152771_02713d6af862")).0, Outcome::Fail("automated"), "Chrome's TLS");
        // headless Chrome in disguise on the same kind of machine: its own contradiction, no client hints
        let mut ch = chrome_headers();
        ch.remove("sec-ch-ua");
        let mut stealth = person();
        stealth["s"]["gl"] = json!("Google Inc. (Google) / ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)");
        stealth["s"]["notif"] = json!("denied");
        stealth["m"] = json!("click");
        stealth["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 0, "ctr": true });
        assert_eq!(assess_at(&stealth, &ch, true, true, Level::Medium, None).0, Outcome::Fail("automated"));
    }

    #[test]
    fn a_browser_with_extensions_is_asked_for_a_click_and_never_refused_for_them() {
        const ALL: [Level; 5] = [Level::Off, Level::Low, Level::Medium, Level::High, Level::UnderAttack];
        let h = chrome_headers();
        let tls = Some("t13d1516h2_8daaf6152771_02713d6af862");
        let mut chrome = person();
        for (k, v) in [("eng", json!("v8")), ("evl", json!(33)), ("plat", json!("Win32")), ("l0", json!("zh-CN")), ("cnv", json!(true)), ("dev", json!(3))] {
            chrome["s"][k] = v;
        }
        chrome["s"]["wk"] = json!({ "ua": CHROME, "hc": 8, "plat": "Win32", "langs": 3, "wd": false });
        let with = |patch: &dyn Fn(&mut Value)| {
            let mut a = chrome.clone();
            patch(&mut a);
            a
        };
        let click = |mut a: Value| {
            a["m"] = json!("click");
            a["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 90, "ctr": false });
            a
        };
        let extension = |a: &mut Value| (a["s"]["nat"], a["s"]["own"]) = (json!(2), json!(1));
        let seen: [(Value, Vec<&str>); 3] = [
            // a desktop Chrome with a person's extensions, as it was refused on 2026-12-30
            (with(&extension), vec!["patched_natives", "navigator_own_properties"]),
            // the same, in a tab that was opened behind another
            (with(&|a| { extension(a); a["s"]["win"] = json!([0, 0, 0, 0]); }), vec!["no_outer_window", "patched_natives", "navigator_own_properties"]),
            // another visitor's, with DevTools open and a fingerprint blocker that works in workers otherwise
            (with(&|a| { a["s"]["nat"] = json!(1); a["s"]["cdp"] = json!(true); a["s"]["wk"]["langs"] = json!(1); }), vec!["worker_differs", "debugger_attached", "patched_natives"]),
        ];
        for (a, signals) in &seen {
            for level in ALL {
                let (outcome, _, why) = assess_at(a, &h, true, false, level, tls);
                assert_eq!((outcome, &why), (Outcome::NeedClick, signals), "{level:?}");
                // (it is clicked in a window that is shown)
                let mut shown = click(a.clone());
                shown["s"]["win"] = chrome["s"]["win"].clone();
                let (outcome, _, why) = assess_at(&shown, &h, true, true, level, tls);
                assert_eq!(outcome, Outcome::Pass, "{level:?} {why:?}");
            }
        }
        // every quirk there is on top, and eval wrapped as well
        let odd = with(&|a| {
            extension(a);
            for (k, v) in [("cdp", json!(true)), ("plug", json!(0)), ("cnv", json!(false)), ("dev", json!(0)), ("tz", json!("")), ("hc", json!(0)), ("evl", json!(29)), ("gl", json!("SwiftShader"))] {
                a["s"][k] = v;
            }
        });
        for level in ALL {
            assert_eq!(assess_at(&odd, &h, true, false, level, tls).0, Outcome::NeedClick, "{level:?}");
            assert_eq!(assess_at(&click(odd.clone()), &h, true, true, level, tls).0, Outcome::Pass, "{level:?}");
        }
        // a hand that drew one straight line is looked at once more, as without extensions
        let mut straight = click(with(&extension));
        straight["ev"]["lin"] = json!(true);
        for level in [Level::Low, Level::Medium, Level::High] {
            assert_eq!(assess_at(&straight, &h, true, true, level, tls).0, Outcome::Pass, "{level:?}");
        }

        // what no extension does fails as before, and more surely beside patched functions: with a click, too
        let signs: [(&str, &dyn Fn(&mut Value), Level); 9] = [
            ("webdriver", &|a| a["s"]["wd"] = json!(true), Level::Off),
            ("automation", &|a| a["s"]["auto"] = json!(["__pwInitScripts"]), Level::Off),
            ("user_agent_spoofed", &|a| a["s"]["wk"]["ua"] = json!("HeadlessChrome/131"), Level::Off),
            ("automated", &|a| a["s"]["wdp"] = json!(false), Level::Low),
            ("automated", &|a| a["s"]["eng"] = json!("sm"), Level::Low),
            ("automated", &|a| a["s"]["plat"] = json!("Linux x86_64"), Level::Low),
            ("automated", &|a| a["s"]["notif"] = json!("denied"), Level::Low),
            ("automated", &|a| a["s"]["wk"]["plat"] = json!("Linux x86_64"), Level::Low),
            ("automated", &|a| a["s"]["evl"] = json!(37), Level::Low),
        ];
        for (code, patch, level) in signs {
            let a = with(&|a| { extension(a); patch(a); });
            for (a, clicked) in [(a.clone(), false), (click(a), true)] {
                let (outcome, _, why) = assess_at(&a, &h, true, clicked, level, tls);
                assert_eq!(outcome, Outcome::Fail(code), "{level:?} {why:?}");
            }
        }
        assert_eq!(assess_at(&with(&extension), &h, true, false, Level::Low, Some("t13d1312h2_5b57614c22b0_3d5424432f57")).0, Outcome::NeedClick, "a filter that opens HTTPS");
        let unproven = with(&|a| { extension(a); a["s"]["eng"] = json!(""); });
        assert_eq!(assess_at(&unproven, &h, true, false, Level::Low, Some("t13d1312h2_5b57614c22b0_3d5424432f57")).0, Outcome::Fail("automated"), "another client's TLS");
        let mut windowless = click(with(&extension));
        windowless["s"]["win"] = json!([800, 600, 0, 0]);
        assert_eq!(assess_at(&windowless, &h, true, true, Level::Low, tls).0, Outcome::Fail("automated"), "clicked where there is no window");
    }

    #[test]
    fn a_click_settles_doubt_when_it_is_a_real_one() {
        let h = chrome_headers();
        let mut a = person();
        a["m"] = json!("click");
        a["s"]["cdp"] = json!(true); // DevTools open
        a["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse" });
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Pass);
        a["c"]["trusted"] = json!(false);
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Fail("untrusted_click"));
        a["c"] = json!({ "trusted": true, "dt": 40, "pt": "mouse" });
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Fail("too_fast"));
        // a keyboard or touch: no pointer movement needed
        a["c"] = json!({ "trusted": true, "dt": 900, "detail": 0, "pt": "" });
        a["ev"]["moves"] = json!(0);
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Pass);
    }

    #[test]
    fn tickets_are_sealed_and_bound() {
        let waf = Waf::new();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let t = Ticket::new("zone1", ip, CHROME, true);
        let sealed = t.seal(&waf);
        assert_eq!(Ticket::open(&waf, &sealed), Some(t.clone()));
        let (b64, mac) = sealed.split_once('.').unwrap();
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t.payload().replace("|1|", "|0|"));
        assert_eq!(Ticket::open(&waf, &format!("{forged}.{mac}")), None, "a changed ticket");
        assert_eq!(Ticket::open(&Waf::new(), &sealed), None, "another fleet's secret");
        assert!(Ticket::open(&waf, b64).is_none());
        // the work: found by searching, checked in one hash
        let easy = 8;
        let n = (0u64..).find(|n| work_done(&sealed, *n, easy)).unwrap();
        assert!(work_done(&sealed, n, easy));
        assert!(!(0..n).any(|m| work_done(&sealed, m, easy)));
    }

    #[test]
    fn a_script_is_fetched_a_few_times_and_a_flood_shuts_nobody_out() {
        let f = Fetched { cap: 3, seen: Default::default() };
        let now = 1_800_000_000;
        assert_eq!((0..5).map(|_| f.again("a", now, now)).collect::<Vec<_>>(), [true, true, true, false, false]);
        assert!(["b", "c", "d", "e", "e", "e", "e", "e"].iter().all(|n| f.again(n, now, now)), "full: let through");
        assert!(!f.again("a", now, now + 60));
        let later = now + TICKET_SECS + 6;
        assert!(f.again("g", later, later));
        assert_eq!(f.seen.lock().unwrap().0.len(), 1, "what is over is dropped");
    }

    #[test]
    fn the_slow_get_less_to_do_and_a_late_click_is_clicked_again() {
        let step = |kind, round, clicked| Step { kind, round, moved: false, clicked };
        assert_eq!(terms(Level::Medium, Step::FIRST), (19, 60));
        assert_eq!(terms(Level::UnderAttack, Step::FIRST), (21, 180));
        assert_eq!(terms(Level::UnderAttack, step(Kind::Machine, 2, false)), (17, 60));
        assert_eq!(terms(Level::Low, step(Kind::Click, 2, false)), (12, 300));
        assert_eq!(begun_again(step(Kind::Machine, 0, false)), Some(step(Kind::Machine, 1, false)));
        assert_eq!(begun_again(step(Kind::Machine, 0, true)), Some(step(Kind::Click, 1, false)), "a click is not carried over");
        assert_eq!(begun_again(step(Kind::Click, 2, false)), None);
    }

    #[test]
    fn a_flood_of_challenge_pages_does_not_make_a_script_each() {
        let seen = std::sync::atomic::AtomicU64::new(0);
        let brought = |second: u64, pages: usize| (0..pages).filter(|_| brings(&seen, second, std::sync::atomic::Ordering::Relaxed)).count() as u64;
        assert_eq!(brought(1_800_000_000, 5000), BROUGHT);
        assert_eq!(brought(1_800_000_001, 10), 10);
        assert_eq!(brought(1_800_000_001, 5000), BROUGHT - 10);
        assert!(page_script().contains("CFG.l ? CFG.s : null"));
    }

    #[test]
    fn the_page_carries_its_ticket_and_script() {
        let waf = Waf::new();
        let r = page(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, true, "ray1", Lang::Zh, "SIN");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.headers().get("fcf-mitigated").unwrap(), "challenge");
        let html = String::from_utf8(futures_body(r)).unwrap();
        let config: Value = serde_json::from_str(html.split("id=\"fc\">").nth(1).unwrap().split("</script>").next().unwrap()).unwrap();
        let ticket = Ticket::open(&waf, config["t"].as_str().unwrap()).unwrap();
        let plan = check_of(&waf, &ticket).unwrap();
        // the page's script, then the ticket's own, in one element that nothing in them closes
        let script = html.split("<script>").nth(1).unwrap().split("</script>").next().unwrap();
        assert!(script.starts_with(page_script()) && script.len() > page_script().len() + 2000);
        let own = script[page_script().len()..].to_ascii_lowercase();
        assert!(!own.contains("</") && !own.contains("<!") && !own.contains("<script"));
        assert!(!page_script().contains("__FCF_MARK_CSS__") && page_script().contains("fc-ring"));
        assert!(html.contains("class=\"fc-mk\"") && html.contains("fc-bar"));
        // its strings are not there to read
        assert!(!script[page_script().len()..].contains(&plan.tag));
        // a page of its own every time
        let again = String::from_utf8(futures_body(page(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, true, "ray1", Lang::Zh, "SIN"))).unwrap();
        assert_ne!(again.split("<script>").nth(1), html.split("<script>").nth(1));
    }

    #[test]
    fn checks_wait_longer_on_a_busy_node_or_a_slow_network() {
        assert_eq!(Pace::factor_of(0.2, 40.0), 1.0);
        assert_eq!(Pace::factor_of(1.75, 40.0), 2.0, "one more than the load counted as fine");
        assert_eq!(Pace::factor_of(0.2, 360.0), 3.0, "three times the round trip counted as fine");
        assert_eq!(Pace::factor_of(9.0, 900.0), PACE_MAX);
        assert_eq!((Pace::ttl_at(1.0, false), Pace::ttl_at(1.0, true)), (180, 300));
        assert_eq!(Pace::ttl_at(5.0, true) as u64, TICKET_SECS);
        let p = Pace { rtt_us: Default::default(), load_milli: Default::default(), load_at: Default::default() };
        p.note_rtt(std::time::Duration::from_millis(400));
        assert_eq!(p.rtt_us.load(std::sync::atomic::Ordering::Relaxed), 400_000);
        for _ in 0..40 {
            p.note_rtt(std::time::Duration::from_millis(40));
        }
        assert!(p.rtt_us.load(std::sync::atomic::Ordering::Relaxed) < 45_000, "an average that follows the network");
        // a ticket lasts as long as it was given, whatever the node's pace is now
        let waf = Waf::new();
        let mut t = Ticket::at("z", "198.51.100.7".parse().unwrap(), CHROME, false, Level::Medium);
        assert!(t.ttl >= 180 && !t.expired());
        t.ttl = 60;
        t.issued = now() - 70;
        let t = Ticket::open(&waf, &t.seal(&waf)).unwrap();
        assert_eq!(t.ttl, 60);
        assert!(t.expired());
    }

    /// The edge's answer to `body` sent to `path`, from the browser of [`chrome_headers`] at `ip`.
    fn post(waf: &std::sync::Arc<Waf>, ip: IpAddr, path: &str, body: &Value) -> (StatusCode, Value, Vec<String>) {
        post_with(waf, ip, path, body, "")
    }

    fn post_with(waf: &std::sync::Arc<Waf>, ip: IpAddr, path: &str, body: &Value, cookie: &str) -> (StatusCode, Value, Vec<String>) {
        let mut req = Request::builder().method(Method::POST).uri(path).body(full(body.to_string())).unwrap();
        *req.headers_mut() = chrome_headers();
        if !cookie.is_empty() {
            req.headers_mut().insert(header::COOKIE, cookie.parse().unwrap());
        }
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let resp = rt.block_on(answer_of(waf.clone(), ip, true, req, "ray".into(), "a".into()));
        let cookies = resp.headers().get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap().to_string()).collect();
        let status = resp.status();
        (status, serde_json::from_slice(&futures_body(resp)).unwrap(), cookies)
    }

    /// What a browser that ran the ticket's script sends: the work, done; the report, sealed by its plan.
    fn answer_to(waf: &Waf, sealed: &str, report: &Value, answers: Option<&[u32]>) -> (String, Value) {
        let t = Ticket::open(waf, sealed).unwrap();
        let plan = plan_of(waf, &t).unwrap();
        let mut report = report.clone();
        report["n"] = json!((0u64..).find(|n| work_done(sealed, *n, t.bits)).unwrap());
        report["ms"] = json!(900);
        (plan.path(ANSWER_BASE, sealed), plan.seal_report(&report, answers))
    }

    /// A ticket that asks for little work (so that the tests are quick), sealed.
    fn light(waf: &Waf, ip: IpAddr, level: Level, once: Option<&str>) -> String {
        let mut t = Ticket::once("z", ip, CHROME, false, level, once);
        t.bits = 8;
        t.seal(waf)
    }

    #[test]
    fn only_the_tickets_own_script_gets_an_answer_through() {
        let waf = std::sync::Arc::new(Waf::new());
        let ip: IpAddr = "198.51.100.20".parse().unwrap();
        let sealed = light(&waf, ip, Level::Low, None);
        let plan = plan_of(&waf, &Ticket::open(&waf, &sealed).unwrap()).unwrap();
        assert!(!plan.second);
        // its script: for the visitor it was made for, afresh every time
        let resp = stage_script(&waf, ip, &chrome_headers(), &sealed);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "private, no-store, max-age=0");
        let one = String::from_utf8(futures_body(resp)).unwrap();
        let two = String::from_utf8(futures_body(stage_script(&waf, ip, &chrome_headers(), &sealed))).unwrap();
        assert_ne!(one, two);
        assert!(!one.contains(&plan.tag) && !one.contains(&plan.reg) && !one.contains("</"));
        assert_eq!(stage_script(&waf, "198.51.100.21".parse().unwrap(), &chrome_headers(), &sealed).status(), StatusCode::FORBIDDEN);
        assert_eq!(stage_script(&waf, ip, &chrome_headers(), "x.y").status(), StatusCode::NOT_FOUND);

        // answers a script did not make: the wrong puzzle answers, another plan's path, a report in the clear
        let (path, body) = answer_to(&waf, &sealed, &person(), Some(&vec![7; plan.puzzles.len()]));
        assert_eq!(post(&waf, ip, &path, &body).1["code"], "bad_answer");
        assert_eq!(strikes(&waf, ip), 1);
        let sealed = light(&waf, ip, Level::Low, None);
        let (_, body) = answer_to(&waf, &sealed, &person(), None);
        let mut report = person();
        report["t"] = json!(sealed);
        assert_eq!(post(&waf, ip, &format!("{ANSWER_BASE}/abcdef/{sealed}"), &body).1["code"], "bad_path");
        let (path, _) = answer_to(&waf, &sealed, &person(), None);
        // wrapped under a name longer than any the plan picks (1 to 6 letters), so
        // a plan whose field happens to be "t" or "m" cannot read the clear report
        assert_eq!(post(&waf, ip, &path, &json!({ "in_the_clear": report.clone() })).1["code"], "bad_shape");
        assert_eq!(post(&waf, ip, VERIFY_PATH, &report).1["code"], "stale", "the old way of answering");
        assert_eq!(strikes(&waf, ip), 3, "each answer the script did not make counts");

        // the right answer: a pass, once
        let sealed = light(&waf, ip, Level::Low, Some("rule1"));
        let (path, body) = answer_to(&waf, &sealed, &person(), None);
        let (status, r, cookies) = post(&waf, ip, &path, &body);
        assert_eq!((status, r), (StatusCode::OK, json!({ "ok": true })));
        assert!(cookies[0].starts_with(CLEARANCE_COOKIE) && cookies[1].starts_with("fucf_clearance_pair=") && cookies[2].starts_with("fucf_once_rule1=") && cookies.len() == 3, "{cookies:?}");
        assert_eq!(strikes(&waf, ip), 0);
        assert_eq!(post(&waf, ip, &path, &body).1["code"], "ticket_used");
        assert_eq!(post(&waf, "198.51.100.21".parse().unwrap(), &path, &body).1["code"], "other_visitor");

        // a ticket of before the scripts is stale
        let mut old = Ticket::at("z", ip, CHROME, false, Level::Low);
        old.nonce = format!("p{}", random_hex());
        let old = old.seal(&waf);
        assert_eq!(post(&waf, ip, &format!("{ANSWER_BASE}/abcdef/{old}"), &body).1["code"], "stale");
        assert_eq!(stage_script(&waf, ip, &chrome_headers(), &old).status(), StatusCode::GONE);
    }

    #[test]
    fn passing_quietly_takes_no_pass_with_a_click_away() {
        let waf = std::sync::Arc::new(Waf::new());
        let ip: IpAddr = "198.51.100.25".parse().unwrap();
        for (clicked, zone, beside) in [(true, "z", true), (false, "z", false), (true, "another", false)] {
            let sealed = light(&waf, ip, Level::Low, None);
            let (path, body) = answer_to(&waf, &sealed, &person(), None);
            let had = format!("name=张三; {CLEARANCE_COOKIE}={}", waf.clearance_for(zone, ip, CHROME, clicked));
            let (_, r, set) = post_with(&waf, ip, &path, &body, &had);
            assert_eq!((r, set.len()), (json!({ "ok": true }), 2), "{clicked} {zone}: the pass and the one beside it for the other address family");
            let (name, token) = set[0].split_once('=').unwrap();
            assert_eq!(name == CLEARANCE_COOKIE_JS, beside, "{clicked} {zone}: {name}");
            // good for the JS challenge alone
            let info = |cookie: String| crate::expr::ReqInfo { ip: Some(ip), headers: vec![("user-agent".into(), CHROME.into()), ("cookie".into(), cookie)], ..Default::default() };
            let one = info(format!("{name}={}", token.split(';').next().unwrap()));
            assert!(waf.passed("z", &one, false) && !waf.passed("z", &one, true));
        }
    }

    #[test]
    fn a_browser_whose_user_agent_is_not_ascii_passes() {
        // (apps on Android name themselves, or the phone, in Chinese)
        let waf = std::sync::Arc::new(Waf::new());
        let ip: IpAddr = "198.51.100.26".parse().unwrap();
        let sent = [CHROME.as_bytes(), " 浏览器/1.0".as_bytes()].concat();
        let mut headers = chrome_headers();
        headers.insert(header::USER_AGENT, HeaderValue::from_bytes(&sent).unwrap());
        // the page's ticket is for the User-Agent as the rules read it
        let info = crate::expr::ReqInfo { ip: Some(ip), headers: super::super::header_pairs(&headers), ..Default::default() };
        let mut t = Ticket::once("z", ip, info.header("user-agent"), false, Level::Low, None);
        t.bits = 8;
        let sealed = t.seal(&waf);
        assert_eq!(stage_script(&waf, ip, &headers, &sealed).status(), StatusCode::OK);
        let mut report = person();
        for at in ["/s/ua", "/s/wk/ua"] {
            if let Some(v) = report.pointer_mut(at) {
                *v = json!(info.header("user-agent"));
            }
        }
        let (path, body) = answer_to(&waf, &sealed, &report, None);
        let mut req = Request::builder().method(Method::POST).uri(path).body(full(body.to_string())).unwrap();
        *req.headers_mut() = headers;
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let resp = rt.block_on(answer_of(waf.clone(), ip, true, req, "ray".into(), "a".into()));
        let pass = resp.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
        let mut next = info.clone();
        next.headers.push(("cookie".into(), pass.expect("a pass")));
        assert!(waf.passed("z", &next, false), "and the pass is good for its next request");
    }

    #[test]
    fn under_attack_a_second_script_follows_and_the_click_carries_over() {
        let waf = std::sync::Arc::new(Waf::new());
        let ip: IpAddr = "198.51.100.30".parse().unwrap();
        let mut t = Ticket::once("z", ip, CHROME, true, Level::UnderAttack, Some("rule9"));
        t.bits = 8;
        assert!(!plan_of(&waf, &t).unwrap().second, "never in tests, unless made so");
        t.nonce.replace_range(..1, "u");
        let sealed = t.seal(&waf);
        assert!(plan_of(&waf, &t).unwrap().second);
        let mut clicked = person();
        clicked["m"] = json!("click");
        clicked["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse" });
        let (path, body) = answer_to(&waf, &sealed, &clicked, None);
        let (status, r, cookies) = post(&waf, ip, &path, &body);
        assert_eq!((status, r["ok"].clone(), cookies.len()), (StatusCode::OK, json!(false), 0));
        let more = r["more"].as_str().unwrap().strip_prefix(&format!("{SCRIPT_BASE}/")).unwrap().to_string();
        let next = Ticket::open(&waf, &more).unwrap();
        let plan = plan_of(&waf, &next).unwrap();
        assert_eq!(r["k"], plan.reg);
        assert!(next.clicked_before() && !next.click && !plan.second && next.once_rule() == Some("rule9"));
        assert_eq!(next.stage(), Some(super::super::poly::Stage::Second));
        assert_eq!(stage_script(&waf, ip, &chrome_headers(), &more).status(), StatusCode::OK);
        // the first answer does not count twice
        assert_eq!(post(&waf, ip, &path, &body).1["code"], "ticket_used");
        // the second script's answer, without a click (doubt there is settled by the one made before)
        let mut doubtful = person();
        doubtful["s"]["cdp"] = json!(true);
        let (path, body) = answer_to(&waf, &more, &doubtful, None);
        let (status, r, cookies) = post(&waf, ip, &path, &body);
        assert_eq!((status, r), (StatusCode::OK, json!({ "ok": true })));
        assert_eq!(cookies.len(), 3, "the clearance, the one beside it, the rule's: {cookies:?}");
    }
}
