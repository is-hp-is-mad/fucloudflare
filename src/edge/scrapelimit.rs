//! The scraping limit (zone setting `scrape_limit`): who reads far more
//! pages than the site's visitors do is held back for a while, and how much
//! is too much follows the site's own traffic and what the client did, from
//! one minute to the next. No number is set by hand.
//!
//! What is counted: pages, that is `GET`s answered with HTML (`200` to
//! `299`), per client and window of [`WINDOW`] seconds. Pages new to the
//! client count, not the ones it read before, in this window or an earlier
//! one ([`KNOWN_SECS`]): a monitor looks at the same pages all day, a scraper
//! at new ones. An API's JSON, a WebSocket, a `POST`, a file, a page that is not there
//! (`404`) never count.
//! (Who asks for one page a thousand times is the rate limits' matter.)
//!
//! Who is told apart ([`Who`]):
//! - a program, by its address (IPv6: /64): it says so in its User-Agent, or
//!   scores as one (see super::botscore);
//! - a browser, or what looks like one, by address and User-Agent; and all
//!   the browsers of one address together, for a script that takes a new
//!   User-Agent for every page.
//!
//! Never counted nor held: search engines on their own networks, the fleet's
//! own nodes, whoever a firewall `skip` rule lets through.
//!
//! How much is allowed ([`limit`]), for a program in [`WINDOW`] seconds:
//!
//! ```text
//! base      three times what all but the busiest twentieth of the site's
//!           visitors read (95th percentile), 20 to 60; 30 while too few
//!           visitors were seen to say
//! traffic   divided by how many times its usual peak the site is busy now
//!           (1 to 4), once the usual peak is known: a quiet site can spare
//!           the pages, a busy one cannot
//! abuse     halved for an address the managed ruleset caught attacking
//!           lately, and again for each time it was held back today (at most
//!           twice)
//! floor     never under 10
//! ```
//!
//! ```text
//! a program                                                     1 x
//! a browser                                                     3 x
//! ... that passed the check, with or without a click            9 x
//! all browsers of an address without a pass, together          12 x
//! all browsers of an address that passed the check             36 x
//! ... all that passed it with a click                          36 x
//! ```
//!
//! What a client over its limit gets, for the pages it asks for: a program
//! `429` with `Retry-After`; a browser the JS check it passes in the
//! background; one that had passed it, the check that asks for a click; those
//! that clicked and still read hundreds of pages, `429`. For 1 minute, then
//! 5, 15 and 60 for whoever comes back over the limit within a day.
//!
//! Only pages are kept back ([`Waf::scraper`]). A request does not say
//! whether it is for one, and one that does may lie, so the answer decides:
//! where the site gave nothing but pages lately (same host, directory and
//! kind of name, [`shape`]) the request is stopped before it costs anything;
//! anywhere else it goes on, and an answer that turns out to be a page is
//! kept back then. (A page load of a browser that can be shown the check is
//! stopped at once in any case: it comes back when it passed, and a link
//! good for one visit is not used up.) So an API client, an agent or a download behind the
//! address of a scraper goes on, and so do the styles and pictures of the
//! last page a person got to see. Pages the client had read before the hold
//! go on too (a monitor's).
//!
//! It comes after the firewall rules, rate limits and the managed ruleset:
//! what those would have stopped, logged or counted, they do.
//!
//! Learned per node and zone ([`Learned`]): each node sees its own share of
//! the visitors. The past counts for less the older it is (half after
//! [`HALF_LIFE`]), and is kept over a restart. A flood cannot teach the node
//! that floods are usual: the base stays within its bounds, and one window
//! counts at most twice the usual peak. Holds, and the counts of programs, go
//! to the other nodes the way those of the rate limits do (super::fleetrate,
//! `Block`).
//!
//! What it does not see: a scraper spread over many addresses that reads
//! little from each, one that reads slowly, and one that takes a JSON API,
//! or answers to `POST`s, instead of the pages.

use super::waf::{Verdict, Waf};
use crate::expr::ReqInfo;
use crate::store::ZoneSnap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;

/// `off`; `log`: only an event; `on`.
pub const MODES: [&str; 3] = ["off", "log", "on"];
/// The source of its security events.
pub const SOURCE: &str = "scraping";
/// Seconds pages are counted over.
pub const WINDOW: u64 = 300;
/// For how long a client's pages are remembered (up to twice that), and half of how many.
const KNOWN_SECS: u64 = 3600;
const KNOWN_MAX: usize = 512;
/// The base while too little is known, and what it stays within.
const BASE: f64 = 30.0;
const BASE_MIN: f64 = 20.0;
const BASE_MAX: f64 = 60.0;
const FLOOR: f64 = 10.0;
/// Pages of the whole site per window that are never called busy.
const USUAL_MIN: f64 = 100.0;
/// How much a busy site divides the limits by at most.
const PRESSURE_MAX: f64 = 4.0;
/// How long a client is held back, by how often it was within [`STRIKE_SECS`].
const HOLDS: [u64; 4] = [60, 300, 900, 3600];
const STRIKE_SECS: u64 = 86400;
/// Seconds after which what was learned counts half.
pub const HALF_LIFE: u64 = 3 * 86400;
/// How much has to be seen before it is gone by: visitors' windows, and windows of the site.
const VISITORS_MIN: f32 = 50.0;
const WINDOWS_MIN: f32 = 24.0;
/// Bounds of what is kept.
const MAX_CLIENTS: usize = 20_000;
const MAX_PAGES: usize = 1_000_000;
/// ... of the shapes of paths, per zone, and for how long what one answered counts.
const MAX_SHAPES: usize = 4096;
const SHAPE_SECS: u64 = 3600;
const SWEEP_SECS: u64 = 60;
/// Refused requests of one client are logged once in this many seconds.
const TELL_SECS: u64 = 60;

// ------------------------------------------------------------- who reads --

/// How the client is counted, by the letter its key starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// `p|address`
    Program,
    /// `b|address|browser`
    Browser,
    /// `a|address`: the browsers of one address without a pass, together.
    Address,
    /// `s|address`: those that passed the check.
    Passed,
    /// `c|address`: those that passed it with a click.
    Clicked,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Class::Program => "program",
            Class::Browser => "browser",
            Class::Address | Class::Passed | Class::Clicked => "address",
        }
    }

    fn of_key(key: &str) -> Class {
        match key.as_bytes().first() {
            Some(b'p') => Class::Program,
            Some(b'a') => Class::Address,
            Some(b's') => Class::Passed,
            Some(b'c') => Class::Clicked,
            _ => Class::Browser,
        }
    }

    /// What it may read more than a program (`passed`: the check).
    fn times(self, passed: bool) -> f64 {
        match self {
            Class::Program => 1.0,
            Class::Browser if passed => 9.0,
            Class::Browser => 3.0,
            Class::Address => 12.0,
            Class::Passed | Class::Clicked => 36.0,
        }
    }
}

/// The check the client passed lately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    None,
    Script,
    Click,
}

struct Who {
    /// What it is counted under (see [`Class`]).
    keys: Vec<String>,
    pass: Pass,
}

impl Who {
    fn of(info: &ReqInfo, ip: IpAddr, passed: impl Fn(bool) -> bool) -> Who {
        let at = address(ip);
        let pass = if passed(true) {
            Pass::Click
        } else if passed(false) {
            Pass::Script
        } else {
            Pass::None
        };
        let browser = || format!("b|{at}|{}", super::challenge::ua_digest(info.header("user-agent")));
        let keys = match pass {
            // (a browser of low score that passed the check is a browser)
            Pass::None if super::botfight::says_what_it_is(info) || info.bot_score < 35 => vec![format!("p|{at}")],
            Pass::None => vec![browser(), format!("a|{at}")],
            Pass::Script => vec![browser(), format!("s|{at}")],
            Pass::Click => vec![format!("c|{at}")],
        };
        Who { keys, pass }
    }
}

/// An address as clients are told apart by: IPv6 by /64, the size one gets.
pub(super) fn address(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{}/64", std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// A request that could be answered with a page. Without a score it is the edge's own.
fn could_be_a_page(info: &ReqInfo) -> bool {
    info.method == "GET" && info.bot_score != 0 && !info.verified_crawler && !info.path.starts_with("/cdn-cgi/") && !info.path.starts_with("/.well-known/")
}

/// Is the answer a page?
fn is_a_page(status: u16, content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    has_a_say(status) && (kind == "text/html" || kind == "application/xhtml+xml")
}

/// Does the answer tell what is to be had at the path?
fn has_a_say(status: u16) -> bool {
    matches!(status, 200..=299)
}

fn hashed(of: impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::hash::DefaultHasher::new();
    of.hash(&mut h);
    h.finish()
}

/// Parameters that only keep an answer from being cached: a monitor's page
/// is the same page with them.
const CACHE_BUSTERS: &[&str] = &["_", "_t", "ts", "timestamp", "cb", "cachebust", "cache_bust", "cachebuster", "nocache", "rand", "uptime_kuma_cachebuster"];

/// The page a request is for.
fn page_of(info: &ReqInfo) -> u32 {
    let query: Vec<&str> = info.query.split('&').filter(|p| !p.is_empty() && !CACHE_BUSTERS.contains(&p.split('=').next().unwrap_or("").to_ascii_lowercase().as_str())).collect();
    hashed((&info.host, &info.path, query)) as u32
}

/// Paths that are likely answered alike: the same host and directory (parts
/// with digits taken for one another), the same extension of the name.
fn shape(info: &ReqInfo) -> u64 {
    let path = info.path.strip_suffix('/').unwrap_or(&info.path);
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let dir: Vec<&str> = dir.split('/').map(|part| if part.bytes().any(|b| b.is_ascii_digit()) { "#" } else { part }).collect();
    let kind = name.rsplit_once('.').map(|(_, kind)| kind.to_ascii_lowercase()).filter(|k| k.len() <= 8).unwrap_or_default();
    hashed((&info.host, dir, kind))
}

/// A request that may get a page, held against the limit once it is answered (see [`Waf::watch`]).
pub struct Watch {
    who: Who,
    page: u32,
    shape: u64,
    /// The client can be shown the check, and this is a page load, that shows it.
    check: bool,
    loads: bool,
    /// As the client sent it.
    info: ReqInfo,
}

impl Watch {
    /// Could the client get out of being held back by passing the check?
    pub fn can_show_check(&self) -> bool {
        self.check
    }

    /// Was it answered with a page? Several parts of a file at once hide
    /// what it is: where the path does not name a file, a page.
    pub fn got_a_page(&self, status: u16, content_type: &str) -> bool {
        let parts = || status == 206 && content_type.to_ascii_lowercase().starts_with("multipart/byteranges");
        let name = || self.info.path.rsplit('/').next().and_then(|n| n.rsplit_once('.')).map_or("", |(_, kind)| kind).to_ascii_lowercase();
        is_a_page(status, content_type) || parts() && matches!(name().as_str(), "" | "html" | "htm" | "xhtml" | "php" | "asp" | "aspx" | "jsp")
    }

    /// Does it ask for what a page load asks for? A call for JSON or a
    /// WebSocket's handshake is judged by its answer in any case.
    fn takes_pages(&self) -> bool {
        let accept = self.info.header("accept");
        self.info.header("upgrade").is_empty() && (accept.is_empty() || accept.starts_with("*/*") || accept.contains("text/html"))
    }

    /// What the client gets while it is held back, as the security events call it.
    fn gets(&self, click: bool) -> &'static str {
        match (self.check, click) {
            (false, _) => "block",
            (true, false) => "js_challenge",
            (true, true) => "managed_challenge",
        }
    }
}

/// The client is held back (see [`Waf::scraper`]).
pub struct Held {
    key: String,
    left: u64,
    pub(super) click: bool,
    /// What it gets in place of a page.
    pub verdict: Verdict,
    /// Pages are all there is where it asks: it gets that at once.
    pub certain: bool,
}

// ---------------------------------------------------------- what is usual --

/// Counts of values, by bucket, older ones worth less.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Seen {
    counts: Vec<f32>,
    /// When the counts were last brought up to date (unix seconds).
    at: u64,
}

impl Seen {
    fn add(&mut self, bucket: usize, buckets: usize, now: u64) {
        if self.counts.len() != buckets {
            *self = Seen { counts: vec![0.0; buckets], at: now };
        }
        let old = now.saturating_sub(self.at);
        if old > 0 {
            let left = 0.5f64.powf(old as f64 / HALF_LIFE as f64) as f32;
            self.counts.iter_mut().for_each(|c| *c *= left);
            self.at = now;
        }
        self.counts[bucket.min(buckets - 1)] += 1.0;
    }

    fn weight(&self) -> f32 {
        self.counts.iter().sum()
    }

    /// The bucket 95 in 100 are not above.
    fn p95(&self) -> usize {
        let (all, mut sum) = (self.weight(), 0.0);
        for (bucket, count) in self.counts.iter().enumerate() {
            sum += count;
            if sum >= all * 0.95 {
                return bucket;
            }
        }
        self.counts.len().saturating_sub(1)
    }
}

/// Pages a visitor read in a window: a bucket each, up to the highest base.
const VISITOR_BUCKETS: usize = BASE_MAX as usize + 1;
/// Pages of the site in a window: each bucket a fifth more than the one before.
const TRAFFIC_BUCKETS: usize = 80;
const TRAFFIC_STEP: f64 = 1.2;

fn traffic_bucket(pages: f64) -> usize {
    (pages.max(1.0).ln() / TRAFFIC_STEP.ln()).round() as usize
}

/// What a node knows of a zone's usual traffic.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Learned {
    visitors: Seen,
    traffic: Seen,
}

impl Learned {
    /// What the busiest visitors but a twentieth read in a window, once enough were seen.
    fn visitor(&self) -> Option<f64> {
        (self.visitors.weight() >= VISITORS_MIN).then(|| self.visitors.p95() as f64)
    }

    fn base(&self) -> f64 {
        self.visitor().map_or(BASE, |pages| (3.0 * pages).clamp(BASE_MIN, BASE_MAX))
    }

    /// The site's usual peak, in pages per window.
    fn usual(&self) -> f64 {
        match self.knows_the_traffic() {
            true => TRAFFIC_STEP.powi(self.traffic.p95() as i32).max(USUAL_MIN),
            false => USUAL_MIN,
        }
    }

    /// Were enough windows seen to say what is usual?
    fn knows_the_traffic(&self) -> bool {
        self.traffic.weight() >= WINDOWS_MIN
    }

    fn window_over(&mut self, pages: u32, now: u64) {
        // (a flood counts as twice the usual at most)
        let pages = if self.knows_the_traffic() { f64::from(pages).min(2.0 * self.usual()) } else { f64::from(pages) };
        self.traffic.add(traffic_bucket(pages), TRAFFIC_BUCKETS, now);
    }
}

#[derive(Default)]
struct Zone {
    learned: Learned,
    /// The window under way (its number), its pages, and those of the one before.
    window: u64,
    now: u32,
    before: u32,
    /// When a page, and when something else, was last to be had at paths of a shape.
    shapes: HashMap<u64, (u64, u64)>,
}

impl Zone {
    fn answered(&mut self, shape: u64, page: bool, now: u64) {
        if self.shapes.len() >= MAX_SHAPES && !self.shapes.contains_key(&shape) {
            self.shapes.retain(|_, (a, b)| (*a).max(*b) + SHAPE_SECS > now);
            if self.shapes.len() >= MAX_SHAPES {
                self.shapes.clear();
            }
        }
        let seen = self.shapes.entry(shape).or_default();
        *(if page { &mut seen.0 } else { &mut seen.1 }) = now;
    }

    /// Only pages were to be had there lately.
    fn only_pages(&self, shape: u64, now: u64) -> bool {
        self.shapes.get(&shape).is_some_and(|(page, other)| page + SHAPE_SECS > now && other + SHAPE_SECS <= now)
    }

    fn turn(&mut self, now: u64) {
        let window = now / WINDOW;
        if window == self.window {
            return;
        }
        if self.now > 0 {
            self.learned.window_over(self.now, now);
        }
        self.before = if window == self.window + 1 { self.now } else { 0 };
        (self.window, self.now) = (window, 0);
    }

    /// Pages in the last [`WINDOW`] seconds, about.
    fn pages(&self, now: u64) -> f64 {
        let gone = (now % WINDOW) as f64 / WINDOW as f64;
        f64::from(self.now) + f64::from(self.before) * (1.0 - gone)
    }

    /// How many times its usual peak the site is busy.
    fn pressure(&self, now: u64) -> f64 {
        if !self.learned.knows_the_traffic() {
            return 1.0;
        }
        (self.pages(now) / self.learned.usual()).clamp(1.0, PRESSURE_MAX)
    }
}

/// How many pages a client may read in a window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limit {
    pub pages: u32,
    pub base: f64,
    pub pressure: f64,
    pub attacked: bool,
    pub strikes: u32,
}

/// The limit of a client: see the head of this file.
pub fn limit(class: Class, passed: bool, base: f64, pressure: f64, attacked: bool, strikes: u32) -> Limit {
    let halved = u32::from(attacked) + strikes.min(2);
    let program = (base / pressure.max(1.0) / f64::from(1u32 << halved)).max(FLOOR);
    Limit { pages: (program * class.times(passed)).round() as u32, base, pressure, attacked, strikes }
}

// ------------------------------------------------------------ the counts --

#[derive(Default)]
struct Client {
    /// The window under way (0: none), and the pages new to the client in it.
    started: u64,
    new: HashSet<u32>,
    /// New pages past what is remembered one by one.
    more: u32,
    /// Pages it read before, the ones looked at since `since` and the ones before.
    known: HashSet<u32>,
    older: HashSet<u32>,
    since: u64,
    seen: u64,
    /// Held back until then (or, `logged`, only said to be), by the check
    /// with a click or without; nothing counts meanwhile.
    held: u64,
    click: bool,
    logged: bool,
}

impl Client {
    fn read(&self) -> u32 {
        self.new.len() as u32 + self.more
    }

    fn remembered(&self) -> usize {
        self.new.len() + self.known.len() + self.older.len()
    }

    fn remember(&mut self, page: u32, now: u64) {
        if self.known.len() >= KNOWN_MAX || now >= self.since + KNOWN_SECS {
            self.older = std::mem::take(&mut self.known);
            self.since = now;
        }
        self.known.insert(page);
    }

    /// Did it read the page before? Then it is remembered from now on.
    fn knows(&mut self, page: u32, now: u64) -> bool {
        let known = self.known.contains(&page) && now < self.since + 2 * KNOWN_SECS || self.older.contains(&page) && now < self.since + KNOWN_SECS;
        if known {
            self.remember(page, now);
        }
        known
    }

    /// The window is over, or the client is held back: its pages are known now.
    fn turn(&mut self, now: u64) {
        for page in std::mem::take(&mut self.new) {
            self.remember(page, now);
        }
        (self.started, self.more) = (0, 0);
    }

    fn is_over(&self, now: u64) -> bool {
        self.started != 0 && now >= self.started + WINDOW
    }
}

/// By zone and client (see [`strikes_as`]): how often it was held back, and when last.
type Strikes = HashMap<(String, String), (u32, u64)>;

/// What only the log said counts for the log alone.
fn strikes_as(zone: &str, key: &str, log_only: bool) -> (String, String) {
    (zone.to_string(), if log_only { format!("log {key}") } else { key.to_string() })
}

fn strikes_of(strikes: &Strikes, id: &(String, String), now: u64) -> u32 {
    strikes.get(id).filter(|(_, at)| at + STRIKE_SECS > now).map_or(0, |(n, _)| *n)
}

#[derive(Default)]
struct State {
    /// By zone and key (see [`Who::keys`]).
    clients: HashMap<(String, String), Client>,
    /// Pages remembered one by one, over all clients (about: each sweep sets it right).
    remembered: usize,
    zones: HashMap<String, Zone>,
    strikes: Strikes,
    /// When a held client's requests were last logged, and how many came since.
    told: HashMap<(String, String), (u64, u64)>,
    swept: u64,
}

impl State {
    /// Windows that are over: what visitors read in them is learned, then they go.
    fn sweep(&mut self, now: u64) {
        if now < self.swept + SWEEP_SECS && self.clients.len() < MAX_CLIENTS {
            return;
        }
        self.swept = now;
        let zones = &mut self.zones;
        self.clients.retain(|(zone, key), c| {
            if c.is_over(now) {
                if Class::of_key(key) == Class::Browser && c.read() > 0 {
                    zones.entry(zone.clone()).or_default().learned.visitors.add(c.read() as usize, VISITOR_BUCKETS, now);
                }
                c.turn(now);
            }
            now < c.seen + KNOWN_SECS
        });
        if self.clients.len() >= MAX_CLIENTS {
            // a flood of clients: those who read least go, down to well below the bound
            let weight = |c: &Client| c.remembered() as u32 + c.more;
            let mut reads: Vec<u32> = self.clients.values().map(weight).collect();
            let gone = self.clients.len() - MAX_CLIENTS / 4 * 3;
            let (_, least, _) = reads.select_nth_unstable(gone - 1);
            let (least, mut gone) = (*least, gone);
            self.clients.retain(|_, c| {
                let go = gone > 0 && weight(c) <= least;
                gone -= usize::from(go);
                !go
            });
        }
        self.remembered = self.clients.values().map(Client::remembered).sum();
        self.strikes.retain(|_, (_, at)| *at + STRIKE_SECS > now);
        self.told.retain(|_, (at, _)| *at + HOLDS[3] > now);
        if self.strikes.len() > MAX_CLIENTS {
            self.strikes.clear();
        }
        if self.told.len() > MAX_CLIENTS {
            self.told.clear();
        }
    }
}

/// One count, to be weighed with the other nodes'.
struct Count {
    key: String,
    read: u32,
    until: u64,
    limit: Limit,
}

#[derive(Default)]
pub struct ScrapeLimit {
    state: Mutex<State>,
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    zones: HashMap<String, Learned>,
}

impl ScrapeLimit {
    /// Whether an answer was a page is remembered for the shape of its path.
    fn answered(&self, zone: &str, watch: &Watch, page: bool, now: u64) {
        self.state.lock().unwrap().zones.entry(zone.to_string()).or_default().answered(watch.shape, page, now);
    }

    /// An answer ([`ScrapeLimit::answered`]): a page counts for the site and for whoever read it.
    fn count(&self, zone: &str, watch: &Watch, page: bool, attacked: bool, log_only: bool, now: u64) -> Vec<Count> {
        let mut state = self.state.lock().unwrap();
        state.sweep(now);
        let state = &mut *state;
        let site = state.zones.entry(zone.to_string()).or_default();
        site.answered(watch.shape, page, now);
        if !page {
            return Vec::new();
        }
        site.turn(now);
        site.now = site.now.saturating_add(1);
        let (base, pressure) = (site.learned.base(), site.pressure(now));
        let passed = watch.who.pass != Pass::None;
        let mut out = Vec::new();
        for key in &watch.who.keys {
            let id = (zone.to_string(), key.clone());
            let strikes = strikes_of(&state.strikes, &strikes_as(zone, key, log_only), now);
            let c = state.clients.entry(id).or_default();
            c.seen = now;
            // answers still under way when it was held back; not those to a browser that passed the check since
            let class = Class::of_key(key);
            if now < c.held && c.logged == log_only && (c.click || !passed || class != Class::Browser) {
                continue;
            }
            if c.is_over(now) {
                if class == Class::Browser && c.read() > 0 {
                    site.learned.visitors.add(c.read() as usize, VISITOR_BUCKETS, now);
                }
                c.turn(now);
            }
            if c.started == 0 {
                c.started = now;
            }
            if c.new.contains(&watch.page) || c.knows(watch.page, now) {
                // (nothing new)
            } else if state.remembered < MAX_PAGES {
                c.new.insert(watch.page);
                state.remembered += 1;
            } else {
                c.more = c.more.saturating_add(1);
            }
            out.push(Count {
                key: key.clone(),
                read: c.read(),
                until: c.started + WINDOW,
                limit: limit(class, passed, base, pressure, attacked, strikes),
            });
        }
        out
    }

    /// The client is over its limit: one strike more, and it starts over
    /// after. For how long it is held back; None when another request of its
    /// just was the one.
    fn strike(&self, zone: &str, key: &str, click: bool, log_only: bool, now: u64) -> Option<u64> {
        let mut state = self.state.lock().unwrap();
        let id = (zone.to_string(), key.to_string());
        let counted = strikes_as(zone, key, log_only);
        let before = strikes_of(&state.strikes, &counted, now);
        let secs = HOLDS[(before as usize).min(HOLDS.len() - 1)];
        let c = state.clients.get_mut(&id).filter(|c| c.started != 0)?;
        c.turn(now);
        (c.held, c.click, c.logged) = (now + secs, click, log_only);
        state.strikes.insert(counted, (before + 1, now));
        state.told.insert(id, (now, 0));
        Some(secs)
    }

    /// Another node (or this one: then nothing changes) holds the client back
    /// until then: it starts over here as well, and how long it is says how
    /// often it was.
    fn held_elsewhere(&self, zone: &str, key: &str, click: bool, until: u64, now: u64) {
        let Some(left) = until.checked_sub(now).filter(|s| *s > 0) else { return };
        let mut state = self.state.lock().unwrap();
        state.sweep(now);
        let id = (zone.to_string(), key.to_string());
        let c = state.clients.entry(id.clone()).or_default();
        if until > c.held || c.logged {
            c.turn(now);
            (c.held, c.click, c.logged, c.seen) = (until, click, false, now);
        }
        let times = HOLDS.iter().position(|secs| left <= *secs).unwrap_or(HOLDS.len() - 1) as u32 + 1;
        let before = strikes_of(&state.strikes, &id, now);
        if times > before {
            state.strikes.insert(id, (times, now));
        }
    }

    /// May a held client have what it asks for all the same: a page it knew?
    /// Else, whether there are only pages where it asks.
    fn asks_for_a_page(&self, zone: &str, key: &str, watch: &Watch, now: u64) -> Option<bool> {
        let mut state = self.state.lock().unwrap();
        if let Some(c) = state.clients.get_mut(&(zone.to_string(), key.to_string())) {
            if c.knows(watch.page, now) {
                return None;
            }
        }
        Some(state.zones.get(zone).is_some_and(|site| site.only_pages(watch.shape, now)))
    }

    /// A request of a held client was stopped: how many were since the last
    /// one logged, when it is time to log one.
    fn tell(&self, zone: &str, key: &str, now: u64) -> Option<u64> {
        let mut state = self.state.lock().unwrap();
        let (at, stopped) = state.told.entry((zone.to_string(), key.to_string())).or_insert((0, 0));
        *stopped += 1;
        if now < *at + TELL_SECS {
            return None;
        }
        *at = now;
        Some(std::mem::take(stopped))
    }

    fn view(&self, zone: &str, now: u64) -> Value {
        let mut state = self.state.lock().unwrap();
        state.sweep(now);
        let site = state.zones.entry(zone.to_string()).or_default();
        site.turn(now);
        let (base, pressure) = (site.learned.base(), site.pressure(now));
        let pages = |class| limit(class, false, base, pressure, false, 0).pages;
        json!({
            "window_seconds": WINDOW,
            "base": base.round(),
            "learned": site.learned.visitor().is_some(),
            "visitor_pages": site.learned.visitor(),
            "usual_pages": site.learned.knows_the_traffic().then(|| site.learned.usual().round()),
            "pages": site.pages(now).round(),
            "pressure": (pressure * 10.0).round() / 10.0,
            "limits": { "program": pages(Class::Program), "browser": pages(Class::Browser), "address": pages(Class::Address) },
        })
    }

    fn load(&self, path: &std::path::Path) {
        let Ok(bytes) = std::fs::read(path) else { return };
        match serde_json::from_slice::<Saved>(&bytes) {
            Ok(saved) => {
                let fits = |l: &Learned| [&l.visitors, &l.traffic].iter().all(|s| s.counts.iter().all(|c| c.is_finite() && *c >= 0.0));
                let mut state = self.state.lock().unwrap();
                for (zone, learned) in saved.zones.into_iter().filter(|(_, l)| fits(l)) {
                    state.zones.entry(zone).or_default().learned = learned;
                }
            }
            Err(e) => tracing::warn!("ignoring unreadable scraping limit file {}: {e}", path.display()),
        }
    }

    fn save(&self, path: &std::path::Path, zones: &HashSet<String>) -> std::io::Result<()> {
        let saved = {
            let mut state = self.state.lock().unwrap();
            state.zones.retain(|id, _| zones.contains(id));
            Saved { zones: state.zones.iter().filter(|(_, z)| z.learned != Learned::default()).map(|(id, z)| (id.clone(), z.learned.clone())).collect() }
        };
        if saved.zones.is_empty() && !path.exists() {
            return Ok(());
        }
        let bytes = serde_json::to_vec(&saved).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, path))
    }
}

// ------------------------------------------------------------- the edge --

/// The names holds and counts go by among the nodes (as a rate limit's id does).
fn held(zone: &str) -> String {
    format!("scrape|{zone}")
}
/// ... of a browser that has to click.
fn held_click(zone: &str) -> String {
    format!("scrape-click|{zone}")
}
/// Whose counts the nodes have done with when the client is held back: the
/// name they go by, where `rule` is one of the above.
pub(super) fn counted_as(rule: &str) -> Option<String> {
    rule.strip_prefix("scrape|").or_else(|| rule.strip_prefix("scrape-click|")).map(held)
}

/// Why, for the security events.
fn explain(class: Class, count: &Count, elsewhere: u64, secs: u64) -> String {
    let l = &count.limit;
    let mut s = format!("Page scraping ({}): {} new pages", class.name(), count.read);
    if elsewhere > 0 {
        s.push_str(&format!(" and {elsewhere} on other nodes"));
    }
    s.push_str(&format!(" in {} minutes, limit {} (base {:.0}", WINDOW / 60, l.pages, l.base));
    if l.pressure >= 1.05 {
        s.push_str(&format!(", site at {:.1} times its usual peak", l.pressure));
    }
    if l.attacked {
        s.push_str(", attacked lately");
    }
    if l.strikes > 0 {
        s.push_str(&format!(", held back {} times in a day", l.strikes));
    }
    s.push_str(&format!("): held back for {secs} s"));
    s
}

impl Waf {
    /// A request that may be answered with a page, where the zone limits
    /// scraping. To be asked with the request as the client sent it, and not
    /// for one a `skip` rule let through or one of the fleet's own nodes.
    pub fn watch(&self, zone: &ZoneSnap, info: &ReqInfo) -> Option<Box<Watch>> {
        if zone.zone.settings.scrape_limit == "off" || !could_be_a_page(info) {
            return None;
        }
        let who = Who::of(info, info.ip?, |click| self.passed(&zone.zone.id, info, click));
        let tcp_ja4 = Some(info.ja4.as_str()).filter(|j| j.starts_with('t'));
        let loads = match info.header("sec-fetch-mode") {
            // (older browsers: by what they accept)
            "" => info.header("accept").contains("text/html"),
            mode => mode == "navigate",
        };
        let check = who.pass != Pass::Click && !super::botfight::says_what_it_is(info) && super::botfight::can_show_challenge(info, tcp_ja4);
        Some(Box::new(Watch { who, page: page_of(info), shape: shape(info), check, loads, info: info.clone() }))
    }

    /// Is the client held back, and may the request be for a page it is not to get?
    pub fn scraper(&self, zone: &ZoneSnap, watch: &Watch) -> Option<Held> {
        if zone.zone.settings.scrape_limit != "on" {
            return None;
        }
        let id = zone.zone.id.as_str();
        let (script, click) = (held(id), held_click(id));
        for key in &watch.who.keys {
            let (left, click) = match self.limited(&click, key) {
                Some(left) => (left, true),
                // (who passed the check since is through)
                None if watch.who.pass == Pass::Script => continue,
                None => match self.limited(&script, key) {
                    Some(left) => (left, false),
                    None => continue,
                },
            };
            let certain = match self.scrape.asks_for_a_page(id, key, watch, super::stats::now_secs()) {
                Some(only_pages) => only_pages && watch.takes_pages() || watch.check && watch.loads,
                None => continue,
            };
            let verdict = match watch.check {
                true => Verdict::Challenge { click, once: None },
                false => Verdict::RateLimited { retry_after: left },
            };
            return Some(Held { key: key.clone(), left, click, verdict, certain });
        }
        None
    }

    /// A held client's request was stopped, or its page kept back.
    pub fn scraper_stopped(&self, zone: &ZoneSnap, watch: &Watch, held: &Held, ray: &str) {
        let id = zone.zone.id.as_str();
        if let Some(n) = self.scrape.tell(id, &held.key, super::stats::now_secs()) {
            let class = Class::of_key(&held.key);
            let what = format!("Page scraping ({}): held back for {} s more, {n} requests stopped", class.name(), held.left);
            self.log(zone, &watch.info, ray, SOURCE, (class.name(), &what), watch.gets(held.click));
        }
    }

    /// The answer to a watched request: a page counts, and the client that is
    /// over its limit with it is held back from its next one on. One that was
    /// `kept` from the client counts for nobody.
    pub fn page_read(&self, zone: &ZoneSnap, watch: &Watch, status: u16, content_type: &str, kept: bool, ray: &str) {
        if !has_a_say(status) {
            return;
        }
        let (id, now) = (zone.zone.id.as_str(), super::stats::now_secs());
        let page = watch.got_a_page(status, content_type);
        if kept {
            return self.scrape.answered(id, watch, page, now);
        }
        let log_only = zone.zone.settings.scrape_limit != "on";
        let attacked = watch.info.ip.is_some_and(|ip| super::wafscore::recent(ip) > 0);
        for count in self.scrape.count(id, watch, page, attacked, log_only, now) {
            let class = Class::of_key(&count.key);
            // (browsers are counted on each node alone: their counts are large, and would crowd out the rate limits')
            let elsewhere = match class {
                Class::Program => self.told_elsewhere(&held(id), &count.key, count.read, count.limit.pages, count.until),
                _ => 0,
            };
            if !super::fleetrate::over(count.read, elsewhere, count.limit.pages) {
                continue;
            }
            let click = watch.who.pass == Pass::Script;
            let Some(secs) = self.scrape.strike(id, &count.key, click, log_only, now) else { continue };
            if !log_only {
                self.hold(&if click { held_click(id) } else { held(id) }, &count.key, secs);
            }
            let action = if log_only { "log" } else { watch.gets(click) };
            self.log(zone, &watch.info, ray, SOURCE, (class.name(), &explain(class, &count, elsewhere, secs)), action);
        }
    }

    /// See [`ScrapeLimit::held_elsewhere`].
    pub(super) fn scrape_held_elsewhere(&self, block: &super::waf::Block, now: u64) {
        let (click, zone) = match (block.rule.strip_prefix("scrape|"), block.rule.strip_prefix("scrape-click|")) {
            (Some(zone), _) => (false, zone),
            (_, Some(zone)) => (true, zone),
            _ => return,
        };
        self.scrape.held_elsewhere(zone, &block.key, click, block.until, now);
    }

    /// What this node goes by in the zone at this moment, and whom it holds back.
    pub fn scrape_view(&self, zone_id: &str, mode: &str) -> Value {
        let mut v = self.scrape.view(zone_id, super::stats::now_secs());
        v["mode"] = json!(mode);
        v["held"] = self
            .held_back(&[&held(zone_id), &held_click(zone_id)])
            .into_iter()
            .take(100)
            .map(|(key, left)| json!({ "class": Class::of_key(&key).name(), "address": key.split('|').nth(1).unwrap_or(""), "seconds": left }))
            .collect();
        v
    }

    pub fn load_scrape(&self, path: &std::path::Path) {
        self.scrape.load(path);
    }

    pub fn save_scrape(&self, path: &std::path::Path, zones: &HashSet<String>) -> std::io::Result<()> {
        if self.keeps_no_file() {
            return Ok(());
        }
        self.scrape.save(path, zones)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    fn info(ua: &str, score: i64) -> ReqInfo {
        ReqInfo { ip: Some("203.0.113.9".parse().unwrap()), method: "GET".into(), path: "/".into(), bot_score: score, headers: vec![("user-agent".into(), ua.into())], ..Default::default() }
    }

    fn watch(ua: &str, score: i64, ip: &str, page: u32) -> Watch {
        let info = info(ua, score);
        Watch { who: Who::of(&info, ip.parse().unwrap(), |_| false), page, shape: shape(&info), check: false, loads: false, info }
    }

    #[test]
    fn the_limit_follows_the_traffic_and_what_the_client_did() {
        let pages = |class, passed, base, pressure, attacked, strikes| limit(class, passed, base, pressure, attacked, strikes).pages;
        assert_eq!(pages(Class::Program, false, 30.0, 1.0, false, 0), 30);
        assert_eq!(pages(Class::Program, false, 30.0, 2.0, false, 0), 15);
        assert_eq!(pages(Class::Program, false, 60.0, 1.0, true, 1), 15);
        assert_eq!(pages(Class::Program, false, 30.0, 4.0, true, 9), 10, "the floor");
        assert_eq!(pages(Class::Browser, false, 30.0, 1.0, false, 0), 90);
        assert_eq!(pages(Class::Browser, true, 30.0, 1.0, false, 0), 270);
        assert_eq!(pages(Class::Address, false, 20.0, 1.0, false, 0), 240);
        assert_eq!((pages(Class::Passed, true, 30.0, 1.0, false, 0), pages(Class::Clicked, true, 30.0, 1.0, true, 0)), (1080, 540));
    }

    #[test]
    fn the_base_is_what_visitors_read_and_the_old_counts_less() {
        let mut l = Learned::default();
        for _ in 0..49 {
            l.visitors.add(12, VISITOR_BUCKETS, T);
        }
        assert_eq!((l.visitor(), l.base()), (None, 30.0), "too few to say");
        l.visitors.add(12, VISITOR_BUCKETS, T);
        assert_eq!(l.base(), 36.0);
        // two weeks later people read little
        for _ in 0..60 {
            l.visitors.add(2, VISITOR_BUCKETS, T + 14 * 86400);
        }
        assert_eq!((l.visitor(), l.base()), (Some(2.0), 20.0), "never under 20");
        for _ in 0..200 {
            l.visitors.add(5000, VISITOR_BUCKETS, T + 14 * 86400);
        }
        assert_eq!(l.base(), 60.0, "nor over 60");
        // the usual peak: a flood teaches little of itself
        for _ in 0..100 {
            l.window_over(300, T);
        }
        let usual = l.usual();
        assert!((250.0..=360.0).contains(&usual), "{usual}");
        for _ in 0..5 {
            l.window_over(1_000_000, T);
        }
        assert!(l.usual() <= 2.0 * 1.2 * usual, "{}", l.usual());
    }

    #[test]
    fn a_busy_site_tightens_and_calms_down_again() {
        let s = ScrapeLimit::default();
        let t = T / WINDOW * WINDOW;
        // how busy it usually is has to be known first: 100 pages is as good as nothing
        assert_eq!(s.view("z", t)["usual_pages"], Value::Null);
        for _ in 0..24 {
            assert_eq!(s.state.lock().unwrap().zones.get_mut("z").unwrap().pressure(t), 1.0);
            s.state.lock().unwrap().zones.get_mut("z").unwrap().learned.window_over(20, t);
        }
        for i in 0..200u32 {
            s.count("z", &watch("Mozilla/5.0 Firefox/132.0", 70, &format!("198.51.{}.{}", i / 200, i % 200), 1), true, false, false, t + 10);
        }
        let last = s.count("z", &watch("curl/8", 20, "203.0.113.9", 1), true, false, false, t + 10).remove(0);
        assert_eq!(last.key, "p|203.0.113.9");
        assert!((last.limit.pressure - 2.01).abs() < 0.01 && last.limit.pages == 15, "{:?}", last.limit);
        let v = s.view("z", t + 10);
        assert_eq!((v["pages"].clone(), v["usual_pages"].clone(), v["limits"]["program"].clone()), (json!(201.0), json!(100.0), json!(15)));
        // half a window later half of it still counts, two windows later nothing; visitors that read
        // one page each were seen by then
        let v = s.view("z", t + WINDOW + WINDOW / 2);
        assert_eq!((v["pages"].clone(), v["visitor_pages"].clone(), v["limits"]["program"].clone()), (json!(101.0), json!(1.0), json!(20)));
        assert_eq!(s.view("z", t + 3 * WINDOW)["pages"], json!(0.0));
        // the visitors' windows were learned when they were over, the program's was not
        assert_eq!(s.state.lock().unwrap().zones["z"].learned.visitors.weight(), 200.0);
        assert_eq!(s.state.lock().unwrap().clients.len(), 401, "what they read is remembered for an hour");
        s.view("z", t + KNOWN_SECS + 100);
        assert!(s.state.lock().unwrap().clients.is_empty());
    }

    #[test]
    fn each_time_longer_and_a_day_later_from_the_start() {
        let s = ScrapeLimit::default();
        let mut held = Vec::new();
        for (n, at) in [(0u32, T), (1, T + 400), (2, T + 2000), (3, T + 5000), (4, T + 9000), (5, T + 9000 + STRIKE_SECS)] {
            let count = s.count("z", &watch("curl/8", 20, "203.0.113.9", n), true, false, false, at).remove(0);
            assert_eq!(count.limit.strikes, if n == 5 { 0 } else { n });
            held.push(s.strike("z", &count.key, false, false, at).unwrap());
            assert!(s.count("z", &watch("curl/8", 20, "203.0.113.9", 99), true, false, false, at + 1).is_empty(), "answers under way when it was held back");
            assert_eq!(s.strike("z", &count.key, false, false, at), None, "two requests at once are one time over");
        }
        assert_eq!(held, [60, 300, 900, 3600, 3600, 60]);
    }

    #[test]
    fn a_hold_of_another_node_counts_here_and_what_was_only_logged_does_not() {
        let s = ScrapeLimit::default();
        let count = |page, log_only, now| s.count("z", &watch("curl/8", 20, "203.0.113.9", page), true, false, log_only, now).pop();
        assert_eq!(count(1, true, T).unwrap().limit.strikes, 0);
        s.strike("z", "p|203.0.113.9", false, true, T).unwrap();
        assert_eq!(count(1, true, T + 100).unwrap().limit.strikes, 1);
        let first = count(2, false, T + 100).unwrap();
        assert_eq!(first.limit.strikes, 0, "the log held nobody back");
        s.held_elsewhere("z", "p|203.0.113.9", false, T + 100 + 285, T + 100);
        assert!(count(3, false, T + 101).is_none(), "held");
        let after = count(4, false, T + 500).unwrap();
        assert_eq!((after.read, after.limit.strikes), (1, 2), "it starts over; a hold of minutes is a second one");
        // told again, or of its own: nothing changes
        s.held_elsewhere("z", "p|203.0.113.9", false, T + 385, T + 384);
        assert_eq!(count(5, false, T + 501).map(|c| (c.read, c.limit.strikes)), Some((2, 2)));
    }

    #[test]
    fn several_parts_of_a_page_at_once_are_a_page() {
        let at = |path: &str| Watch { info: ReqInfo { path: path.into(), ..info("x", 20) }, ..watch("x", 20, "203.0.113.9", 1) };
        let kind = "multipart/byteranges; boundary=x";
        assert!(at("/post/1").got_a_page(206, kind) && at("/a.html").got_a_page(206, kind) && !at("/a.pdf").got_a_page(206, kind) && !at("/post/1").got_a_page(200, kind));
    }

    #[test]
    fn who_is_counted_as_what() {
        let keys = |i: &ReqInfo, ip: &str| Who::of(i, ip.parse().unwrap(), |_| false).keys.iter().map(|k| k.split('|').take(2).collect::<Vec<_>>().join("|")).collect::<Vec<_>>();
        assert_eq!(keys(&info("curl/8", 60), "2001:db8:1:2:3::1"), ["p|2001:db8:1:2::/64"]);
        assert_eq!(keys(&info("Mozilla/5.0 Firefox/132.0", 20), "::ffff:203.0.113.9"), ["p|203.0.113.9"], "scores as a program");
        assert_eq!(keys(&info("Mozilla/5.0 Firefox/132.0", 60), "203.0.113.9"), ["b|203.0.113.9", "a|203.0.113.9"]);
        // a browser of low score that passed the check is one
        let who = Who::of(&info("Mozilla/5.0 Firefox/132.0", 20), "203.0.113.9".parse().unwrap(), |click| !click);
        assert!(who.pass == Pass::Script && who.keys[0].starts_with("b|") && who.keys[1] == "s|203.0.113.9");
        assert!(could_be_a_page(&info("x", 20)) && !could_be_a_page(&info("x", 0)));
        assert!(!could_be_a_page(&ReqInfo { verified_crawler: true, ..info("x", 50) }));
        assert!(is_a_page(200, "text/HTML; charset=utf-8") && !is_a_page(404, "text/html") && !is_a_page(502, "text/html") && !is_a_page(200, "application/json") && !is_a_page(200, ""));
    }

    #[test]
    fn a_monitor_that_reads_the_same_pages_all_day_never_goes_over_and_reads_on_while_held() {
        let s = ScrapeLimit::default();
        let read = |page, now| s.count("z", &watch("Uptime-Kuma/1.23", 20, "203.0.113.9", page), true, false, false, now).remove(0);
        for page in 0..25 {
            read(page, T);
        }
        // 25 pages every 20 seconds, for half an hour
        for at in (20..1800).step_by(20) {
            for page in 0..25 {
                let count = read(page, T + at);
                assert!(count.read <= 25, "{at}: {}", count.read);
            }
        }
        s.strike("z", "p|203.0.113.9", false, false, T + 1800).unwrap();
        let asks = |page| s.asks_for_a_page("z", "p|203.0.113.9", &watch("curl/8", 20, "203.0.113.9", page), T + 1801);
        assert_eq!((asks(3), asks(900)), (None, Some(true)), "a scraper at its address does not take its pages away");
        // however much a scraper there reads, and not for hours after the monitor stopped looking
        let mut c = Client::default();
        for i in 0..5000u32 {
            c.remember(1000 + i, T + u64::from(i));
            assert!(i > 0 || !c.knows(7, T));
            if i == 0 {
                c.remember(7, T);
            }
            assert!(i % 60 != 0 || c.knows(7, T + u64::from(i)), "{i}");
        }
        assert!(c.known.len() <= KNOWN_MAX && c.older.len() <= KNOWN_MAX && !c.knows(7, T + 5000 + 2 * KNOWN_SECS));
        // what only keeps an answer from being cached makes no other page
        let at = |query: &str| page_of(&ReqInfo { query: query.into(), ..info("x", 20) });
        assert!(at("") == at("_t=1") && at("id=1&ts=5") == at("id=1&ts=6") && at("id=1") != at("id=2"));
    }

    #[test]
    fn where_only_pages_are_to_be_had_is_learned_from_the_answers() {
        let of = |path: &str| shape(&ReqInfo { path: path.into(), ..info("x", 20) });
        assert!(of("/post/1") == of("/post/hello") && of("/u/17/a") == of("/u/4/b/") && of("/post/1") != of("/post/1.png") && of("/post/1") != of("/v1/items"));
        let mut z = Zone::default();
        z.answered(1, true, T);
        assert!(z.only_pages(1, T) && !z.only_pages(2, T), "never seen: the answer will tell");
        z.answered(1, false, T);
        assert!(!z.only_pages(1, T + 10) && !z.only_pages(1, T + SHAPE_SECS + 1));
        z.answered(1, true, T + SHAPE_SECS);
        assert!(z.only_pages(1, T + SHAPE_SECS + 1), "nothing but pages for an hour");
        for i in 0..2 * MAX_SHAPES as u64 {
            z.answered(i, true, T);
        }
        assert!(z.shapes.len() <= MAX_SHAPES);
    }

    #[test]
    fn a_flood_of_clients_drops_the_ones_that_read_least() {
        let s = ScrapeLimit::default();
        for page in 0..10 {
            s.count("z", &watch("curl/8", 20, "203.0.113.9", page), true, false, false, T);
        }
        for i in 0..(MAX_CLIENTS as u32 + 100) {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string();
            s.count("z", &watch("curl/8", 20, &ip, 1), true, false, false, T);
        }
        let state = s.state.lock().unwrap();
        assert!(state.clients.len() <= MAX_CLIENTS, "{}", state.clients.len());
        assert_eq!(state.clients[&("z".to_string(), "p|203.0.113.9".to_string())].read(), 10);
    }

    #[test]
    fn what_was_learned_is_kept_over_a_restart_and_goes_with_its_zone() {
        let dir = std::env::temp_dir().join(format!("fucf-scrape-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scrape-limit.json");
        let s = ScrapeLimit::default();
        let zones = |ids: &[&str]| ids.iter().map(|z| z.to_string()).collect::<HashSet<_>>();
        s.save(&path, &zones(&["z"])).unwrap();
        assert!(!path.exists(), "nothing to keep");
        for zone in ["z", "gone"] {
            for i in 0..60 {
                s.state.lock().unwrap().zones.entry(zone.into()).or_default().learned.visitors.add(15, VISITOR_BUCKETS, T + i);
            }
        }
        s.save(&path, &zones(&["z"])).unwrap();
        let next = ScrapeLimit::default();
        next.load(&path);
        let state = next.state.lock().unwrap();
        assert_eq!((state.zones.len(), state.zones["z"].learned.base()), (1, 45.0));
        drop(state);
        std::fs::write(&path, r#"{"zones":{"z":{"visitors":{"counts":[-1.0],"at":0}}}}"#).unwrap();
        let next = ScrapeLimit::default();
        next.load(&path);
        assert!(next.state.lock().unwrap().zones.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
