//! Web Analytics: page views of a zone, counted by a script of the edge's own.
//!
//! With the zone setting `web_analytics` `on`, every HTML page the zone
//! answers with `200` to a `GET` (from the origin, the cache or a Worker;
//! never a page the edge makes itself, nor on a paused zone) gets [`TAG`]
//! before its last `</body>`, put in by the same reading of the page that
//! places Scrape Shield's decoder (crate::edge::scrape::rewrite_with), in the
//! one decoding pass the fcf script and Scrape Shield already share. The
//! script ([`SCRIPT_PATH`], `web-analytics.js`) is the edge's own and loads
//! nothing else: once the page has loaded it sends one beacon to
//! [`BEACON_PATH`] on the page's own host with `navigator.sendBeacon`, made
//! of the page's path (never its query or fragment), the referrer's host
//! name and the load time from Navigation Timing. It uses no cookie, no
//! storage and no identifier, and sends nothing when the browser asks not
//! to be tracked (`navigator.doNotTrack`, Global Privacy Control); the
//! endpoint drops a beacon that comes with `DNT: 1` or `Sec-GPC: 1` too.
//!
//! The endpoint is public by nature, so it takes little: a body of at most
//! [`MAX_BODY`] bytes, [`RATE_PER_IP`] beacons a minute per address (IPv6 per
//! /64, the limiter of Page Shield), only beacons that name the very host
//! they were posted to, and from a browser only when its `Origin` and
//! `Sec-Fetch-Site` say the same site. What it keeps of a beacon is added at
//! once to the zone's counts of that day (UTC, by the clock of the node that
//! took it): the path, the referrer host, the visitor's country as the
//! edge's GeoIP tells it, a device class read from the `User-Agent`
//! ([`DEVICES`]) and the load time in one of a few buckets
//! ([`LOAD_BOUNDS`]). The beacon itself, the address and the `User-Agent`
//! are never kept: there is nothing per visitor to keep.
//!
//! A zone keeps [`RETENTION_DAYS`] days; a day at most [`MAX_PATHS`] paths
//! and [`MAX_REFERRERS`] referrer hosts of its own, every one after those
//! counted as "other" (and a node at most [`MAX_KEYS`] of them all together).
//!
//! Where the counts live: like Page Shield's scripts (crate::edge::pageshield),
//! not like configuration. Every node adds what it took to its own tables;
//! what it added since its last report goes out with the next one
//! (crate::reports, every 15 to 60 seconds, counted once however it
//! travels), every peer adds that to its tables, and writes them to
//! `web-analytics.json` in its data directory with the other analytics.

use super::pageshield::PerIpRate;
use super::{full, Body, Edge};
use crate::items::Settings;
use crate::store::StoreError;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The script put into the zone's pages.
pub const SCRIPT_PATH: &str = "/cdn-cgi/scripts/web-analytics.js";
/// Where the script sends its beacon (on the page's own host).
pub const BEACON_PATH: &str = "/cdn-cgi/rum";
/// The tag that brings the script into a page.
pub const TAG: &str = "<script defer src=\"/cdn-cgi/scripts/web-analytics.js\"></script>";
const SCRIPT: &str = include_str!("web-analytics.js");
/// The values of the zone setting `web_analytics`.
pub const VALUES: [&str; 2] = ["off", "on"];
/// Bytes of one beacon.
pub const MAX_BODY: usize = 2048;
/// Beacons one address (an IPv6 /64) may send a minute.
pub const RATE_PER_IP: u32 = 120;
/// Days a zone's counts are kept (today included).
pub const RETENTION_DAYS: u32 = 90;
/// Paths and referrer hosts a zone keeps of its own per day; the rest are "other".
pub const MAX_PATHS: usize = 200;
pub const MAX_REFERRERS: usize = 100;
/// Paths and referrer hosts a node keeps of its own, all zones and days
/// together (a bound on its memory); past it, new ones are "other".
pub const MAX_KEYS: usize = 1_000_000;
/// Bytes of a kept path.
pub const MAX_PATH: usize = 512;
/// The upper bounds (milliseconds) of the load time buckets; the last
/// bucket holds everything above, up to [`MAX_LOAD_MS`].
pub const LOAD_BOUNDS: [u64; 8] = [100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000];
const BUCKETS: usize = LOAD_BOUNDS.len() + 1;
/// The longest load time a beacon may tell (an hour).
pub const MAX_LOAD_MS: u64 = 3_600_000;
/// The device classes, read from the `User-Agent` (which is not kept).
pub const DEVICES: [&str; 4] = ["desktop", "mobile", "tablet", "other"];
/// The country of a visitor the GeoIP does not place.
pub const UNKNOWN_COUNTRY: &str = "XX";
/// Days of zones waiting to be told to the other nodes.
const MAX_OUTBOX: usize = 1_000;
/// Days of zones one report tells (the rest wait for the next one).
pub const REPORT_BATCH: usize = 50;
/// No count grows past this (what another node tells included).
const MAX_COUNT: u64 = 1 << 40;
/// Entries of the top lists a summary gives at most.
const MAX_LIMIT: usize = 100;
const DAY_SECS: u64 = 86_400;

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The UTC day of a unix time, as days since 1970-01-01.
pub fn day_of(secs: u64) -> u32 {
    (secs / DAY_SECS).min(u32::MAX as u64) as u32
}

/// A day as `YYYY-MM-DD`.
pub fn date(day: u32) -> String {
    chrono::DateTime::from_timestamp(day as i64 * DAY_SECS as i64, 0).map(|t| t.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// A `YYYY-MM-DD` date as a day.
fn parse_date(text: &str) -> Option<u32> {
    let d = chrono::NaiveDate::parse_from_str(text.trim(), "%Y-%m-%d").ok()?;
    let secs = d.and_hms_opt(0, 0, 0)?.and_utc().timestamp();
    u32::try_from(secs / DAY_SECS as i64).ok().filter(|_| secs >= 0)
}

fn add(a: u64, b: u64) -> u64 {
    a.saturating_add(b).min(MAX_COUNT)
}

// ----------------------------------------------------------- settings ----

/// Is Web Analytics on for the zone?
pub fn on(settings: &Settings) -> bool {
    settings.web_analytics == "on"
}

/// Does a request ask for a page the beacon may go into? A `GET` of a zone
/// that is not paused and has Web Analytics on (the answer decides the rest,
/// see [`takes`]).
pub fn wanted(settings: &Settings, paused: bool, method: &Method) -> bool {
    on(settings) && !paused && *method == Method::GET
}

/// Does the beacon go into this answer? A `200` that is not a page the edge
/// made itself (crate::edge::errpages); that it is HTML, and not too large
/// to rewrite, the rewrite itself sees.
pub fn takes(wanted: bool, resp: &Response<Body>) -> bool {
    wanted && resp.status() == StatusCode::OK && resp.extensions().get::<super::errpages::Kind>().is_none()
}

/// The tags to put into `page`: none when it loads the script already (an
/// origin that is itself behind an edge with Web Analytics on).
pub fn tags(page: &[u8]) -> &'static [&'static str] {
    let needle = SCRIPT_PATH.as_bytes();
    if page.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle)) {
        &[]
    } else {
        &[TAG]
    }
}

/// `GET /zones/{id}/web_analytics`.
pub fn view(settings: &Settings) -> Value {
    json!({
        "value": settings.web_analytics,
        "script": SCRIPT_PATH,
        "endpoint": BEACON_PATH,
        "retention_days": RETENTION_DAYS,
    })
}

/// The value of the setting after `PATCH /zones/{id}/web_analytics`
/// (`{"value": "on"}` or `"off"`, as `/settings/web_analytics` takes it).
pub fn patch(body: &Value) -> Result<String, StoreError> {
    let Some(fields) = body.as_object() else { return Err(StoreError::Invalid("the body is a JSON object".into())) };
    if let Some(other) = fields.keys().find(|k| k.as_str() != "value") {
        return Err(StoreError::Invalid(format!("unknown field '{other}' (known: value)")));
    }
    match fields.get("value").and_then(Value::as_str) {
        Some(v) if VALUES.contains(&v) => Ok(v.to_string()),
        _ => Err(StoreError::Invalid("value is \"on\" or \"off\"".into())),
    }
}

// ------------------------------------------------------------ beacons ----

/// What is kept of one beacon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beacon {
    /// The page's path, without query or fragment.
    pub path: String,
    /// The referrer's host name; empty for none.
    pub referrer: String,
    /// How long the page took to load, when the browser could tell.
    pub load_ms: Option<u64>,
}

/// A beacon as the script sends it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    h: String,
    p: String,
    #[serde(default)]
    r: Option<String>,
    #[serde(default)]
    t: Option<u64>,
}

/// Why a beacon was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Method,
    TooLarge,
    MediaType,
    Unreadable,
    /// It names another host than the one it was posted to.
    OtherHost,
    /// A browser says it comes from another site's page.
    OtherSite,
    TooMany,
}

impl Refusal {
    fn status(self) -> StatusCode {
        match self {
            Refusal::Method => StatusCode::METHOD_NOT_ALLOWED,
            Refusal::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Refusal::MediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Refusal::Unreadable => StatusCode::BAD_REQUEST,
            Refusal::OtherHost | Refusal::OtherSite => StatusCode::FORBIDDEN,
            Refusal::TooMany => StatusCode::TOO_MANY_REQUESTS,
        }
    }
}

/// A byte that may stand in a path as browsers send `location.pathname`
/// (RFC 3986: unreserved, sub-delims, `:`, `@`, `/` and percent escapes):
/// nothing else is kept, so a kept path is safe to show anywhere as text.
fn path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%".contains(&b)
}

/// A page's path as it is kept: from `/`, without query or fragment, at
/// most [`MAX_PATH`] bytes of [`path_byte`]s, and none of the edge's own
/// under `/cdn-cgi/`. Nothing for anything else.
pub fn page_path(raw: &str) -> Option<String> {
    let path = &raw[..raw.find(['?', '#']).unwrap_or(raw.len())];
    let own = path == "/cdn-cgi" || path.starts_with("/cdn-cgi/");
    (path.starts_with('/') && path.len() <= MAX_PATH && path.bytes().all(path_byte) && !own).then(|| path.to_string())
}

/// A referrer's host as it is kept: lowercase, without a trailing dot, an
/// IPv6 address without brackets; empty stays empty (no referrer). Nothing
/// for what is no host name.
pub fn referrer_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Some(String::new());
    }
    if let Some(inside) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return inside.parse::<Ipv6Addr>().ok().map(|a| a.to_string());
    }
    let host = raw.trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (host.len() <= 253 && host.split('.').all(label_ok)).then_some(host)
}

/// The beacon in `body`, posted to `host`.
pub fn parse(body: &[u8], host: &str) -> Result<Beacon, Refusal> {
    let raw: Raw = serde_json::from_slice(body).map_err(|_| Refusal::Unreadable)?;
    if raw.h.len() > 255 || super::request_host(&raw.h) != host {
        return Err(Refusal::OtherHost);
    }
    let path = page_path(&raw.p).ok_or(Refusal::Unreadable)?;
    let referrer = referrer_host(raw.r.as_deref().unwrap_or_default()).ok_or(Refusal::Unreadable)?;
    if raw.t.is_some_and(|t| t > MAX_LOAD_MS) {
        return Err(Refusal::Unreadable);
    }
    Ok(Beacon { path, referrer, load_ms: raw.t })
}

/// The device class of a `User-Agent` (one of [`DEVICES`]).
pub fn device(user_agent: &str) -> &'static str {
    let ua = user_agent.to_ascii_lowercase();
    if ua.trim().is_empty() {
        "other"
    } else if ua.contains("ipad") || ua.contains("tablet") || (ua.contains("android") && !ua.contains("mobile")) {
        "tablet"
    } else if ua.contains("mobi") || ua.contains("iphone") || ua.contains("ipod") || ua.contains("android") {
        "mobile"
    } else {
        "desktop"
    }
}

/// A country as it is kept: ISO 3166-1 alpha-2, upper case, or [`UNKNOWN_COUNTRY`].
pub fn country(code: Option<&str>) -> String {
    match code {
        Some(c) if valid_country(c) => c.to_string(),
        _ => UNKNOWN_COUNTRY.to_string(),
    }
}

fn valid_country(c: &str) -> bool {
    c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())
}

// ------------------------------------------------------------- counts ----

/// The load time bucket of `ms`.
fn bucket(ms: u64) -> usize {
    LOAD_BOUNDS.iter().position(|&bound| ms <= bound).unwrap_or(LOAD_BOUNDS.len())
}

/// The upper bound of a bucket (the last one: [`MAX_LOAD_MS`]).
fn bound(i: usize) -> u64 {
    LOAD_BOUNDS.get(i).copied().unwrap_or(MAX_LOAD_MS)
}

/// Add `n` to `key` of a table that keeps at most `cap` keys: to its own
/// count when it has one, or there is room (in the table and in `room`, the
/// node's), else to `other`. Whether it has its own count.
fn add_capped(table: &mut BTreeMap<String, u64>, other: &mut u64, key: &str, n: u64, cap: usize, room: &mut usize) -> bool {
    if let Some(had) = table.get_mut(key) {
        *had = add(*had, n);
        return true;
    }
    if table.len() < cap && *room > 0 {
        table.insert(key.to_string(), n.min(MAX_COUNT));
        *room -= 1;
        return true;
    }
    *other = add(*other, n);
    false
}

/// What a zone saw on one day.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Day {
    pub views: u64,
    /// Views per path, and those of the paths past [`MAX_PATHS`].
    pub paths: BTreeMap<String, u64>,
    pub other_paths: u64,
    /// Views per referrer host (views without a referrer are in neither),
    /// and those of the hosts past [`MAX_REFERRERS`].
    pub referrers: BTreeMap<String, u64>,
    pub other_referrers: u64,
    /// Views per country ([`UNKNOWN_COUNTRY`] for those the GeoIP does not place).
    pub countries: BTreeMap<String, u64>,
    /// Views per device class.
    pub devices: BTreeMap<String, u64>,
    /// Load times per bucket of [`LOAD_BOUNDS`], and their sum.
    pub load: [u64; BUCKETS],
    pub load_sum_ms: u64,
}

impl Day {
    /// Paths and referrer hosts of their own (what [`MAX_KEYS`] counts).
    fn keys(&self) -> usize {
        self.paths.len() + self.referrers.len()
    }

    /// One view; whether its path and its referrer got counts of their own.
    fn view(&mut self, b: &Beacon, device: &str, country: &str, room: &mut usize) -> (bool, bool) {
        let path = add_capped(&mut self.paths, &mut self.other_paths, &b.path, 1, MAX_PATHS, room);
        let referrer = b.referrer.is_empty() || add_capped(&mut self.referrers, &mut self.other_referrers, &b.referrer, 1, MAX_REFERRERS, room);
        self.rest(b, device, country);
        (path, referrer)
    }

    /// The same view as another table counted it: its path and referrer
    /// as their own only where that one has them so.
    fn view_as(&mut self, b: &Beacon, device: &str, country: &str, (path, referrer): (bool, bool)) {
        let mut room = usize::MAX;
        if path {
            add_capped(&mut self.paths, &mut self.other_paths, &b.path, 1, MAX_PATHS, &mut room);
        } else {
            self.other_paths = add(self.other_paths, 1);
        }
        if referrer && !b.referrer.is_empty() {
            add_capped(&mut self.referrers, &mut self.other_referrers, &b.referrer, 1, MAX_REFERRERS, &mut room);
        } else if !b.referrer.is_empty() {
            self.other_referrers = add(self.other_referrers, 1);
        }
        self.rest(b, device, country);
    }

    fn rest(&mut self, b: &Beacon, device: &str, country: &str) {
        self.views = add(self.views, 1);
        let c = self.countries.entry(country.to_string()).or_default();
        *c = add(*c, 1);
        let d = self.devices.entry(device.to_string()).or_default();
        *d = add(*d, 1);
        if let Some(ms) = b.load_ms {
            let i = bucket(ms);
            self.load[i] = add(self.load[i], 1);
            self.load_sum_ms = add(self.load_sum_ms, ms);
        }
    }

    /// Add `other` to this day, the caps applying to the keys new here.
    fn merge(&mut self, other: &Day, room: &mut usize) {
        self.views = add(self.views, other.views);
        for (path, &n) in &other.paths {
            add_capped(&mut self.paths, &mut self.other_paths, path, n, MAX_PATHS, room);
        }
        self.other_paths = add(self.other_paths, other.other_paths);
        for (host, &n) in &other.referrers {
            add_capped(&mut self.referrers, &mut self.other_referrers, host, n, MAX_REFERRERS, room);
        }
        self.other_referrers = add(self.other_referrers, other.other_referrers);
        for (k, &n) in &other.countries {
            let c = self.countries.entry(k.clone()).or_default();
            *c = add(*c, n);
        }
        for (k, &n) in &other.devices {
            let d = self.devices.entry(k.clone()).or_default();
            *d = add(*d, n);
        }
        for (i, &n) in other.load.iter().enumerate() {
            self.load[i] = add(self.load[i], n);
        }
        self.load_sum_ms = add(self.load_sum_ms, other.load_sum_ms);
    }

    /// What another node tells of a day, as this node would have counted
    /// it: keys this node would not keep are left out (with their counts),
    /// counts are bounded, and the tables no larger than their caps.
    fn cleaned(&self) -> Day {
        let capped = |n: &u64| (*n).min(MAX_COUNT);
        Day {
            views: capped(&self.views),
            paths: self.paths.iter().filter(|(p, _)| page_path(p).as_deref() == Some(p.as_str())).take(MAX_PATHS).map(|(p, n)| (p.clone(), capped(n))).collect(),
            other_paths: capped(&self.other_paths),
            referrers: self
                .referrers
                .iter()
                .filter(|(h, _)| !h.is_empty() && referrer_host(h).as_deref() == Some(h.as_str()))
                .take(MAX_REFERRERS)
                .map(|(h, n)| (h.clone(), capped(n)))
                .collect(),
            other_referrers: capped(&self.other_referrers),
            countries: self.countries.iter().filter(|(c, _)| valid_country(c)).map(|(c, n)| (c.clone(), capped(n))).collect(),
            devices: self.devices.iter().filter(|(d, _)| DEVICES.contains(&d.as_str())).map(|(d, n)| (d.clone(), capped(n))).collect(),
            load: self.load.map(|n| n.min(MAX_COUNT)),
            load_sum_ms: capped(&self.load_sum_ms),
        }
    }
}

/// One day of a zone as a node tells the others: what it counted since its
/// last report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DayReport {
    pub zone: String,
    pub day: u32,
    pub data: Day,
}

/// The first day kept on `today`.
fn first_day(today: u32) -> u32 {
    today.saturating_sub(RETENTION_DAYS - 1)
}

/// Is `day` one to keep on `today`? (Tomorrow too: another node's clock
/// may be a little ahead.)
fn keeps(day: u32, today: u32) -> bool {
    day >= first_day(today) && day <= today.saturating_add(1)
}

impl DayReport {
    /// What another node tells, if it makes sense: a zone id, a day kept
    /// now, and the day [`Day::cleaned`].
    fn checked(&self, today: u32) -> Option<Day> {
        let zone_ok = !self.zone.is_empty() && self.zone.len() <= 64 && self.zone.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        (zone_ok && keeps(self.day, today)).then(|| self.data.cleaned())
    }
}

/// `web_analytics` of a report, taken leniently (like `scripts`, see
/// crate::edge::pageshield::lenient): what cannot be read is left out
/// without failing the report.
pub fn lenient<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<DayReport>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Array(items) => items.into_iter().take(REPORT_BATCH).filter_map(|v| serde_json::from_value(v).ok()).collect(),
        _ => Vec::new(),
    })
}

type Outbox = HashMap<(String, u32), Day>;

#[derive(Default, Serialize, Deserialize)]
struct Inner {
    /// Per zone, its days.
    #[serde(default)]
    zones: HashMap<String, BTreeMap<u32, Day>>,
    /// Counted here, not told to the other nodes yet.
    #[serde(skip)]
    outbox: Outbox,
    /// Paths and referrer hosts of their own in `zones` (see [`MAX_KEYS`]).
    #[serde(skip)]
    keys: usize,
    /// The day the tables were last pruned on.
    #[serde(skip)]
    today: u32,
    #[serde(skip)]
    dirty: bool,
}

impl Inner {
    fn count_keys(&mut self) {
        self.keys = self.zones.values().flat_map(BTreeMap::values).map(Day::keys).sum();
    }

    /// Let go of the days no longer kept, once a day (and only forward: a
    /// clock set back keeps what it has).
    fn roll(&mut self, today: u32) {
        if today > self.today {
            self.today = today;
            self.prune(today, None);
        }
    }

    /// Let go of the days not kept on `today`, and of the zones not in
    /// `zones` when it is given.
    fn prune(&mut self, today: u32, zones: Option<&HashSet<String>>) {
        let before = (self.zones.len(), self.keys);
        if let Some(zones) = zones {
            self.zones.retain(|id, _| zones.contains(id));
            self.outbox.retain(|(id, _), _| zones.contains(id));
        }
        for days in self.zones.values_mut() {
            days.retain(|&d, _| keeps(d, today));
        }
        self.zones.retain(|_, days| !days.is_empty());
        self.outbox.retain(|&(_, d), _| keeps(d, today));
        self.count_keys();
        if (self.zones.len(), self.keys) != before {
            self.dirty = true;
        }
    }

    fn room(&self) -> usize {
        MAX_KEYS.saturating_sub(self.keys)
    }

    /// Add `data` (checked) to a day of a zone.
    fn merge(&mut self, zone: &str, day: u32, data: &Day) {
        let mut room = self.room();
        let before = room;
        self.zones.entry(zone.to_string()).or_default().entry(day).or_default().merge(data, &mut room);
        self.keys += before - room;
        self.dirty = true;
    }
}

/// Add to what the next report tells, up to [`MAX_OUTBOX`] days of zones.
fn to_tell(outbox: &mut Outbox, key: (String, u32), change: impl FnOnce(&mut Day)) {
    let len = outbox.len();
    match outbox.entry(key) {
        std::collections::hash_map::Entry::Occupied(mut had) => change(had.get_mut()),
        std::collections::hash_map::Entry::Vacant(slot) if len < MAX_OUTBOX => change(slot.insert(Day::default())),
        std::collections::hash_map::Entry::Vacant(_) => {}
    }
}

/// The counts of every zone as this node knows them, the ones to tell the
/// others, and the rate of the beacon endpoint.
#[derive(Default)]
pub struct WebAnalytics {
    inner: Mutex<Inner>,
    /// Keep an outbox for the reports to the other nodes.
    reporting: AtomicBool,
    /// Written to disk (see [`WebAnalytics::load`]); an accelerate node's is not.
    persist: bool,
    rate: PerIpRate,
}

impl WebAnalytics {
    /// The counts saved at `path` (none yet, or unreadable: none).
    pub fn load(path: &Path) -> WebAnalytics {
        let mut inner = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<Inner>(&bytes).unwrap_or_else(|e| {
                tracing::warn!("ignoring the unreadable Web Analytics counts in {}: {e}", path.display());
                Inner::default()
            }),
            Err(_) => Inner::default(),
        };
        inner.count_keys();
        WebAnalytics { inner: Mutex::new(inner), persist: true, ..WebAnalytics::default() }
    }

    /// Let go of zones not in `zones` and days no longer kept, then write
    /// the counts to `path` if they changed (an accelerate node writes
    /// nothing). The JSON is made outside the lock.
    pub fn save(&self, path: &Path, zones: &HashSet<String>) -> std::io::Result<()> {
        self.save_at(path, zones, day_of(unix_now()))
    }

    fn save_at(&self, path: &Path, zones: &HashSet<String>, today: u32) -> std::io::Result<()> {
        let kept = {
            let mut inner = self.inner.lock().unwrap();
            inner.prune(today, Some(zones));
            if !self.persist || !inner.dirty {
                return Ok(());
            }
            inner.dirty = false;
            inner.zones.clone()
        };
        let bytes = serde_json::to_vec(&json!({ "zones": kept })).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, path))
    }

    /// Start keeping an outbox for [`WebAnalytics::take_outbox`].
    pub fn set_reporting(&self) {
        self.reporting.store(true, Ordering::Relaxed);
    }

    /// May `ip` send another beacon now?
    pub fn allow(&self, ip: IpAddr, now: u64) -> bool {
        self.rate.allow(ip, now, RATE_PER_IP)
    }

    /// One page view of `zone` at `now`.
    pub fn record_at(&self, zone: &str, beacon: &Beacon, device: &str, country: &str, now: u64) {
        let today = day_of(now);
        let mut inner = self.inner.lock().unwrap();
        inner.roll(today);
        let mut room = inner.room();
        let before = room;
        let kept = inner.zones.entry(zone.to_string()).or_default().entry(today).or_default().view(beacon, device, country, &mut room);
        inner.keys += before - room;
        inner.dirty = true;
        if self.reporting.load(Ordering::Relaxed) {
            to_tell(&mut inner.outbox, (zone.to_string(), today), |d| d.view_as(beacon, device, country, kept));
        }
    }

    /// What the next report tells the other nodes (at most [`REPORT_BATCH`]
    /// days of zones; the rest wait for the report after).
    /// How many zone days wait in the outbox.
    pub fn outbox_len(&self) -> usize {
        self.inner.lock().unwrap().outbox.len()
    }

    pub fn take_outbox(&self) -> Vec<DayReport> {
        let mut inner = self.inner.lock().unwrap();
        let keys: Vec<(String, u32)> = inner.outbox.keys().take(REPORT_BATCH).cloned().collect();
        keys.into_iter().filter_map(|key| inner.outbox.remove(&key).map(|data| DayReport { zone: key.0, day: key.1, data })).collect()
    }

    /// A report that reached no other node: what it told goes back into the outbox.
    pub fn restore_outbox(&self, list: Vec<DayReport>) {
        let mut inner = self.inner.lock().unwrap();
        for r in list {
            to_tell(&mut inner.outbox, (r.zone, r.day), |d| {
                let mut room = usize::MAX;
                d.merge(&r.data, &mut room)
            });
        }
    }

    /// What another node told (each report once: see crate::reports).
    pub fn absorb(&self, list: &[DayReport]) {
        self.absorb_at(list, unix_now());
    }

    fn absorb_at(&self, list: &[DayReport], now: u64) {
        if list.is_empty() {
            return;
        }
        let today = day_of(now);
        let mut inner = self.inner.lock().unwrap();
        inner.roll(today);
        for r in list.iter().take(REPORT_BATCH) {
            if let Some(day) = r.checked(today) {
                inner.merge(&r.zone, r.day, &day);
            }
        }
    }

    /// The days of `zone` from `since` to `until` (both included) that have counts.
    pub fn days(&self, zone: &str, since: u32, until: u32) -> Vec<(u32, Day)> {
        if since > until {
            return Vec::new();
        }
        let inner = self.inner.lock().unwrap();
        inner.zones.get(zone).map(|days| days.range(since..=until).map(|(&d, day)| (d, day.clone())).collect()).unwrap_or_default()
    }
}

/// Take a beacon posted to `host` for the zone `zone_id`.
pub fn take(wa: &WebAnalytics, zone_id: &str, host: &str, body: &[u8], user_agent: &str, country_code: Option<&str>, now: u64) -> Result<(), Refusal> {
    let beacon = parse(body, host)?;
    wa.record_at(zone_id, &beacon, device(user_agent), &country(country_code), now);
    Ok(())
}

// ----------------------------------------------------------- endpoint ----

/// Is `endpoint` (what follows `/cdn-cgi/`) the beacon endpoint?
pub fn handles_beacon(endpoint: &str) -> bool {
    BEACON_PATH.strip_prefix("/cdn-cgi/") == Some(endpoint)
}

/// Is `endpoint` the script?
pub fn handles_script(endpoint: &str) -> bool {
    SCRIPT_PATH.strip_prefix("/cdn-cgi/") == Some(endpoint)
}

/// The script, for any host (it is the same everywhere and tells nothing).
pub fn script() -> Response<Body> {
    let mut resp = Response::new(full(SCRIPT));
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/javascript; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

/// An answer with no body (browsers do not read it).
fn answer(status: StatusCode) -> Response<Body> {
    let mut resp = Response::new(full(Bytes::new()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::METHOD_NOT_ALLOWED {
        resp.headers_mut().insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    resp
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().trim()
}

/// Is this a media type a beacon comes as? (`sendBeacon` with a string
/// sends `text/plain`.)
fn accepted(headers: &HeaderMap) -> bool {
    let media = header_text(headers, "content-type").split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    matches!(media.as_str(), "text/plain" | "application/json")
}

/// The browser asks not to be tracked.
fn not_tracked(headers: &HeaderMap) -> bool {
    header_text(headers, "dnt") == "1" || header_text(headers, "sec-gpc") == "1"
}

/// Does a browser say the beacon comes from a page of another site? An
/// `Origin` of another host (or `null`), or `Sec-Fetch-Site` other than
/// `same-origin`; a client that sends neither is taken by its body alone.
fn other_site(headers: &HeaderMap, host: &str) -> bool {
    let origin = header_text(headers, "origin");
    let origin_other = !origin.is_empty() && origin.split_once("://").is_none_or(|(_, rest)| super::request_host(rest.split('/').next().unwrap_or_default()) != host);
    let site = header_text(headers, "sec-fetch-site");
    origin_other || (!site.is_empty() && !site.eq_ignore_ascii_case("same-origin"))
}

/// A request body of at most `max` bytes, frame by frame.
async fn read_body(mut body: Body, max: usize) -> Result<Vec<u8>, Refusal> {
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Refusal::Unreadable)?;
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
        if bytes.len() > max {
            return Err(Refusal::TooLarge);
        }
    }
    Ok(bytes)
}

/// `POST /cdn-cgi/rum` on a host of a zone. A host whose zone does not have
/// Web Analytics on (or is paused) gets `204` and nothing is read: the
/// answer does not tell which zones have it. Everything it needs is owned
/// and nothing borrowed lives across its await, so the future is `Send`.
pub async fn serve(edge: Arc<Edge>, ip: IpAddr, req: Request<Body>, host: String) -> Response<Body> {
    if req.method() != Method::POST {
        return answer(Refusal::Method.status());
    }
    let zone_id = {
        let snap = edge.store.snapshot();
        match snap.edge_zone(&host) {
            Some(z) if on(&z.zone.settings) && !z.zone.paused => z.zone.id.clone(),
            _ => return answer(StatusCode::NO_CONTENT),
        }
    };
    let (parts, body) = req.into_parts();
    if not_tracked(&parts.headers) {
        return answer(StatusCode::NO_CONTENT);
    }
    if other_site(&parts.headers, &host) {
        return answer(Refusal::OtherSite.status());
    }
    let now = unix_now();
    if !edge.web_analytics.allow(ip, now) {
        return answer(Refusal::TooMany.status());
    }
    let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_BODY as u64) {
        return answer(Refusal::TooLarge.status());
    }
    if !accepted(&parts.headers) {
        return answer(Refusal::MediaType.status());
    }
    let user_agent = header_text(&parts.headers, "user-agent").to_string();
    let bytes = match read_body(body, MAX_BODY).await {
        Ok(bytes) => bytes,
        Err(refusal) => return answer(refusal.status()),
    };
    let located = edge.geo.get().and_then(|geo| geo.locate(ip).country);
    match take(&edge.web_analytics, &zone_id, &host, &bytes, &user_agent, located.as_deref(), now) {
        Ok(()) => answer(StatusCode::NO_CONTENT),
        Err(refusal) => answer(refusal.status()),
    }
}

// ---------------------------------------------------------------- API ----

/// The load times of `load` (buckets of [`LOAD_BOUNDS`]): how many, their
/// average, and the 50th, 75th and 95th percentiles as the upper bound of
/// the bucket they fall in (each "at most this many milliseconds"); `null`s
/// when there are none.
fn load_json(load: &[u64; BUCKETS], sum: u64, buckets: bool) -> Value {
    let samples: u64 = load.iter().fold(0, |a, &n| add(a, n));
    let percentile = |q: u64| -> Value {
        if samples == 0 {
            return Value::Null;
        }
        // the smallest rank at or past q percent of the samples
        let rank = (samples.saturating_mul(q)).div_ceil(100).max(1);
        let mut seen = 0u64;
        for (i, &n) in load.iter().enumerate() {
            seen = seen.saturating_add(n);
            if seen >= rank {
                return json!(bound(i));
            }
        }
        json!(MAX_LOAD_MS)
    };
    let mut out = json!({
        "samples": samples,
        "avg_ms": if samples == 0 { Value::Null } else { json!(sum / samples) },
        "p50_ms": percentile(50),
        "p75_ms": percentile(75),
        "p95_ms": percentile(95),
    });
    if buckets {
        out["buckets"] = load.iter().enumerate().map(|(i, &n)| json!({ "le_ms": bound(i), "count": n })).collect();
    }
    out
}

/// The `limit` largest of `table` (most views first, then by name), and
/// what the rest add up to with `other`.
fn top(table: &BTreeMap<String, u64>, other: u64, limit: usize) -> Value {
    let mut list: Vec<(&String, &u64)> = table.iter().collect();
    list.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let rest = list.iter().skip(limit).fold(other, |a, (_, n)| add(a, **n));
    json!({
        "top": list.iter().take(limit).map(|(k, n)| json!({ "value": k, "views": **n })).collect::<Vec<_>>(),
        "other": rest,
    })
}

/// `GET /zones/{id}/web_analytics/summary?since=&until=&limit=`: the views
/// of the days from `since` to `until` (UTC dates `YYYY-MM-DD`, both
/// included; by default the 7 days to `today`, at most
/// [`RETENTION_DAYS`] days), each day on its own and all of them together
/// with their `limit` (default 10, at most 100) top paths, referrer hosts,
/// countries and device classes. Unknown parameters are refused.
pub fn summary(wa: &WebAnalytics, zone_id: &str, q: &HashMap<String, String>, today: u32) -> Result<Value, String> {
    if let Some(key) = q.keys().find(|k| !["since", "until", "limit"].contains(&k.as_str())) {
        return Err(format!("unknown parameter '{key}' (known: since, until, limit)"));
    }
    let date_param = |key: &str| -> Result<Option<u32>, String> {
        q.get(key).map(|v| parse_date(v).ok_or_else(|| format!("{key} is a date like 2026-01-31"))).transpose()
    };
    let until = date_param("until")?.unwrap_or(today);
    let since = date_param("since")?.unwrap_or(until.saturating_sub(6));
    if since > until {
        return Err("since is not after until".into());
    }
    if until - since >= RETENTION_DAYS {
        return Err(format!("at most {RETENTION_DAYS} days at once"));
    }
    let limit = match q.get("limit") {
        None => 10,
        Some(v) => v.trim().parse::<usize>().ok().filter(|n| (1..=MAX_LIMIT).contains(n)).ok_or_else(|| format!("limit is 1 to {MAX_LIMIT}"))?,
    };
    let found: BTreeMap<u32, Day> = wa.days(zone_id, since, until).into_iter().collect();
    let mut total = Day::default();
    let mut room = usize::MAX;
    let mut days = Vec::new();
    for d in since..=until {
        let day = found.get(&d).cloned().unwrap_or_default();
        total.merge(&day, &mut room);
        days.push(json!({ "date": date(d), "views": day.views, "load_ms": load_json(&day.load, day.load_sum_ms, false) }));
    }
    // views without a referrer, as far as the counts tell
    let referred = total.referrers.values().fold(total.other_referrers, |a, &n| add(a, n));
    let mut referrers = top(&total.referrers, total.other_referrers, limit);
    referrers["none"] = json!(total.views.saturating_sub(referred));
    Ok(json!({
        "since": date(since),
        "until": date(until),
        "views": total.views,
        "load_ms": load_json(&total.load, total.load_sum_ms, true),
        "days": days,
        "paths": top(&total.paths, total.other_paths, limit),
        "referrers": referrers,
        "countries": top(&total.countries, 0, limit),
        "devices": top(&total.devices, 0, limit),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::scrape::{self, Pages};

    /// 2027-01-15T12:00:00Z.
    const NOW: u64 = 1_800_000_000 - 1_800_000_000 % DAY_SECS + 12 * 3600;
    const HOST: &str = "www.example.com";

    fn today() -> u32 {
        day_of(NOW)
    }

    fn beacon(path: &str, referrer: &str, load_ms: Option<u64>) -> Beacon {
        Beacon { path: path.into(), referrer: referrer.into(), load_ms }
    }

    fn body(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    /// The page with the beacon in it, as the edge puts it (with Scrape
    /// Shield's `pages`, and the fcf script when `fcf`).
    fn placed(page: &str, pages: Pages, fcf: bool) -> String {
        let bytes = page.as_bytes();
        let cut = scrape::rewrite_with(bytes, pages, tags(bytes), &mut || 0x21);
        let base = cut.as_deref().unwrap_or(bytes);
        let out = if fcf { super::super::with_script(base).or(cut) } else { cut };
        String::from_utf8(out.unwrap_or_else(|| bytes.to_vec())).unwrap()
    }

    #[test]
    fn the_beacon_goes_before_the_last_body_end_tag_of_the_markup() {
        let out = placed("<html><head><title>t</title></head><body><p>hi</p></body></html>", Pages::default(), false);
        assert_eq!(out, format!("<html><head><title>t</title></head><body><p>hi</p>{TAG}</body></html>"));
        // a </body> in a comment or a script is no end of the body
        let page = "<body><p>a</p><!-- </body> --><script>var s = '</body>';</script></body></html>";
        assert_eq!(placed(page, Pages::default(), false), format!("<body><p>a</p><!-- </body> --><script>var s = '</body>';</script>{TAG}</body></html>"));
        // case does not matter, and it goes before the last one
        let out = placed("<BODY><p>a</p></BODY><p>late</p></BODY>", Pages::default(), false);
        assert_eq!(out, format!("<BODY><p>a</p></BODY><p>late</p>{TAG}</BODY>"));
    }

    #[test]
    fn without_a_body_end_tag_the_beacon_goes_at_the_end_or_before_what_never_ends() {
        assert_eq!(placed("<p>no end tag</p>", Pages::default(), false), format!("<p>no end tag</p>{TAG}"));
        assert_eq!(placed("", Pages::default(), false), TAG);
        // a comment or a script that runs to the end of the page would swallow it
        assert_eq!(placed("<p>a</p><!-- never closed", Pages::default(), false), format!("<p>a</p>{TAG}<!-- never closed"));
        assert_eq!(placed("<p>a</p><script>var a = 1", Pages::default(), false), format!("<p>a</p>{TAG}<script>var a = 1"));
    }

    #[test]
    fn the_beacon_sits_with_scrape_shields_decoder_and_the_fcf_script() {
        let page = "<html><head></head><body><p>a@example.com</p><!--sse--><p>s</p><!--/sse--></body></html>";
        let pages = Pages { obfuscate: true, exclude: true };
        let out = placed(page, pages, true);
        // the fcf script in the head, the decoder and then the beacon before </body>
        assert!(out.starts_with(&format!("<html><head>{}</head><body><p><span class=\"__cf_email__\"", super::super::SCRIPT_TAG)), "{out}");
        assert!(out.ends_with(&format!("<!--sse--><!--/sse-->{}{TAG}</body></html>", "<script src=\"/cdn-cgi/scripts/email-decode.js\" defer></script>")), "{out}");
        assert_eq!(out.matches(TAG).count(), 1);
        // nothing hidden: the beacon alone, and the fcf script
        let out = placed("<head></head><body><p>plain</p></body>", Pages { obfuscate: true, exclude: false }, true);
        assert_eq!(out, format!("<head>{}</head><body><p>plain</p>{TAG}</body>", super::super::SCRIPT_TAG));
    }

    #[test]
    fn a_page_that_loads_the_script_already_does_not_get_it_twice_and_a_large_one_none() {
        let page = format!("<body><p>x</p>{}</body>", TAG.to_uppercase());
        assert!(tags(page.as_bytes()).is_empty());
        assert_eq!(scrape::rewrite_with(page.as_bytes(), Pages::default(), tags(page.as_bytes()), &mut || 1), None, "nothing to change");
        let big = format!("<body>{}</body>", "x".repeat(3 << 20));
        assert_eq!(scrape::rewrite_with(big.as_bytes(), Pages::default(), &[TAG], &mut || 1), None, "too large to read: left as it came");
    }

    #[test]
    fn only_a_get_of_an_active_zone_with_it_on_and_a_200_that_the_origin_made_gets_the_beacon() {
        let mut s = Settings::default();
        assert_eq!(s.web_analytics, "off", "off by default");
        assert!(!wanted(&s, false, &Method::GET));
        s.web_analytics = "on".into();
        assert!(wanted(&s, false, &Method::GET));
        assert!(!wanted(&s, true, &Method::GET), "a paused zone");
        assert!(!wanted(&s, false, &Method::HEAD) && !wanted(&s, false, &Method::POST));
        let resp = |status: u16| {
            let mut r = Response::new(full("<p>x</p>"));
            *r.status_mut() = StatusCode::from_u16(status).unwrap();
            r
        };
        assert!(takes(true, &resp(200)));
        assert!(!takes(false, &resp(200)));
        for status in [204, 206, 301, 304, 404, 500, 503] {
            assert!(!takes(true, &resp(status)), "{status}");
        }
        let edge_page = super::super::errpages::mark(resp(200), super::super::errpages::Kind::Node);
        assert!(!takes(true, &edge_page), "a page of the edge's own");
    }

    #[test]
    fn a_beacon_is_read_with_its_query_and_fragment_left_out() {
        let b = parse(&body(json!({ "h": "WWW.Example.com.", "p": "/a/b%20c?token=secret#top", "r": "Search.Example.NET", "t": 1234 })), HOST).unwrap();
        assert_eq!(b, beacon("/a/b%20c", "search.example.net", Some(1234)));
        let b = parse(&body(json!({ "h": HOST, "p": "/", "r": "", "t": null })), HOST).unwrap();
        assert_eq!(b, beacon("/", "", None));
        let b = parse(&body(json!({ "h": HOST, "p": "/x" })), HOST).unwrap();
        assert_eq!(b, beacon("/x", "", None), "no referrer and no load time");
        let b = parse(&body(json!({ "h": HOST, "p": "/x", "r": "[2001:DB8::1]", "t": 0 })), HOST).unwrap();
        assert_eq!(b, beacon("/x", "2001:db8::1", Some(0)));
        let b = parse(&body(json!({ "h": "[2001:db8::5]", "p": "/" })), "2001:db8::5").unwrap();
        assert_eq!(b.path, "/");
    }

    #[test]
    fn beacons_that_make_no_sense_are_refused() {
        let refused = |v: Value| parse(&body(v), HOST).unwrap_err();
        assert_eq!(parse(b"{not json", HOST), Err(Refusal::Unreadable));
        assert_eq!(parse(b"", HOST), Err(Refusal::Unreadable));
        assert_eq!(parse(b"[]", HOST), Err(Refusal::Unreadable));
        assert_eq!(refused(json!({ "p": "/" })), Refusal::Unreadable, "no host");
        assert_eq!(refused(json!({ "h": HOST })), Refusal::Unreadable, "no path");
        assert_eq!(refused(json!({ "h": "example.net", "p": "/" })), Refusal::OtherHost);
        assert_eq!(refused(json!({ "h": "example.com", "p": "/" })), Refusal::OtherHost, "the zone's apex is another host");
        assert_eq!(refused(json!({ "h": HOST, "p": "/", "ip": "192.0.2.1" })), Refusal::Unreadable, "unknown fields");
        for path in ["relative", "", "?q=1", "/a b", "/a\"b", "/<script>", "/cdn-cgi/rum", "/cdn-cgi", "/caf\u{e9}"] {
            assert_eq!(refused(json!({ "h": HOST, "p": path })), Refusal::Unreadable, "{path:?}");
        }
        assert_eq!(refused(json!({ "h": HOST, "p": format!("/{}", "a".repeat(MAX_PATH)) })), Refusal::Unreadable, "too long");
        assert!(parse(&body(json!({ "h": HOST, "p": format!("/{}", "a".repeat(MAX_PATH - 1)) })), HOST).is_ok(), "just long enough");
        for referrer in ["https://example.net/", "a b", "a..b", "[not-v6]", "example.net:8080", "\u{e9}.example.net"] {
            assert_eq!(refused(json!({ "h": HOST, "p": "/", "r": referrer })), Refusal::Unreadable, "{referrer:?}");
        }
        for t in [json!(-1), json!(1.5), json!("100"), json!(MAX_LOAD_MS + 1)] {
            assert_eq!(refused(json!({ "h": HOST, "p": "/", "t": t })), Refusal::Unreadable, "{t}");
        }
        assert!(parse(&body(json!({ "h": HOST, "p": "/", "t": MAX_LOAD_MS })), HOST).is_ok());
        assert_eq!(refused(json!({ "h": HOST, "p": "/", "r": 5 })), Refusal::Unreadable);
    }

    #[test]
    fn devices_and_countries_are_coarse_classes() {
        assert_eq!(device("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"), "desktop");
        assert_eq!(device("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"), "mobile");
        assert_eq!(device("Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/120.0 Mobile Safari/537.36"), "mobile");
        assert_eq!(device("Mozilla/5.0 (Linux; Android 13; SM-X700) Chrome/120.0 Safari/537.36"), "tablet");
        assert_eq!(device("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)"), "tablet");
        assert_eq!(device(""), "other");
        assert_eq!(country(Some("JP")), "JP");
        for odd in [None, Some(""), Some("jp"), Some("JPN"), Some("J1")] {
            assert_eq!(country(odd), UNKNOWN_COUNTRY, "{odd:?}");
        }
    }

    #[test]
    fn views_add_up_per_day_with_paths_referrers_countries_devices_and_load_buckets() {
        let wa = WebAnalytics::default();
        wa.record_at("z1", &beacon("/", "", Some(80)), "desktop", "JP", NOW);
        wa.record_at("z1", &beacon("/", "search.example.net", Some(700)), "mobile", "JP", NOW + 1);
        wa.record_at("z1", &beacon("/about", "search.example.net", None), "desktop", "XX", NOW + 2);
        wa.record_at("z2", &beacon("/other", "", Some(50_000)), "desktop", "DE", NOW);
        let days = wa.days("z1", 0, u32::MAX);
        assert_eq!(days.len(), 1);
        let (d, day) = &days[0];
        assert_eq!(*d, today());
        assert_eq!(day.views, 3);
        assert_eq!(day.paths, BTreeMap::from([("/".to_string(), 2), ("/about".to_string(), 1)]));
        assert_eq!(day.referrers, BTreeMap::from([("search.example.net".to_string(), 2)]));
        assert_eq!(day.countries, BTreeMap::from([("JP".to_string(), 2), ("XX".to_string(), 1)]));
        assert_eq!(day.devices, BTreeMap::from([("desktop".to_string(), 2), ("mobile".to_string(), 1)]));
        assert_eq!(day.load, [1, 0, 0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(day.load_sum_ms, 780);
        let other = wa.days("z2", 0, u32::MAX);
        assert_eq!(other[0].1.load, [0, 0, 0, 0, 0, 0, 0, 0, 1], "past the last bound: the open bucket");
        assert!(wa.days("z3", 0, u32::MAX).is_empty());
        assert_eq!([bucket(0), bucket(100), bucket(101), bucket(30_000), bucket(30_001), bucket(MAX_LOAD_MS)], [0, 0, 1, 7, 8, 8]);
    }

    #[test]
    fn past_the_caps_paths_and_referrers_are_counted_as_other() {
        let wa = WebAnalytics::default();
        for i in 0..MAX_PATHS + 5 {
            wa.record_at("z1", &beacon(&format!("/p{i}"), &format!("r{}.example.net", i % (MAX_REFERRERS + 3)), None), "desktop", "XX", NOW);
        }
        wa.record_at("z1", &beacon("/p0", "r0.example.net", None), "desktop", "XX", NOW);
        let day = &wa.days("z1", 0, u32::MAX)[0].1;
        assert_eq!(day.views, MAX_PATHS as u64 + 6);
        assert_eq!((day.paths.len(), day.other_paths), (MAX_PATHS, 5));
        assert_eq!(day.paths["/p0"], 2, "a path kept goes on being counted");
        assert_eq!(day.referrers.len(), MAX_REFERRERS);
        assert_eq!(day.referrers.values().sum::<u64>() + day.other_referrers, day.views, "every view had a referrer");
        // a new day starts with room again
        wa.record_at("z1", &beacon("/new", "", None), "desktop", "XX", NOW + DAY_SECS);
        assert_eq!(wa.days("z1", today() + 1, today() + 1)[0].1.paths.len(), 1);
    }

    #[test]
    fn a_node_keeps_at_most_max_keys_of_its_own_and_counts_the_rest_as_other() {
        let mut inner = Inner { keys: MAX_KEYS - 1, ..Inner::default() };
        let mut day = Day::default();
        let mut room = inner.room();
        assert!(day.view(&beacon("/a", "x.example.net", None), "desktop", "XX", &mut room) == (true, false), "one key of room left");
        assert_eq!((day.other_paths, day.other_referrers, room), (0, 1, 0));
        inner.keys = MAX_KEYS;
        assert_eq!(inner.room(), 0);
    }

    #[test]
    fn days_roll_over_at_midnight_utc_and_are_let_go_after_the_retention() {
        let wa = WebAnalytics::default();
        let midnight = NOW - NOW % DAY_SECS + DAY_SECS;
        wa.record_at("z1", &beacon("/", "", None), "desktop", "XX", midnight - 1);
        wa.record_at("z1", &beacon("/", "", None), "desktop", "XX", midnight);
        let days: Vec<(u32, u64)> = wa.days("z1", 0, u32::MAX).iter().map(|(d, day)| (*d, day.views)).collect();
        assert_eq!(days, vec![(today(), 1), (today() + 1, 1)]);
        assert_eq!((date(today()), date(today() + 1)), ("2027-01-15".to_string(), "2027-01-16".to_string()));
        assert_eq!(parse_date("2027-01-15"), Some(today()));
        // the last day kept, and the day after it
        let last = midnight + (RETENTION_DAYS as u64 - 1) * DAY_SECS;
        wa.record_at("z2", &beacon("/", "", None), "desktop", "XX", last);
        assert_eq!(wa.days("z1", 0, u32::MAX).len(), 1, "the first day is gone: {RETENTION_DAYS} days are kept");
        wa.record_at("z2", &beacon("/", "", None), "desktop", "XX", last + DAY_SECS);
        assert!(wa.days("z1", 0, u32::MAX).is_empty());
        // a clock set back lets nothing go, and the keys are counted again
        wa.record_at("z2", &beacon("/old", "", None), "desktop", "XX", NOW);
        assert_eq!(wa.days("z2", 0, u32::MAX).len(), 3);
        let inner = wa.inner.lock().unwrap();
        assert_eq!(inner.keys, inner.zones.values().flat_map(BTreeMap::values).map(Day::keys).sum::<usize>());
    }

    #[test]
    fn what_a_node_counted_is_told_once_and_added_up_by_the_others() {
        let here = WebAnalytics::default();
        here.record_at("z1", &beacon("/", "", None), "desktop", "JP", NOW);
        assert!(here.take_outbox().is_empty(), "no outbox without peers");
        here.set_reporting();
        here.record_at("z1", &beacon("/", "a.example.net", Some(90)), "desktop", "JP", NOW);
        here.record_at("z1", &beacon("/b", "", None), "mobile", "DE", NOW + 1);
        let told = here.take_outbox();
        assert_eq!(told.len(), 1);
        assert_eq!((told[0].zone.as_str(), told[0].day, told[0].data.views), ("z1", today(), 2), "only what came after reporting started");
        assert!(here.take_outbox().is_empty(), "nothing twice");

        let there = WebAnalytics::default();
        there.record_at("z1", &beacon("/", "", None), "desktop", "JP", NOW);
        there.absorb_at(&told, NOW);
        let day = &there.days("z1", 0, u32::MAX)[0].1;
        assert_eq!(day.views, 3);
        assert_eq!(day.paths, BTreeMap::from([("/".to_string(), 2), ("/b".to_string(), 1)]));
        assert_eq!(day.referrers, BTreeMap::from([("a.example.net".to_string(), 1)]));
        assert_eq!(day.load[0], 1);
        // a report that reached nobody is told again with the next
        here.record_at("z1", &beacon("/c", "", None), "desktop", "JP", NOW + 2);
        let lost = here.take_outbox();
        here.record_at("z1", &beacon("/c", "", None), "desktop", "JP", NOW + 3);
        here.restore_outbox(lost);
        let again = here.take_outbox();
        assert_eq!((again.len(), again[0].data.paths.get("/c").copied()), (1, Some(2)));
        // what the reports carry goes through JSON as it is
        let wire: Vec<DayReport> = serde_json::from_value(serde_json::to_value(&again).unwrap()).unwrap();
        assert_eq!(wire, again);
    }

    #[test]
    fn what_another_node_tells_is_checked_and_bounded() {
        let wa = WebAnalytics::default();
        let mut data = Day { views: u64::MAX, other_paths: 2, ..Day::default() };
        data.paths.insert("/ok".into(), 3);
        data.paths.insert("no-slash".into(), 9);
        data.paths.insert("/cdn-cgi/rum".into(), 9);
        data.referrers.insert("ok.example.net".into(), 1);
        data.referrers.insert("".into(), 9);
        data.referrers.insert("Upper.example.net".into(), 9);
        data.countries.insert("JP".into(), 1);
        data.countries.insert("jp".into(), 9);
        data.devices.insert("desktop".into(), 1);
        data.devices.insert("fridge".into(), 9);
        let ok = DayReport { zone: "z1".into(), day: today(), data: data.clone() };
        let reports = vec![
            ok.clone(),
            DayReport { zone: "".into(), day: today(), data: data.clone() },
            DayReport { zone: "z/1".into(), day: today(), data: data.clone() },
            DayReport { zone: "z2".into(), day: today() + 2, data: data.clone() },
            DayReport { zone: "z3".into(), day: first_day(today()) - 1, data: data.clone() },
        ];
        wa.absorb_at(&reports, NOW);
        let day = &wa.days("z1", 0, u32::MAX)[0].1;
        assert_eq!(day.views, MAX_COUNT);
        assert_eq!(day.paths, BTreeMap::from([("/ok".to_string(), 3)]));
        assert_eq!(day.other_paths, 2);
        assert_eq!(day.referrers, BTreeMap::from([("ok.example.net".to_string(), 1)]));
        assert_eq!(day.countries, BTreeMap::from([("JP".to_string(), 1)]));
        assert_eq!(day.devices, BTreeMap::from([("desktop".to_string(), 1)]));
        for zone in ["", "z/1", "z2", "z3"] {
            assert!(wa.days(zone, 0, u32::MAX).is_empty(), "{zone:?}");
        }
        // tomorrow is taken (another clock a little ahead)
        wa.absorb_at(&[DayReport { zone: "z4".into(), day: today() + 1, data: Day { views: 1, ..Day::default() } }], NOW);
        assert_eq!(wa.days("z4", 0, u32::MAX).len(), 1);
        // a report's list is read leniently: what cannot be read is left out
        #[derive(Deserialize)]
        struct Holder {
            #[serde(deserialize_with = "lenient")]
            web_analytics: Vec<DayReport>,
        }
        let held: Holder = serde_json::from_value(json!({ "web_analytics": [serde_json::to_value(&ok).unwrap(), { "zone": 5 }, "x"] })).unwrap();
        assert_eq!(held.web_analytics, vec![ok]);
        let held: Holder = serde_json::from_value(json!({ "web_analytics": "nonsense" })).unwrap();
        assert!(held.web_analytics.is_empty());
    }

    #[test]
    fn the_saved_counts_hold_no_address_or_user_agent_and_come_back_on_load() {
        let dir = std::env::temp_dir().join(format!("fucf-wa-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("web-analytics.json");
        let wa = WebAnalytics::load(&path);
        let ua = "Mozilla/5.0 (X11; Linux x86_64) TestBrowser/1.0";
        let b = body(json!({ "h": HOST, "p": "/page", "r": "ref.example.net", "t": 420 }));
        assert!(wa.allow("203.0.113.7".parse().unwrap(), NOW));
        take(&wa, "z1", HOST, &b, ua, Some("NL"), NOW).unwrap();
        take(&wa, "gone", HOST, &b, ua, Some("NL"), NOW).unwrap();
        let zones: HashSet<String> = ["z1".to_string()].into();
        wa.save_at(&path, &zones, today()).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        for absent in ["203.0.113.7", "TestBrowser", "Mozilla", "gone"] {
            assert!(!saved.contains(absent), "{absent} in {saved}");
        }
        assert!(saved.contains("/page") && saved.contains("ref.example.net") && saved.contains("NL") && saved.contains("desktop"), "{saved}");
        let back = WebAnalytics::load(&path);
        assert_eq!(back.days("z1", 0, u32::MAX), wa.days("z1", 0, u32::MAX));
        assert_eq!(back.inner.lock().unwrap().keys, 2);
        // an accelerate node writes nothing
        let path2 = dir.join("none.json");
        let ephemeral = WebAnalytics::default();
        take(&ephemeral, "z1", HOST, &b, ua, None, NOW).unwrap();
        ephemeral.save_at(&path2, &zones, today()).unwrap();
        assert!(!path2.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_summary_gives_each_day_and_the_top_lists_of_the_range() {
        let wa = WebAnalytics::default();
        let yesterday = NOW - DAY_SECS;
        for (at, path, referrer, ms, device, country) in [
            (yesterday, "/", "", Some(90), "desktop", "JP"),
            (NOW, "/", "a.example.net", Some(200), "desktop", "JP"),
            (NOW, "/b", "a.example.net", Some(900), "mobile", "DE"),
            (NOW, "/c", "b.example.net", Some(40_000), "mobile", "DE"),
            (NOW, "/b", "", None, "tablet", "XX"),
        ] {
            wa.record_at("z1", &beacon(path, referrer, ms), device, country, at);
        }
        let q = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        let s = summary(&wa, "z1", &q(&[]), today()).unwrap();
        assert_eq!((s["since"].as_str(), s["until"].as_str()), (Some("2027-01-09"), Some("2027-01-15")), "7 days by default");
        assert_eq!(s["days"].as_array().unwrap().len(), 7);
        assert_eq!(s["days"][5], json!({ "date": "2027-01-14", "views": 1, "load_ms": { "samples": 1, "avg_ms": 90, "p50_ms": 100, "p75_ms": 100, "p95_ms": 100 } }));
        assert_eq!(s["days"][0]["views"], 0, "days without views are there with none");
        assert_eq!(s["views"], 5);
        assert_eq!(s["load_ms"]["samples"], 4);
        assert_eq!((s["load_ms"]["p50_ms"].clone(), s["load_ms"]["p95_ms"].clone()), (json!(250), json!(MAX_LOAD_MS)), "the open bucket's bound is the longest time taken");
        assert_eq!(s["load_ms"]["buckets"].as_array().unwrap().len(), BUCKETS);
        assert_eq!(s["paths"]["top"][0], json!({ "value": "/", "views": 2 }), "most views first, then by name");
        assert_eq!(s["paths"]["top"][1], json!({ "value": "/b", "views": 2 }));
        assert_eq!(s["referrers"], json!({ "top": [{ "value": "a.example.net", "views": 2 }, { "value": "b.example.net", "views": 1 }], "other": 0, "none": 2 }));
        assert_eq!(s["devices"]["top"][0], json!({ "value": "desktop", "views": 2 }), "a tie: by name");
        // a limit puts the rest into other; a range of one day
        let s = summary(&wa, "z1", &q(&[("since", "2027-01-15"), ("until", "2027-01-15"), ("limit", "1")]), today()).unwrap();
        assert_eq!(s["views"], 4);
        assert_eq!(s["paths"], json!({ "top": [{ "value": "/b", "views": 2 }], "other": 2 }));
        assert_eq!(s["countries"], json!({ "top": [{ "value": "DE", "views": 2 }], "other": 2 }));
        // another zone's counts are not this one's
        assert_eq!(summary(&wa, "z2", &q(&[]), today()).unwrap()["views"], 0);
        assert_eq!(summary(&wa, "z2", &q(&[]), today()).unwrap()["load_ms"]["p50_ms"], Value::Null);
    }

    #[test]
    fn the_summary_refuses_what_it_cannot_answer() {
        let wa = WebAnalytics::default();
        let q = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        for bad in [
            vec![("from", "2027-01-01")],
            vec![("since", "2027-1-1x")],
            vec![("since", "yesterday")],
            vec![("until", "2027-02-30")],
            vec![("since", "2027-01-15"), ("until", "2027-01-14")],
            vec![("since", "2026-01-01"), ("until", "2027-01-15")],
            vec![("limit", "0")],
            vec![("limit", "101")],
            vec![("limit", "ten")],
        ] {
            assert!(summary(&wa, "z1", &q(&bad), today()).is_err(), "{bad:?}");
        }
        let longest = summary(&wa, "z1", &q(&[("since", "2026-10-18"), ("until", "2027-01-15")]), today()).unwrap();
        assert_eq!(longest["days"].as_array().unwrap().len(), RETENTION_DAYS as usize);
    }

    #[test]
    fn the_setting_is_read_and_changed_as_on_or_off() {
        let mut s = Settings::default();
        assert_eq!(view(&s)["value"], "off");
        s.web_analytics = "on".into();
        assert_eq!(view(&s), json!({ "value": "on", "script": SCRIPT_PATH, "endpoint": BEACON_PATH, "retention_days": RETENTION_DAYS }));
        assert_eq!(patch(&json!({ "value": "on" })).unwrap(), "on");
        assert_eq!(patch(&json!({ "value": "off" })).unwrap(), "off");
        for bad in [json!({ "value": true }), json!({ "value": "yes" }), json!({}), json!({ "value": "on", "x": 1 }), json!("on"), json!(null)] {
            assert!(patch(&bad).is_err(), "{bad}");
        }
        s.web_analytics = "maybe".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn browsers_that_ask_not_to_be_tracked_or_post_from_another_site_are_told_apart() {
        let headers = |pairs: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.insert(hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
            }
            h
        };
        assert!(not_tracked(&headers(&[("dnt", "1")])) && not_tracked(&headers(&[("sec-gpc", "1")])));
        assert!(!not_tracked(&headers(&[("dnt", "0")])) && !not_tracked(&headers(&[])));
        assert!(!other_site(&headers(&[]), HOST), "a client that says nothing");
        assert!(!other_site(&headers(&[("origin", "https://www.example.com"), ("sec-fetch-site", "same-origin")]), HOST));
        assert!(!other_site(&headers(&[("origin", "https://WWW.example.com:8443")]), HOST));
        assert!(other_site(&headers(&[("origin", "https://evil.example.net")]), HOST));
        assert!(other_site(&headers(&[("origin", "null")]), HOST));
        assert!(other_site(&headers(&[("sec-fetch-site", "cross-site")]), HOST));
        assert!(other_site(&headers(&[("sec-fetch-site", "same-site")]), HOST));
        assert!(accepted(&headers(&[("content-type", "text/plain;charset=UTF-8")])) && accepted(&headers(&[("content-type", "application/json")])));
        assert!(!accepted(&headers(&[("content-type", "application/x-www-form-urlencoded")])) && !accepted(&headers(&[])));
        assert!(handles_beacon("rum") && handles_script("scripts/web-analytics.js") && !handles_beacon("rum/x"));
        assert!(SCRIPT.contains(BEACON_PATH) && SCRIPT.contains("sendBeacon") && TAG.contains(SCRIPT_PATH));
        assert!(!SCRIPT.contains("document.cookie") && !SCRIPT.contains("Storage") && !SCRIPT.contains("location.search") && !SCRIPT.contains("location.href"), "no cookies, no storage, no query string");
    }
}
