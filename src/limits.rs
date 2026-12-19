//! Traffic limits of an edge node.
//!
//! A node may be given an allowance of traffic per period (a month or a
//! day) and a speed limit. The allowance has up to three thresholds:
//!
//! - past the DNS threshold the node is left out of DNS answers, so new
//!   visitors go elsewhere while it keeps serving those who still reach it;
//! - past the throttling threshold its speed limit sets in (without that
//!   threshold a speed limit applies all the time);
//! - past the hard limit it serves nothing but a short notice. What that
//!   notice shows (style sheet, picture) is loaded from a name that only
//!   resolves to nodes with allowance left -- and a node over its limit
//!   answers requests for those very resources with one line of text, so
//!   that the notice cannot be used to make it spend traffic.
//!
//! Every node counts and enforces by itself. For DNS the nodes need to know
//! about each other: they report to the primary, which keeps the list of
//! limited nodes in the replicated configuration.
//!
//! What the node exchanges with the other nodes of the fleet (replication,
//! the reports, requests handed on, tier fetches, the panel's calls, relays)
//! is counted too, both ways, from the connections themselves ([`FleetIo`]):
//! providers that meter a node's traffic in and out alike (Lightsail's
//! allowance, a Komari quota) count it, so it moves the node through the
//! thresholds like what it sends to visitors. It is never refused or held
//! back, so that writes keep reaching their copies (zero data loss) even past
//! the hard limit; under a speed limit it takes its share of the node's speed
//! from the visitors instead ([`Limits::add_fleet`]).
//!
//! A node may also have an allowance from its provider: what a month of its
//! plan includes, in and out together. It is set by hand
//! (`traffic_allowance_gb`) or, on a Lightsail instance, read from the plan
//! the instance runs on ([`lightsail_plan`]). Then the node counts what its
//! network interfaces carry as well -- all the provider meters, ssh and
//! anything else on the machine too -- and the larger of the two counts moves
//! it through the thresholds, which follow from the allowance:
//!
//! - from [`PLAN_OFFLOAD`] of it DNS sends ever fewer visitors to the node
//!   (none left at the stop);
//! - at [`PLAN_STOP`] of it the node stops serving (the hard limit above);
//!   thresholds set by hand stay as set, but none lies past the stop;
//! - the count starts over on the 1st of the month (UTC), when the provider's
//!   month does; a larger allowance lifts the stop at once.
//!
//! Only a monthly period follows an allowance.
//!
//! The count of the interfaces needs a starting point: their counters run
//! from the machine's boot, which may lie in an earlier month. A node that
//! looks at them for the first time in a period it did not see begin cannot
//! know what of it came before, and counts from then on (`nic_since` says
//! from when). What the provider itself shows for the period can then be set
//! on the node (`traffic_used_gb`): from the moment it is set the count goes
//! on from that figure. The count is kept on disk twice, in `usage.json` and
//! in `usage-nic.json`, which no build before the interfaces were counted
//! touches: one that ran for a while after a roll-back cannot make the
//! period's count start over.

use crate::edge::{full, Body};
use crate::items::EdgeNode;
use crate::store::Store;
use hyper::header::{self, HeaderValue};
use hyper::{Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Paths under which the resources of the notice are served.
pub const ASSET_PREFIX: &str = "/cdn-cgi/limit/";
/// The notice's resources are loaded from this name under the CNAME base.
pub const ASSET_LABEL: &str = "limit";
/// "Bandwidth Limit Exceeded": not in any RFC, but what it is commonly called.
const STATUS: u16 = 509;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Ok,
    /// Past the DNS threshold: not handed out by DNS any more, still serving.
    DnsLimited,
    /// Past the throttling threshold: serving, but slowed down.
    Throttled,
    /// Past the hard limit: serves nothing but the notice.
    Limited,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::DnsLimited => "dns_limited",
            State::Throttled => "throttled",
            State::Limited => "limited",
        }
    }
}

/// What the fleet's traffic was for, as far as a node can tell: the calls
/// of sync (`/replication/...`), the release binaries
/// (`/releases/{sha}/binary`) and what a node is asked for only when somebody
/// looks (`/replication/view`, `/replication/reqlog`: crate::fleetview),
/// counted by the body each side sent and took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetKind {
    Sync = 0,
    Release = 1,
    View = 2,
}

impl FleetKind {
    /// The kind of a call to a peer's API (`path` under `/client/v4`).
    pub fn of(path: &str) -> Option<FleetKind> {
        let path = path.split('?').next().unwrap_or_default();
        if path == "/replication/view" || path == "/replication/reqlog" {
            Some(FleetKind::View)
        } else if path.starts_with("/replication/") {
            Some(FleetKind::Sync)
        } else if path.starts_with("/releases/") && path.ends_with("/binary") {
            Some(FleetKind::Release)
        } else {
            None
        }
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What a node says about its allowance.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub state: State,
    /// Bytes served in the current period.
    pub used_bytes: u64,
    pub period_start: String,
    /// Probability (0-100) that DNS queries offload away from this node.
    pub offload_pct: u8,
    /// Of `used_bytes`, what went to other nodes of the fleet.
    pub fleet_sent_bytes: u64,
    /// Of `used_bytes`, what came from other nodes of the fleet.
    pub fleet_received_bytes: u64,
    /// Whether `fleet_received_bytes` is in `used_bytes` (a build before
    /// this field only showed it).
    pub fleet_received_in_used: bool,
    /// Of the fleet's traffic (both ways), about how much was sync between
    /// the nodes and how much release binaries: the bodies sync sent and
    /// took, as they went on the way (see [`FleetKind`]). The rest is
    /// panel requests passed on, proxying and the like.
    pub fleet_sync_bytes: u64,
    pub fleet_release_bytes: u64,
    /// And how much was asked of the nodes because somebody looked at
    /// what each keeps for itself (crate::fleetview); left out while none.
    #[serde(skip_serializing_if = "is_zero")]
    pub fleet_view_bytes: u64,
    /// When the count by kind began in this period (a build before did not
    /// keep it), if later than its start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fleet_kinds_since: Option<String>,
    /// What the node itself counted (visitors and fleet), and what its
    /// network interfaces carried in the period. With an allowance
    /// `used_bytes` is the larger of the two, else what the node counted.
    pub counted_bytes: u64,
    pub nic_bytes: u64,
    /// The provider's allowance per month, and where it comes from:
    /// `lightsail <instance type> <region>` or `set` (by hand).
    pub allowance_bytes: Option<u64>,
    pub plan: String,
    /// The thresholds in force, in bytes (from the allowance or as set).
    pub dns_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    /// When the count of the interfaces began in this period, if later than
    /// its start (what they carried before is not in `nic_bytes`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nic_since: Option<String>,
    /// When the period's count was last set to what the provider shows
    /// (`traffic_used_gb`), if in this period.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_set_at: Option<String>,
}

/// How far a node's count may move before the peers are told of it again
/// with nothing else new (see crate::sync): the count grows with the very
/// reports that tell of it, so a report for each change would never end.
const TOLD_WITHIN: u64 = 16 << 20;

impl Usage {
    /// Whether `other` says the same, the counts within [`TOLD_WITHIN`].
    pub fn close_to(&self, other: &Usage) -> bool {
        let near = |a: u64, b: u64| a.abs_diff(b) < TOLD_WITHIN;
        self.state == other.state
            && self.period_start == other.period_start
            && self.offload_pct == other.offload_pct
            && near(self.used_bytes, other.used_bytes)
            && near(self.fleet_sent_bytes, other.fleet_sent_bytes)
            && near(self.fleet_received_bytes, other.fleet_received_bytes)
            && near(self.nic_bytes, other.nic_bytes)
            && self.allowance_bytes == other.allowance_bytes
            && self.limit_bytes == other.limit_bytes
            && self.dns_bytes == other.dns_bytes
            && self.nic_since == other.nic_since
            && self.used_set_at == other.used_set_at
    }
}

#[derive(Default)]
struct Config {
    /// Name of the node this process runs on.
    name: String,
    /// Thresholds in bytes.
    dns: Option<u64>,
    throttle: Option<u64>,
    hard: Option<u64>,
    daily: bool,
    reset_day: u32,
    offload_linear: bool,
    dns_silent: bool,
    /// The provider's allowance per month in bytes, and where it comes from.
    allowance: Option<u64>,
    plan: String,
    /// What the provider shows for the period (bytes), and when that was set
    /// on the node (unix seconds).
    used_set: Option<(u64, i64)>,
}

/// Of the provider's allowance: where DNS starts to send visitors elsewhere,
/// and where the node stops serving.
pub const PLAN_OFFLOAD: f64 = 0.6;
pub const PLAN_STOP: f64 = 0.8;

/// A provider's plan: what a month of it includes, in and out together.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub allowance: u64,
    pub label: String,
}

/// Lightsail regions where a plan includes half the data transfer of the
/// same plan elsewhere (Lightsail's pricing page: Mumbai, Sydney, Jakarta,
/// Malaysia, Hong Kong, Sao Paulo).
const LIGHTSAIL_HALVED: &[&str] = &["ap-south-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-5", "ap-east-1", "sa-east-1"];

/// The Lightsail plan an instance runs on, from what its metadata says: a
/// Linux plan's data transfer by the instance size ($5 0.5 GB: 1 TB, $7 1 GB:
/// 2 TB, $12: 3 TB, $24: 4 TB, $44: 5 TB, $84: 6 TB, $164: 7 TB), halved in
/// [`LIGHTSAIL_HALVED`]. None for what does not look like Lightsail (its
/// instances have private addresses in 172.26.0.0/16, EC2's default network
/// is elsewhere) or a size not known here. 1 TB is taken as 10^12 bytes,
/// the smaller reading.
pub fn lightsail_plan(region: &str, kind: &str, local_ipv4: &str) -> Option<Plan> {
    let ip: std::net::Ipv4Addr = local_ipv4.parse().ok()?;
    if ip.octets()[..2] != [172, 26] {
        return None;
    }
    let (family, size) = kind.split_once('.')?;
    if !matches!(family, "t2" | "t3" | "t3a") {
        return None;
    }
    let tb = match size {
        "nano" => 1.0,
        "micro" => 2.0,
        "small" => 3.0,
        "medium" => 4.0,
        "large" => 5.0,
        "xlarge" => 6.0,
        "2xlarge" => 7.0,
        _ => return None,
    };
    let tb = if LIGHTSAIL_HALVED.contains(&region) { tb / 2.0 } else { tb };
    Some(Plan { allowance: (tb * 1e12) as u64, label: format!("lightsail {kind} {region}") })
}

/// What each of the machine's network interfaces carried since it booted,
/// in and out: those backed by a device (not loopback, bridges or containers').
fn nic_counters() -> Option<BTreeMap<String, u64>> {
    let mut each = BTreeMap::new();
    for entry in std::fs::read_dir("/sys/class/net").ok()?.flatten() {
        let dir = entry.path();
        if !dir.join("device").exists() {
            continue;
        }
        let read = |name: &str| std::fs::read_to_string(dir.join("statistics").join(name)).ok()?.trim().parse::<u64>().ok();
        if let (Some(rx), Some(tx)) = (read("rx_bytes"), read("tx_bytes")) {
            each.insert(entry.file_name().to_string_lossy().into_owned(), rx.saturating_add(tx));
        }
    }
    (!each.is_empty()).then_some(each)
}

/// This boot of the machine, and when it started (unix seconds).
fn boot() -> Option<(String, i64)> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?.trim().to_string();
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let at = stat.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    (!id.is_empty()).then_some((id, at))
}

/// Where the count of the network interfaces stands.
#[derive(Default)]
struct Nic {
    /// Their total at the last look, and in which boot.
    last: u64,
    boot: String,
    /// Each interface's counter at the last look in this process (not kept
    /// on disk): one that drops out for a look, or restarts from zero,
    /// must not add the whole since-boot total again.
    each: BTreeMap<String, u64>,
    /// When the count began in this period (unix seconds; 0: not known).
    from: i64,
    /// When the count was last set to the provider's figure (0: never).
    set_at: i64,
}

/// Earliest time any build counted the network interfaces: a count kept by
/// a build that did not say when it began began no earlier.
const NIC_METERING_SINCE: i64 = 1_796_925_221; // 2026-12-10T17:53:41Z

/// What is kept of the count of the interfaces in `usage-nic.json`.
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct NicSaved {
    period_start: i64,
    nic_used: u64,
    nic_last: u64,
    nic_boot: String,
    nic_from: i64,
    nic_set_at: i64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    period_start: i64,
    used: u64,
    fleet_sent: u64,
    fleet_received: u64,
    /// The fleet's traffic by kind (see [`FleetKind`]), and when that
    /// count began (0: never kept).
    fleet_sync: u64,
    fleet_release: u64,
    fleet_view: u64,
    fleet_kinds_from: i64,
    /// Whether `fleet_received` is in `used`: a count kept by a build that
    /// only showed it is caught up on load.
    received_in_used: bool,
    /// What the network interfaces carried in the period, their total at
    /// the last look and the boot it was in (empty: never looked).
    nic_used: u64,
    nic_last: u64,
    nic_boot: String,
    /// When that count began in the period, and when it was last set to
    /// the provider's figure (0: not known / never).
    nic_from: i64,
    nic_set_at: i64,
}

impl Saved {
    fn nic(&self) -> NicSaved {
        NicSaved {
            period_start: self.period_start,
            nic_used: self.nic_used,
            nic_last: self.nic_last,
            nic_boot: self.nic_boot.clone(),
            nic_from: self.nic_from,
            nic_set_at: self.nic_set_at,
        }
    }

    /// Take the count of the interfaces kept beside the main file where
    /// that one lost it (written by a build that did not count them) or
    /// holds less of the same period. A count only grows within a period,
    /// unless it was set to the provider's figure later.
    fn merge_nic(&mut self, side: NicSaved) {
        if side.nic_boot.is_empty() || side.period_start != self.period_start {
            return;
        }
        let lost = self.nic_boot.is_empty();
        let behind = side.nic_set_at > self.nic_set_at || (side.nic_set_at == self.nic_set_at && side.nic_used > self.nic_used);
        if lost || behind {
            self.nic_used = side.nic_used;
            self.nic_last = side.nic_last;
            self.nic_boot = side.nic_boot;
            self.nic_from = side.nic_from;
            self.nic_set_at = side.nic_set_at;
        }
    }
}

/// Read a JSON file kept by this module: None where there is none. One that
/// cannot be read or parsed is put aside (never silently overwritten with a
/// count from zero) and said so in the log.
fn read_kept<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::error!("cannot read the traffic count in {}: {e}", path.display());
            return None;
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(v) => Some(v),
        Err(e) => {
            let aside = path.with_extension(format!("unreadable-{}", unix_now()));
            let _ = std::fs::rename(path, &aside);
            tracing::error!("the traffic count in {} cannot be parsed ({e}); kept as {}", path.display(), aside.display());
            None
        }
    }
}

/// Where the count of the interfaces is kept beside `usage.json`.
fn nic_path(path: &Path) -> PathBuf {
    let stem = path.file_stem().map_or("usage".into(), |s| s.to_string_lossy());
    path.with_file_name(format!("{stem}-nic.json"))
}

/// Under a speed limit, how many seconds of it the fleet's traffic may run
/// ahead of the visitors at most (see [`Limits::add_fleet`]).
const FLEET_AHEAD_SECS: f64 = 10.0;

pub struct Limits {
    /// Where the count is kept across restarts.
    path: Option<PathBuf>,
    config: RwLock<Config>,
    used: AtomicU64,
    /// Of `used`, what went to other nodes and what came from them.
    fleet_sent: AtomicU64,
    fleet_received: AtomicU64,
    /// Of what crossed to and from other nodes: sync and release binaries
    /// (see [`FleetKind`]), and when that count began.
    fleet_kinds: [AtomicU64; 3],
    fleet_kinds_from: AtomicI64,
    /// Unix time the current period began at; 0 before the first look at the clock.
    period_start: AtomicI64,
    /// What the network interfaces carried in the period.
    nic_used: AtomicU64,
    nic: Mutex<Nic>,
    /// The plan the node runs on, as its provider tells.
    plan: RwLock<Option<Plan>>,
    /// Speed limit in bytes per second, as the bits of an `f64`; 0 for none.
    rate: AtomicU64,
    /// Bytes of the period after which the speed limit applies (0: always).
    throttle_from: AtomicU64,
    /// Token bucket of the speed limit: bytes that may be sent now (negative: owed), as of when.
    bucket: Mutex<(f64, Instant)>,
    dirty: AtomicBool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            path: None,
            config: RwLock::default(),
            used: AtomicU64::new(0),
            fleet_sent: AtomicU64::new(0),
            fleet_received: AtomicU64::new(0),
            fleet_kinds: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            fleet_kinds_from: AtomicI64::new(0),
            period_start: AtomicI64::new(0),
            nic_used: AtomicU64::new(0),
            nic: Mutex::default(),
            plan: RwLock::default(),
            rate: AtomicU64::new(0),
            throttle_from: AtomicU64::new(0),
            bucket: Mutex::new((0.0, Instant::now())),
            dirty: AtomicBool::new(false),
        }
    }
}

/// Start of the period `now` falls into (UTC): today, or the last `reset_day` of a month.
fn period_start(now: i64, daily: bool, reset_day: u32) -> i64 {
    use chrono::Datelike;
    let today = chrono::DateTime::from_timestamp(now, 0).unwrap_or_default().date_naive();
    let start = if daily {
        today
    } else {
        let day = reset_day.clamp(1, 28);
        let (year, month) = match (today.day() >= day, today.month()) {
            (true, m) => (today.year(), m),
            (false, 1) => (today.year() - 1, 12),
            (false, m) => (today.year(), m - 1),
        };
        chrono::NaiveDate::from_ymd_opt(year, month, day).unwrap_or(today)
    };
    start.and_hms_opt(0, 0, 0).map_or(now, |t| t.and_utc().timestamp())
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Limits {
    pub fn load(path: &Path) -> Limits {
        let main: Option<Saved> = read_kept(path);
        let found = main.is_some();
        let mut saved = main.unwrap_or_default();
        if let Some(side) = read_kept::<NicSaved>(&nic_path(path)) {
            // without the main file the period is the one kept beside it
            if !found {
                saved.period_start = side.period_start;
            }
            saved.merge_nic(side);
        }
        // a count that does not say when it began began no earlier than
        // the build that started it
        if !saved.nic_boot.is_empty() && saved.nic_from == 0 {
            saved.nic_from = saved.period_start.max(NIC_METERING_SINCE);
        }
        let used = match saved.received_in_used {
            true => saved.used,
            false => saved.used.saturating_add(saved.fleet_received),
        };
        Limits {
            path: Some(path.to_path_buf()),
            used: AtomicU64::new(used),
            dirty: AtomicBool::new(!saved.received_in_used && saved.fleet_received > 0),
            fleet_sent: AtomicU64::new(saved.fleet_sent),
            fleet_received: AtomicU64::new(saved.fleet_received),
            fleet_kinds: [AtomicU64::new(saved.fleet_sync), AtomicU64::new(saved.fleet_release), AtomicU64::new(saved.fleet_view)],
            // a count kept by a build before this one: by kind from now on
            fleet_kinds_from: AtomicI64::new(match saved.fleet_kinds_from {
                0 if saved.period_start != 0 => unix_now().max(saved.period_start),
                from => from,
            }),
            period_start: AtomicI64::new(saved.period_start),
            nic_used: AtomicU64::new(saved.nic_used),
            nic: Mutex::new(Nic { last: saved.nic_last, boot: saved.nic_boot, each: BTreeMap::new(), from: saved.nic_from, set_at: saved.nic_set_at }),
            ..Default::default()
        }
    }

    /// Ephemeral in-memory limits: never reads or writes `usage.json`.
    pub fn open_ephemeral() -> Limits {
        Limits::default()
    }

    /// The limits of an accelerate node (`--role accelerate`). Everything else
    /// it holds is a copy it can pull again, but its count of traffic is its
    /// own: kept only in memory it went back to zero at every restart and
    /// update, and a quota could never be reached. So it is kept in
    /// `usage.json` in `dir` as on any other node, and starts again from zero
    /// only when a new period begins (the first of the month, UTC, unless the
    /// node is set otherwise). Only where `dir` cannot be made is it counted
    /// in memory alone.
    pub fn open_accelerate(dir: &Path) -> Limits {
        match std::fs::create_dir_all(dir) {
            Ok(()) => Limits::load(&dir.join("usage.json")),
            Err(e) => {
                tracing::warn!("cannot keep the traffic count in {}: {e}; it is counted in memory only", dir.display());
                Limits::open_ephemeral()
            }
        }
    }

    /// Write the count down if it changed since the last time.
    pub fn save(&self) {
        let Some(path) = self.path.as_ref().filter(|_| self.dirty.swap(false, Relaxed)) else { return };
        // One guard: a second lock() in the same statement would wait on the first.
        let (nic_last, nic_boot, nic_from, nic_set_at) = {
            let nic = self.nic.lock().unwrap();
            (nic.last, nic.boot.clone(), nic.from, nic.set_at)
        };
        let saved = Saved {
            period_start: self.period_start.load(Relaxed),
            used: self.used.load(Relaxed),
            fleet_sent: self.fleet_sent.load(Relaxed),
            fleet_received: self.fleet_received.load(Relaxed),
            fleet_sync: self.fleet_kinds[FleetKind::Sync as usize].load(Relaxed),
            fleet_release: self.fleet_kinds[FleetKind::Release as usize].load(Relaxed),
            fleet_view: self.fleet_kinds[FleetKind::View as usize].load(Relaxed),
            fleet_kinds_from: self.fleet_kinds_from.load(Relaxed),
            received_in_used: true,
            nic_used: self.nic_used.load(Relaxed),
            nic_last,
            nic_boot,
            nic_from,
            nic_set_at,
        };
        let write = |to: &Path, bytes: Vec<u8>| {
            let tmp = to.with_extension("json.tmp");
            let written = std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, to));
            if let Err(e) = written {
                tracing::warn!("cannot save the traffic count to {}: {e}", to.display());
            }
        };
        write(path, serde_json::to_vec(&saved).unwrap_or_default());
        if !saved.nic_boot.is_empty() || saved.nic_set_at > 0 {
            write(&nic_path(path), serde_json::to_vec(&saved.nic()).unwrap_or_default());
        }
    }

    /// Take over the limits configured for this node (`None`: it has no entry, so no limits).
    pub fn configure(&self, name: &str, node: Option<&EdgeNode>) {
        let bytes = |gb: Option<f64>| gb.map(|g| (g * 1e9) as u64);
        let detected = self.plan.read().unwrap().clone();
        let mut config = self.config.write().unwrap();
        *config = Config {
            name: name.to_string(),
            dns: bytes(node.and_then(|n| n.traffic_dns_gb)),
            throttle: bytes(node.and_then(|n| n.traffic_throttle_gb)),
            hard: bytes(node.and_then(|n| n.traffic_limit_gb)),
            daily: node.is_some_and(|n| n.traffic_period == "day"),
            reset_day: node.map_or(1, |n| n.traffic_reset_day),
            offload_linear: node.is_some_and(|n| n.dns_offload_mode == "linear"),
            dns_silent: node.is_some_and(|n| n.dns_silent_on_limit),
            allowance: None,
            plan: String::new(),
            used_set: node.and_then(|n| {
                let gb = n.traffic_used_gb.filter(|g| *g >= 0.0)?;
                let at = chrono::DateTime::parse_from_rfc3339(&n.traffic_used_set_at).ok()?.timestamp();
                Some(((gb * 1e9) as u64, at))
            }),
        };
        let unlimited = node.is_some_and(|n| n.traffic_unlimited);
        if unlimited {
            // (the record's thresholds are cleared when it is saved; one saved by an older build may still have some)
            (config.dns, config.throttle, config.hard) = (None, None, None);
        }
        let plan = match node.and_then(|n| n.traffic_allowance_gb) {
            _ if unlimited => None,
            Some(gb) if gb > 0.0 => Some(Plan { allowance: (gb * 1e9) as u64, label: "set".into() }),
            Some(_) => None,
            None => detected,
        };
        if let Some(plan) = plan.filter(|_| !config.daily) {
            let stop = (plan.allowance as f64 * PLAN_STOP) as u64;
            let hard = config.hard.map_or(stop, |h| h.min(stop));
            config.hard = Some(hard);
            if config.dns.is_none() {
                config.dns = Some((plan.allowance as f64 * PLAN_OFFLOAD) as u64);
                config.offload_linear = true;
            }
            config.dns = config.dns.map(|d| d.min(hard));
            config.throttle = config.throttle.map(|t| t.min(hard));
            (config.allowance, config.plan) = (Some(plan.allowance), plan.label);
        }
        // unlimited: a speed meant for past a threshold that is gone does not apply
        let rate = node
            .filter(|n| !(unlimited && n.traffic_throttle_gb.is_some()))
            .and_then(|n| n.rate_limit_mbps)
            .map_or(0.0, |mbps| mbps * 1e6 / 8.0);
        self.rate.store(rate.to_bits(), Relaxed);
        self.throttle_from.store(config.throttle.unwrap_or(0), Relaxed);
    }

    /// Start counting from zero when a new period has begun.
    pub fn roll(&self, now: i64) {
        let start = {
            let config = self.config.read().unwrap();
            period_start(now, config.daily, config.reset_day)
        };
        let before = self.period_start.load(Relaxed);
        // A clock that stepped back (a restored snapshot, a clock late before
        // NTP) must not move the period back: when it came forward again the
        // month's count would start from zero.
        if start < before && now < before {
            return;
        }
        self.period_start.store(start, Relaxed);
        if start > before && before != 0 {
            self.used.store(0, Relaxed);
            self.fleet_sent.store(0, Relaxed);
            self.fleet_received.store(0, Relaxed);
            self.fleet_kinds.iter().for_each(|k| k.store(0, Relaxed));
            self.fleet_kinds_from.store(start, Relaxed);
            self.nic_used.store(0, Relaxed);
            self.nic.lock().unwrap().from = start;
        }
        if start != before {
            self.dirty.store(true, Relaxed);
        }
    }

    /// Find this node's entry in the configuration and apply it.
    pub fn refresh(&self, store: &Store, edge_ips: &[IpAddr], explicit_name: Option<&str>) {
        let name = crate::fleet::self_name(store, edge_ips, explicit_name);
        let nodes = store.list_nodes();
        self.configure(&name, nodes.iter().find(|n| n.name == name));
        self.roll(unix_now());
        if let (Some(each), Some((id, booted))) = (nic_counters(), boot()) {
            self.meter_nic_each_at(&each, &id, booted, unix_now());
        }
        self.apply_used_set();
    }

    /// Where the provider's figure for the period was set on the node since
    /// the count last took it: the count of the interfaces goes on from it
    /// (higher or lower than it was: a figure typed wrong can be set again).
    /// A figure set before this period began is of an earlier one.
    fn apply_used_set(&self) {
        let Some((bytes, at)) = self.config.read().unwrap().used_set else { return };
        let start = self.period_start.load(Relaxed);
        if start == 0 || at < start {
            return;
        }
        let mut nic = self.nic.lock().unwrap();
        if at <= nic.set_at {
            return;
        }
        self.nic_used.store(bytes, Relaxed);
        (nic.set_at, nic.from) = (at, start);
        self.dirty.store(true, Relaxed);
        tracing::info!("traffic count of this period set to the provider's figure: {bytes} bytes");
    }

    /// Whether the count follows the provider's figure in this period.
    fn used_set_now(&self) -> bool {
        let start = self.period_start.load(Relaxed);
        let set_at = self.nic.lock().unwrap().set_at;
        start > 0 && set_at >= start
    }

    /// Take in what the network interfaces carried in all (`total`, since
    /// boot `boot`, which started at `booted`). The first time: all of it if
    /// the machine started in this period, else what the node counted itself
    /// so far (what came before is not known).
    #[cfg(test)]
    fn meter_nic(&self, total: u64, boot: &str, booted: i64) {
        self.meter_nic_with(total, None, boot, booted, unix_now());
    }

    /// As [`Limits::meter_nic`], from each interface's counter, looked at `now`.
    fn meter_nic_each_at(&self, each: &BTreeMap<String, u64>, boot: &str, booted: i64, now: i64) {
        let total = each.values().fold(0u64, |a, b| a.saturating_add(*b));
        self.meter_nic_with(total, Some(each), boot, booted, now);
    }

    #[cfg(test)]
    fn meter_nic_each(&self, each: &BTreeMap<String, u64>, boot: &str, booted: i64) {
        self.meter_nic_each_at(each, boot, booted, unix_now());
    }

    fn meter_nic_with(&self, total: u64, each: Option<&BTreeMap<String, u64>>, boot: &str, booted: i64, now: i64) {
        let mut nic = self.nic.lock().unwrap();
        if nic.boot != boot {
            nic.each.clear();
        }
        if nic.boot.is_empty() {
            let start = self.period_start.load(Relaxed);
            let whole = start > 0 && booted >= start;
            let seed = if whole { total } else { 0 };
            self.nic_used.store(seed.max(self.used.load(Relaxed)), Relaxed);
            // set to the provider's figure before the first look: that is the start
            if nic.set_at == 0 || nic.set_at < start {
                nic.from = if whole { start } else { now.max(start) };
            }
        } else if nic.boot != boot {
            self.nic_used.fetch_add(total, Relaxed);
        } else {
            // Same boot: what each interface added since the last look. An
            // interface missing from a look keeps its last counter; one
            // whose counter went down started again from zero. With nothing
            // known per interface yet (first look of this process) the
            // totals are compared, and a total that went down adds nothing.
            let added = match each {
                Some(cur) if !nic.each.is_empty() => cur
                    .iter()
                    .map(|(name, &now)| match nic.each.get(name) {
                        Some(&was) if now >= was => now - was,
                        _ => now,
                    })
                    .fold(0u64, |a, b| a.saturating_add(b)),
                _ => total.saturating_sub(nic.last),
            };
            self.nic_used.fetch_add(added, Relaxed);
        }
        if let Some(cur) = each {
            for (name, &now) in cur {
                nic.each.insert(name.clone(), now);
            }
        }
        if nic.last != total || nic.boot != boot {
            self.dirty.store(true, Relaxed);
        }
        (nic.last, nic.boot) = (total, boot.to_string());
    }

    /// Learn the plan the node runs on from its provider (Lightsail), and
    /// apply it at the next look at the configuration.
    pub async fn detect_plan(&self) {
        for attempt in 0..3 {
            let t = Duration::from_secs(2);
            if let Some((region, kind, local)) = crate::detect::cloud::aws_instance(crate::detect::cloud::METADATA_ADDR, t).await {
                let plan = lightsail_plan(&region, &kind, &local);
                match &plan {
                    Some(p) => tracing::info!("traffic allowance from the plan: {} bytes a month ({})", p.allowance, p.label),
                    None => tracing::info!("no Lightsail plan known for {kind} in {region}: no allowance but one set by hand"),
                }
                *self.plan.write().unwrap() = plan;
                return;
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }

    /// What moves the node through the thresholds: with an allowance the
    /// larger of what it counted and what its interfaces carried.
    fn metered(&self) -> u64 {
        let used = self.used.load(Relaxed);
        let allowance = self.config.read().unwrap().allowance.is_some();
        match allowance || self.used_set_now() {
            true => used.max(self.nic_used.load(Relaxed)),
            false => used,
        }
    }

    /// Follow the configuration and the calendar, and keep the count on disk.
    pub async fn run(self: Arc<Self>, store: Arc<Store>, edge_ips: Vec<IpAddr>, explicit_name: Option<String>) {
        let mut changes = store.subscribe();
        let mut saved = Instant::now();
        let plan = self.clone();
        tokio::spawn(async move { plan.detect_plan().await });
        loop {
            self.refresh(&store, &edge_ips, explicit_name.as_deref());
            if saved.elapsed() >= Duration::from_secs(30) {
                saved = Instant::now();
                let this = self.clone();
                let _ = tokio::task::spawn_blocking(move || this.save()).await;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                changed = changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Count bytes sent to visitors.
    pub fn add(&self, bytes: u64) {
        if bytes > 0 {
            self.used.fetch_add(bytes, Relaxed);
            self.dirty.store(true, Relaxed);
        }
    }

    /// Count what crossed a connection with another node of the fleet,
    /// both ways: the node's provider meters what comes in as much as what
    /// goes out, so both count toward the thresholds. It is never held back
    /// (writes must reach their copies), but under a speed limit it is
    /// booked against the node's speed, so the visitors wait for it instead
    /// -- at most [`FLEET_AHEAD_SECS`] of it.
    pub fn add_fleet(&self, sent: u64, received: u64) {
        let both = sent.saturating_add(received);
        if both == 0 {
            return;
        }
        self.used.fetch_add(both, Relaxed);
        self.fleet_sent.fetch_add(sent, Relaxed);
        self.fleet_received.fetch_add(received, Relaxed);
        self.book(both);
        self.dirty.store(true, Relaxed);
    }

    /// Book `bytes` (both ways) of the fleet's traffic as `kind`: only which
    /// kind it was, the bytes themselves are counted by [`FleetIo`].
    pub fn add_fleet_kind(&self, kind: FleetKind, bytes: u64) {
        if bytes > 0 {
            if self.fleet_kinds_from.load(Relaxed) == 0 {
                let _ = self.fleet_kinds_from.compare_exchange(0, unix_now(), Relaxed, Relaxed);
            }
            self.fleet_kinds[kind as usize].fetch_add(bytes, Relaxed);
            self.dirty.store(true, Relaxed);
        }
    }

    /// Whether `ip` is one of the other nodes of the fleet (not this one:
    /// what a node sends itself crosses no network).
    pub fn is_other_node(&self, ip: IpAddr, nodes: &[EdgeNode]) -> bool {
        let ip = ip.to_canonical();
        let config = self.config.read().unwrap();
        nodes.iter().any(|n| {
            n.name != config.name
                && match ip {
                    IpAddr::V4(v4) => n.ipv4 == Some(v4),
                    IpAddr::V6(v6) => n.ipv6 == Some(v6),
                }
        })
    }

    pub fn state(&self) -> State {
        let used = self.metered();
        let config = self.config.read().unwrap();
        if config.hard.is_some_and(|limit| used >= limit) {
            State::Limited
        } else if config.throttle.is_some_and(|limit| used >= limit) {
            State::Throttled
        } else if config.dns.is_some_and(|limit| used >= limit) {
            State::DnsLimited
        } else {
            State::Ok
        }
    }

    /// This node's name and state.
    pub fn own(&self) -> (String, State) {
        // Never hold the guard while state() reads the lock again: std's RwLock
        // lets a queued writer (configure) go first, so a nested read deadlocks.
        let name = self.config.read().unwrap().name.clone();
        (name, self.state())
    }

    /// Probability (0-100) that DNS queries should offload away from this node.
    pub fn offload_pct(&self) -> u8 {
        let used = self.metered();
        let config = self.config.read().unwrap();
        if config.hard.is_some_and(|limit| used >= limit) {
            return 100;
        }
        if let Some(dns) = config.dns.filter(|limit| used >= *limit) {
            if config.offload_linear {
                if let Some(hard) = config.hard.filter(|limit| *limit > dns) {
                    let frac = (used - dns) as f64 / (hard - dns) as f64;
                    return (frac * 100.0).clamp(0.0, 100.0).round() as u8;
                }
            }
            return 100;
        }
        if config.throttle.is_some_and(|limit| used >= limit) {
            return 100;
        }
        0
    }

    /// This node's name and DNS offload probability (0-100).
    pub fn own_offload(&self) -> (String, u8) {
        let name = self.config.read().unwrap().name.clone();
        (name, self.offload_pct())
    }

    /// Should this node stay silent on public DNS (port 53)?
    pub fn dns_silent(&self) -> bool {
        let silent = self.config.read().unwrap().dns_silent;
        silent && self.state() >= State::DnsLimited
    }

    pub fn usage(&self) -> Usage {
        let (allowance, plan, dns, limit) = {
            let config = self.config.read().unwrap();
            (config.allowance, config.plan.clone(), config.dns, config.hard)
        };
        let start = self.period_start.load(Relaxed);
        let (from, set_at) = {
            let nic = self.nic.lock().unwrap();
            (nic.from, nic.set_at)
        };
        Usage {
            nic_since: (start > 0 && from > start + 60).then(|| crate::store::rfc3339(from)),
            used_set_at: (start > 0 && set_at >= start).then(|| crate::store::rfc3339(set_at)),
            state: self.state(),
            used_bytes: self.metered(),
            counted_bytes: self.used.load(Relaxed),
            nic_bytes: self.nic_used.load(Relaxed),
            allowance_bytes: allowance,
            plan,
            dns_bytes: dns,
            limit_bytes: limit,
            period_start: crate::store::rfc3339(self.period_start.load(Relaxed)),
            offload_pct: self.offload_pct(),
            fleet_sent_bytes: self.fleet_sent.load(Relaxed),
            fleet_received_bytes: self.fleet_received.load(Relaxed),
            fleet_received_in_used: true,
            fleet_sync_bytes: self.fleet_kinds[FleetKind::Sync as usize].load(Relaxed),
            fleet_release_bytes: self.fleet_kinds[FleetKind::Release as usize].load(Relaxed),
            fleet_view_bytes: self.fleet_kinds[FleetKind::View as usize].load(Relaxed),
            fleet_kinds_since: {
                let (from, start) = (self.fleet_kinds_from.load(Relaxed), self.period_start.load(Relaxed));
                (from > start).then(|| crate::store::rfc3339(from))
            },
        }
    }

    /// The speed limit in force right now, in bytes per second (0: none).
    fn rate(&self) -> f64 {
        match self.metered() >= self.throttle_from.load(Relaxed) {
            true => f64::from_bits(self.rate.load(Relaxed)),
            false => 0.0,
        }
    }

    /// Is a speed limit in force?
    pub fn throttled(&self) -> bool {
        self.rate() > 0.0
    }

    /// Book `bytes` against the speed limit; returns how long to hold back
    /// what comes after them.
    pub fn throttle(&self, bytes: usize) -> Duration {
        let rate = self.rate();
        if rate <= 0.0 {
            return Duration::ZERO;
        }
        let burst = (rate / 4.0).max(65536.0);
        let mut bucket = self.bucket.lock().unwrap();
        let now = Instant::now();
        bucket.0 = (bucket.0 + now.duration_since(bucket.1).as_secs_f64() * rate).min(burst) - bytes as f64;
        bucket.1 = now;
        if bucket.0 >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-bucket.0 / rate)
        }
    }

    /// Book `bytes` that were sent anyway against the speed limit, so that
    /// what comes next waits for them, but not for more than
    /// [`FLEET_AHEAD_SECS`] of the limit.
    fn book(&self, bytes: u64) {
        let rate = self.rate();
        if rate <= 0.0 {
            return;
        }
        let burst = (rate / 4.0).max(65536.0);
        let mut bucket = self.bucket.lock().unwrap();
        let now = Instant::now();
        let filled = (bucket.0 + now.duration_since(bucket.1).as_secs_f64() * rate).min(burst);
        bucket.0 = (filled - bytes as f64).max((-rate * FLEET_AHEAD_SECS).min(filled));
        bucket.1 = now;
    }
}

/// A connection with another node of the fleet (or any connection, with no
/// limits to count to): what is written to it and read from it is counted
/// with [`Limits::add_fleet`] as it goes.
pub struct FleetIo<T> {
    inner: T,
    limits: Option<Arc<Limits>>,
}

impl<T> FleetIo<T> {
    pub fn new(inner: T, limits: Option<Arc<Limits>>) -> Self {
        FleetIo { inner, limits }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FleetIo<T> {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let (std::task::Poll::Ready(Ok(())), Some(limits)) = (&polled, &self.limits) {
            limits.add_fleet(0, (buf.filled().len() - before) as u64);
        }
        polled
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FleetIo<T> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let (std::task::Poll::Ready(Ok(n)), Some(limits)) = (&polled, &self.limits) {
            limits.add_fleet(*n as u64, 0);
        }
        polled
    }
    fn poll_write_vectored(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let (std::task::Poll::Ready(Ok(n)), Some(limits)) = (&polled, &self.limits) {
            limits.add_fleet(*n as u64, 0);
        }
        polled
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ------------------------------------------------------------ notices ----

const STYLE: &str = "\
html{height:100%}
body{margin:0;min-height:100%;display:grid;place-items:center;background:#faf9f5;color:#141413;font:16px/1.65 ui-sans-serif,system-ui,-apple-system,'PingFang SC','Noto Sans SC','Microsoft YaHei',sans-serif;-webkit-font-smoothing:antialiased}
main{max-width:36rem;padding:3rem 1.5rem}
.mark{display:block;width:56px;height:56px;margin-bottom:1.75rem}
h1{font:500 clamp(1.6rem,4vw,2.1rem)/1.25 ui-serif,'Iowan Old Style',Georgia,'Songti SC','Noto Serif SC',serif;letter-spacing:-.015em;margin:0 0 .9rem}
p{margin:.6em 0;color:#3d3d3a}
p.en{color:#73726c;font-size:.92em}
hr{border:0;border-top:1px solid #e8e6dc;margin:2.2em 0 1em}
small{color:#87867f;font-size:13px}
@media (prefers-color-scheme:dark){body{background:#262624;color:#faf9f5}p{color:#d1cfc5}p.en{color:#9c9a92}hr{border-color:#3d3d3a}small{color:#87867f}}
";

const MARK: &str = "\
<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 72 72\" fill=\"none\" stroke=\"#d97757\" stroke-width=\"4\" stroke-linecap=\"round\">\
<path d=\"M10 50a26 26 0 1 1 52 0\"/><path d=\"M36 50 52 30\"/><circle cx=\"36\" cy=\"50\" r=\"3\" fill=\"#d97757\"/>\
<path d=\"M10 62h52\" stroke-width=\"3\" stroke-dasharray=\"2 7\"/></svg>";

fn answer(status: u16, content_type: &'static str, cache: &'static str, body: String) -> Response<Body> {
    let mut resp = Response::new(full(body));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

/// The page a node over its limit answers with. Its looks come from
/// `assets` (a host name that resolves to nodes with allowance left), so the
/// node itself sends these few hundred bytes and nothing else.
pub fn notice(assets: Option<&str>, ray: &str) -> Response<Body> {
    let (link, mark) = match assets {
        Some(host) => (
            format!("<link rel=\"stylesheet\" href=\"https://{host}{ASSET_PREFIX}page.css\">"),
            format!("<img class=\"mark\" src=\"https://{host}{ASSET_PREFIX}mark.svg\" alt=\"\" width=\"72\" height=\"72\">"),
        ),
        None => Default::default(),
    };
    let html = format!(
        "<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{STATUS} · 节点流量已用尽 · Traffic limit reached</title>{link}</head><body><main>{mark}\
         <h1>{STATUS} · 该节点的流量已用尽</h1><p class=\"en\"><b>Traffic limit reached</b></p>\
         <p>您连接到的边缘节点已经用完本周期的流量配额，暂时不再提供服务；其他节点仍在正常工作。</p>\
         <p>请稍后重试。如果一直看到此页面，说明本机的 DNS 缓存还指向这个节点，请刷新 DNS 缓存或检查 DNS 设置。</p>\
         <p class=\"en\">This edge node has used up its traffic allowance. Other nodes are still serving: \
         if this page keeps coming back, flush your DNS cache or check your DNS settings.</p>\
         <hr><small>Ray ID: {ray} · fucf</small></main></body></html>"
    );
    let mut resp = answer(STATUS, "text/html; charset=utf-8", "no-store", html);
    resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("300"));
    resp
}

/// What a node over its limit says when asked for the notice's own
/// resources: those are meant to come from other nodes, so whoever forces
/// requests here gets an empty 509 response (zero body bytes).
pub fn bare_notice() -> Response<Body> {
    answer(STATUS, "text/plain; charset=utf-8", "no-store", String::new())
}

/// A resource of the notice, as a node with allowance left serves it.
pub fn asset(name: &str) -> Option<Response<Body>> {
    let (content_type, body) = match name {
        "page.css" => ("text/css; charset=utf-8", STYLE),
        "mark.svg" => ("image/svg+xml", MARK),
        _ => return None,
    };
    let mut resp = answer(200, content_type, "public, max-age=86400", body.to_string());
    resp.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(v: serde_json::Value) -> EdgeNode {
        let mut body = json!({ "name": "au", "ipv4": "203.0.113.1" });
        body.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        let mut node: EdgeNode = serde_json::from_value(body).unwrap();
        node.validate(&[]).unwrap();
        node
    }

    fn at(date: &str) -> i64 {
        chrono::DateTime::parse_from_rfc3339(date).unwrap().timestamp()
    }

    #[test]
    fn the_fleets_traffic_is_told_by_kind_kept_and_starts_again_with_the_period() {
        assert_eq!(FleetKind::of("/replication/sync?since=1"), Some(FleetKind::Sync));
        assert_eq!(FleetKind::of("/replication/whoami"), Some(FleetKind::Sync));
        assert_eq!(FleetKind::of("/replication/view?kind=launch"), Some(FleetKind::View));
        assert_eq!(FleetKind::of("/replication/reqlog?zone=z"), Some(FleetKind::View));
        assert_eq!(FleetKind::of("/releases/abc/binary"), Some(FleetKind::Release));
        assert_eq!(FleetKind::of("/releases"), None);
        assert_eq!(FleetKind::of("/zones?name=x"), None);
        let dir = std::env::temp_dir().join(format!("fucf-kinds-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("usage.json");
        let limits = Limits::load(&path);
        limits.roll(1_796_083_200 + 3600);
        limits.add_fleet(1000, 500);
        limits.add_fleet_kind(FleetKind::Sync, 700);
        limits.add_fleet_kind(FleetKind::Release, 600);
        limits.add_fleet_kind(FleetKind::Sync, 0);
        // what nobody looked at is not told (a report carries the usage every time)
        assert!(serde_json::to_value(limits.usage()).unwrap().get("fleet_view_bytes").is_none());
        limits.add_fleet_kind(FleetKind::View, 90);
        let usage = limits.usage();
        assert_eq!((usage.fleet_sync_bytes, usage.fleet_release_bytes, usage.fleet_view_bytes), (700, 600, 90));
        // only the kind: the bytes themselves were counted once already
        assert_eq!(usage.counted_bytes, 1500);
        limits.save();
        let back = Limits::load(&path).usage();
        assert_eq!((back.fleet_sync_bytes, back.fleet_release_bytes, back.fleet_view_bytes), (700, 600, 90));
        // a new period starts the count again, and by kind from its start
        let back = Limits::load(&path);
        back.roll(1_796_083_200 + 40 * 86400);
        let usage = back.usage();
        assert_eq!((usage.fleet_sync_bytes, usage.fleet_release_bytes, usage.fleet_view_bytes, usage.fleet_kinds_since), (0, 0, 0, None));
        // a count kept by a build before this one says when the count by kind began
        std::fs::write(&path, br#"{"period_start":1796083200,"used":100,"fleet_sent":40,"fleet_received":30,"received_in_used":true}"#).unwrap();
        let old = Limits::load(&path).usage();
        assert_eq!(old.fleet_sync_bytes, 0);
        assert!(old.fleet_kinds_since.is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_accelerate_nodes_count_outlives_a_restart_until_the_month_ends() {
        let dir = std::env::temp_dir().join(format!("fucf-accel-usage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        let limits = Limits::open_accelerate(&data);
        limits.configure("jp", Some(&node(json!({ "traffic_limit_gb": 600 }))));
        limits.roll(at("2026-12-11T15:00:00Z"));
        limits.add(7_000_000);
        limits.add_fleet(2_000_000, 1_000_000);
        limits.save();
        // restarted (an update): the count goes on from where it was
        let again = Limits::open_accelerate(&data);
        again.configure("jp", Some(&node(json!({ "traffic_limit_gb": 600 }))));
        again.roll(at("2026-12-11T15:10:00Z"));
        assert_eq!(again.usage().used_bytes, 10_000_000);
        again.add(1_000_000);
        assert_eq!(again.usage().used_bytes, 11_000_000);
        // a new month starts from zero
        again.roll(at("2027-01-01T00:00:01Z"));
        assert_eq!(again.usage().used_bytes, 0);
        // where the directory cannot be made it is still counted, in memory
        std::fs::write(dir.join("file"), b"x").unwrap();
        let ephemeral = Limits::open_accelerate(&dir.join("file").join("data"));
        ephemeral.add(5);
        ephemeral.save();
        assert_eq!(ephemeral.usage().used_bytes, 5);
        assert!(!dir.join("file").join("data").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clock_that_steps_back_keeps_the_months_count() {
        let limits = Limits::default();
        limits.configure("eu", Some(&node(json!({ "traffic_limit_gb": 1000 }))));
        limits.roll(at("2026-12-10T10:00:00Z"));
        limits.add(5_000_000);
        // a restored snapshot thinks it is November for a moment
        limits.roll(at("2026-11-30T23:00:00Z"));
        limits.roll(at("2026-12-10T10:05:00Z"));
        assert_eq!(limits.usage().used_bytes, 5_000_000);
        limits.roll(at("2027-01-01T00:00:01Z"));
        assert_eq!(limits.usage().used_bytes, 0);
    }

    #[test]
    fn an_interface_that_drops_out_or_restarts_does_not_count_since_boot_again() {
        let limits = Limits::default();
        *limits.plan.write().unwrap() = lightsail_plan("eu-north-1", "t3.micro", "172.26.11.106");
        limits.configure("eu", Some(&node(json!({}))));
        limits.roll(at("2026-12-10T10:00:00Z"));
        let look = |each: &[(&str, u64)]| {
            let m: BTreeMap<String, u64> = each.iter().map(|(n, v)| (n.to_string(), *v)).collect();
            limits.meter_nic_each(&m, "boot-1", at("2026-09-29T12:35:34Z"));
        };
        look(&[("ens5", 900_000_000_000), ("ens6", 100_000_000_000)]);
        assert_eq!(limits.usage().nic_bytes, 0, "booted before the month");
        look(&[("ens5", 900_000_001_000), ("ens6", 100_000_000_000)]);
        assert_eq!(limits.usage().nic_bytes, 1_000);
        // ens6 could not be read for a look, then is back
        look(&[("ens5", 900_000_002_000)]);
        look(&[("ens5", 900_000_002_000), ("ens6", 100_000_000_500)]);
        assert_eq!(limits.usage().nic_bytes, 2_500);
        // ens6's counter started again from zero
        look(&[("ens5", 900_000_002_000), ("ens6", 700)]);
        assert_eq!(limits.usage().nic_bytes, 3_200);
        assert_eq!(limits.state(), State::Ok);
    }

    #[test]
    fn periods() {
        let start = |now: &str, daily, day| crate::store::rfc3339(period_start(at(now), daily, day));
        assert_eq!(start("2026-11-20T13:45:00Z", true, 1), "2026-11-20T00:00:00Z");
        assert_eq!(start("2026-11-20T13:45:00Z", false, 1), "2026-11-01T00:00:00Z");
        assert_eq!(start("2026-11-20T13:45:00Z", false, 20), "2026-11-20T00:00:00Z");
        assert_eq!(start("2026-11-20T13:45:00Z", false, 21), "2026-10-21T00:00:00Z");
        assert_eq!(start("2027-01-03T00:00:00Z", false, 15), "2026-12-15T00:00:00Z");
    }

    #[test]
    fn thresholds_periods_and_restarts() {
        let path = std::env::temp_dir().join(format!("fucf-usage-{}.json", uuid::Uuid::new_v4().simple()));
        let limits = Limits::load(&path);
        assert_eq!(limits.state(), State::Ok);
        limits.add(5_000_000);
        assert_eq!(limits.state(), State::Ok, "without an entry for this node nothing is limited");

        // 2 MB for DNS, 6 MB hard: a node that used 5 MB is taken out of DNS but keeps serving
        limits.configure("au", Some(&node(json!({ "traffic_dns_gb": 0.002, "traffic_limit_gb": 0.006 }))));
        limits.roll(at("2026-11-20T10:00:00Z"));
        assert_eq!(limits.own(), ("au".to_string(), State::DnsLimited));
        limits.add(1_000_000);
        assert_eq!(limits.state(), State::Limited);
        let usage = limits.usage();
        assert_eq!((usage.used_bytes, usage.period_start.as_str()), (6_000_000, "2026-11-01T00:00:00Z"));
        assert_eq!(serde_json::to_value(&usage).unwrap()["state"], "limited");

        // the count survives a restart ...
        limits.save();
        let restarted = Limits::load(&path);
        restarted.configure("au", Some(&node(json!({ "traffic_limit_gb": 0.006 }))));
        restarted.roll(at("2026-11-30T23:59:59Z"));
        assert_eq!(restarted.state(), State::Limited);
        // ... a higher limit lifts the restriction, and so does the next period
        restarted.configure("au", Some(&node(json!({ "traffic_limit_gb": 1 }))));
        assert_eq!(restarted.state(), State::Ok);
        restarted.configure("au", Some(&node(json!({ "traffic_limit_gb": 0.006 }))));
        restarted.roll(at("2026-12-01T00:00:00Z"));
        assert_eq!((restarted.state(), restarted.usage().used_bytes), (State::Ok, 0));
        // per day: over at midnight (UTC)
        restarted.configure("au", Some(&node(json!({ "traffic_limit_gb": 0.001, "traffic_period": "day" }))));
        restarted.roll(at("2026-12-01T08:00:00Z"));
        restarted.add(2_000_000);
        restarted.roll(at("2026-12-01T23:00:00Z"));
        assert_eq!(restarted.state(), State::Limited);
        restarted.roll(at("2026-12-02T00:00:01Z"));
        assert_eq!(restarted.state(), State::Ok);
        std::fs::remove_file(&path).ok();

        // limits must make sense
        let invalid = |v| serde_json::from_value::<EdgeNode>(v).unwrap().validate(&[]).is_err();
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_dns_gb": 5, "traffic_limit_gb": 2 })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_limit_gb": -1 })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_period": "week" })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_reset_day": 31 })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "rate_limit_mbps": 0 })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_throttle_gb": 3, "traffic_limit_gb": 2, "rate_limit_mbps": 5 })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_dns_gb": 3, "traffic_throttle_gb": 2, "rate_limit_mbps": 5 })));
        assert!(invalid(json!({ "name": "x", "ipv4": "203.0.113.1", "traffic_throttle_gb": 2 })), "a threshold without a speed");
    }

    #[test]
    fn an_unlimited_node_has_no_thresholds_and_no_allowance() {
        // saved with thresholds and a speed for past one: all gone with unlimited
        let n = node(json!({ "traffic_unlimited": true, "traffic_dns_gb": 100, "traffic_throttle_gb": 200, "traffic_limit_gb": 300, "rate_limit_mbps": 10 }));
        assert_eq!((n.traffic_dns_gb, n.traffic_throttle_gb, n.traffic_limit_gb, n.rate_limit_mbps), (None, None, None, None));
        // a speed limit of its own stays
        assert_eq!(node(json!({ "traffic_unlimited": true, "rate_limit_mbps": 50 })).rate_limit_mbps, Some(50.0));
        // not even a Lightsail plan or an allowance set by hand applies
        let limits = Limits::default();
        *limits.plan.write().unwrap() = lightsail_plan("eu-north-1", "t3.micro", "172.26.11.106");
        limits.configure("au", Some(&node(json!({ "traffic_unlimited": true, "traffic_allowance_gb": 10 }))));
        limits.roll(at("2026-12-10T10:00:00Z"));
        limits.add(50_000_000_000);
        let usage = limits.usage();
        assert_eq!((usage.state, usage.allowance_bytes, usage.limit_bytes, usage.dns_bytes), (State::Ok, None, None, None));
        // one saved by an older build with its thresholds kept: still none
        let mut old: EdgeNode = serde_json::from_value(json!({ "name": "au", "ipv4": "203.0.113.1", "traffic_limit_gb": 1, "traffic_throttle_gb": 1, "rate_limit_mbps": 1 })).unwrap();
        old.traffic_unlimited = true;
        limits.configure("au", Some(&old));
        assert_eq!(limits.state(), State::Ok);
        assert_eq!(limits.usage().limit_bytes, None);
        // without it, the same allowance stops the node
        limits.configure("au", Some(&node(json!({ "traffic_allowance_gb": 10 }))));
        assert_eq!(limits.state(), State::Limited);
    }

    #[test]
    fn three_steps() {
        // leave DNS at 1 TB, slow down to 10 Mbit/s at 1.25 TB, stop at 1.4 TB
        let limits = Limits::default();
        let steps = json!({ "traffic_dns_gb": 1000, "traffic_throttle_gb": 1250, "traffic_limit_gb": 1400, "rate_limit_mbps": 10 });
        limits.configure("us", Some(&node(steps)));
        let expected = [(999, State::Ok, false), (1, State::DnsLimited, false), (250, State::Throttled, true), (150, State::Limited, true)];
        for (more_gb, state, slowed) in expected {
            limits.add(more_gb * 1_000_000_000);
            assert_eq!((limits.state(), limits.throttled()), (state, slowed), "after another {more_gb} GB");
            assert_eq!(limits.throttle(50_000_000).is_zero(), !slowed);
        }
        assert!(State::Ok < State::DnsLimited && State::DnsLimited < State::Throttled && State::Throttled < State::Limited);
        for state in [State::Ok, State::DnsLimited, State::Throttled, State::Limited] {
            assert_eq!(serde_json::to_value(state).unwrap(), state.as_str());
        }
    }

    #[test]
    fn speed_limit_is_a_token_bucket() {
        let limits = Limits::default();
        assert!(!limits.throttled() && limits.throttle(10_000_000).is_zero());
        // 8 Mbit/s = 1 MB/s, with a quarter of a second of burst
        limits.configure("au", Some(&node(json!({ "rate_limit_mbps": 8 }))));
        assert!(limits.throttled());
        *limits.bucket.lock().unwrap() = (250_000.0, Instant::now());
        assert!(limits.throttle(200_000).is_zero(), "within the burst");
        let wait = limits.throttle(550_000).as_secs_f64();
        assert!((0.45..=0.51).contains(&wait), "half a megabyte over: half a second, got {wait}");
        let wait = limits.throttle(1_000_000).as_secs_f64();
        assert!((1.45..=1.51).contains(&wait), "debts add up: {wait}");
    }

    #[test]
    fn what_goes_to_other_nodes_and_comes_from_them_counts() {
        let path = std::env::temp_dir().join(format!("fucf-usage-{}.json", uuid::Uuid::new_v4().simple()));
        let limits = Limits::load(&path);
        // leave DNS at 2 MB, stop at 6 MB
        limits.configure("au", Some(&node(json!({ "traffic_dns_gb": 0.002, "traffic_limit_gb": 0.006 }))));
        limits.roll(at("2026-12-10T10:00:00Z"));
        limits.add(1_000_000);
        limits.add_fleet(500_000, 0);
        assert_eq!(limits.state(), State::Ok);
        limits.add_fleet(0, 1_000_000);
        let usage = limits.usage();
        assert_eq!((usage.used_bytes, usage.fleet_sent_bytes, usage.fleet_received_bytes), (2_500_000, 500_000, 1_000_000));
        assert_eq!(limits.state(), State::DnsLimited, "what the node got from its peers moved it past the DNS threshold");
        limits.add_fleet(1_000_000, 3_000_000);
        assert_eq!(limits.state(), State::Limited);
        // kept across a restart, from zero again in the next period
        limits.save();
        let restarted = Limits::load(&path);
        restarted.configure("au", Some(&node(json!({ "traffic_limit_gb": 0.006 }))));
        restarted.roll(at("2026-12-31T23:00:00Z"));
        let usage = restarted.usage();
        assert_eq!((usage.used_bytes, usage.fleet_sent_bytes, usage.fleet_received_bytes), (6_500_000, 1_500_000, 4_000_000), "counted once");
        restarted.roll(at("2027-01-01T00:00:01Z"));
        let usage = restarted.usage();
        assert_eq!((usage.used_bytes, usage.fleet_sent_bytes, usage.fleet_received_bytes), (0, 0, 0));
        std::fs::remove_file(&path).ok();
        // a count kept by a build from before reads as nothing sent to other nodes
        std::fs::write(&path, br#"{"period_start":1796083200,"used":7}"#).unwrap();
        let old = Limits::load(&path);
        assert_eq!((old.usage().used_bytes, old.usage().fleet_sent_bytes), (7, 0));
        // one that showed what came from other nodes without counting it has it counted now, once
        std::fs::write(&path, br#"{"period_start":1796083200,"used":100,"fleet_sent":40,"fleet_received":30}"#).unwrap();
        let shown = Limits::load(&path);
        assert_eq!(shown.usage().used_bytes, 130);
        shown.save();
        assert_eq!(Limits::load(&path).usage().used_bytes, 130);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn lightsail_plans() {
        let tb = |plan: Option<Plan>| plan.map(|p| p.allowance as f64 / 1e12);
        assert_eq!(tb(lightsail_plan("eu-north-1", "t3.micro", "172.26.11.106")), Some(2.0));
        assert_eq!(tb(lightsail_plan("us-east-2", "t3.micro", "172.26.4.242")), Some(2.0));
        assert_eq!(tb(lightsail_plan("ap-southeast-2", "t3.small", "172.26.13.0")), Some(1.5), "Sydney: half");
        assert_eq!(tb(lightsail_plan("ap-southeast-2", "t3.medium", "172.26.14.47")), Some(2.0));
        assert_eq!(tb(lightsail_plan("ap-southeast-5", "t3.small", "172.26.1.2")), Some(1.5), "Malaysia: half");
        assert_eq!(tb(lightsail_plan("ap-southeast-1", "t3.nano", "172.26.1.2")), Some(1.0));
        assert_eq!(lightsail_plan("eu-north-1", "t3.micro", "172.26.11.106").unwrap().label, "lightsail t3.micro eu-north-1");
        // EC2, an unknown size or family: no plan
        assert_eq!(lightsail_plan("us-east-1", "t3.micro", "172.31.5.6"), None);
        assert_eq!(lightsail_plan("us-east-1", "t3.12xlarge", "172.26.5.6"), None);
        assert_eq!(lightsail_plan("us-east-1", "m5.large", "172.26.5.6"), None);
    }

    #[test]
    fn an_allowance_stops_the_node_at_80_percent_of_what_its_interfaces_carry() {
        let path = std::env::temp_dir().join(format!("fucf-usage-{}.json", uuid::Uuid::new_v4().simple()));
        let limits = Limits::load(&path);
        *limits.plan.write().unwrap() = lightsail_plan("eu-north-1", "t3.micro", "172.26.11.106");
        limits.configure("eu", Some(&node(json!({}))));
        limits.roll(at("2026-12-10T10:00:00Z"));
        let usage = limits.usage();
        assert_eq!((usage.allowance_bytes, usage.dns_bytes, usage.limit_bytes), (Some(2_000_000_000_000), Some(1_200_000_000_000), Some(1_600_000_000_000)));
        assert_eq!(usage.plan, "lightsail t3.micro eu-north-1");
        // booted before the month: the interfaces count from now, on top of what the node counted
        limits.add(5_000_000_000);
        limits.meter_nic(900_000_000_000, "boot-1", at("2026-09-29T12:35:34Z"));
        assert_eq!(limits.usage().nic_bytes, 5_000_000_000);
        limits.meter_nic(1_000_000_000_000, "boot-1", 0);
        assert_eq!(limits.usage().used_bytes, 105_000_000_000, "the larger count");
        assert_eq!((limits.state(), limits.offload_pct()), (State::Ok, 0));
        // past 60%: DNS sends ever fewer visitors here
        limits.meter_nic(2_395_000_000_000, "boot-1", 0);
        assert_eq!((limits.state(), limits.offload_pct()), (State::DnsLimited, 75));
        // at 80%: stops serving, sync still counted
        limits.meter_nic(2_500_000_000_000, "boot-1", 0);
        assert_eq!((limits.state(), limits.offload_pct()), (State::Limited, 100));
        // a larger allowance set by hand lifts it at once; 0 says there is none
        limits.configure("eu", Some(&node(json!({ "traffic_allowance_gb": 4000 }))));
        assert_eq!((limits.state(), limits.usage().plan.as_str()), (State::Ok, "set"));
        limits.configure("eu", Some(&node(json!({ "traffic_allowance_gb": 0 }))));
        assert_eq!((limits.state(), limits.usage().allowance_bytes, limits.usage().used_bytes), (State::Ok, None, 5_000_000_000));
        // thresholds set by hand stay, none past the stop
        limits.configure("eu", Some(&node(json!({ "traffic_dns_gb": 100, "traffic_limit_gb": 1900 }))));
        let usage = limits.usage();
        assert_eq!((usage.dns_bytes, usage.limit_bytes), (Some(100_000_000_000), Some(1_600_000_000_000)));
        // kept across a restart, and a reboot adds all since it
        limits.save();
        let restarted = Limits::load(&path);
        *restarted.plan.write().unwrap() = lightsail_plan("eu-north-1", "t3.micro", "172.26.11.106");
        restarted.configure("eu", Some(&node(json!({}))));
        restarted.roll(at("2026-12-20T10:00:00Z"));
        assert_eq!(restarted.usage().nic_bytes, 1_605_000_000_000);
        restarted.meter_nic(1_000_000, "boot-2", at("2026-12-20T09:59:00Z"));
        assert_eq!(restarted.usage().nic_bytes, 1_605_001_000_000);
        // from zero on the 1st
        restarted.roll(at("2027-01-01T00:00:01Z"));
        restarted.meter_nic(3_000_000, "boot-2", 0);
        assert_eq!((restarted.usage().nic_bytes, restarted.state()), (2_000_000, State::Ok));
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(nic_path(&path)).ok();
        // booted within the month: all since boot counts from the first look
        let fresh = Limits::default();
        *fresh.plan.write().unwrap() = lightsail_plan("ap-southeast-2", "t3.medium", "172.26.14.47");
        fresh.configure("au2", Some(&node(json!({}))));
        fresh.roll(at("2026-12-10T10:00:00Z"));
        fresh.meter_nic(1_340_000_000_000, "boot-1", at("2026-12-01T12:53:20Z"));
        assert_eq!((fresh.usage().used_bytes, fresh.state(), fresh.offload_pct()), (1_340_000_000_000, State::DnsLimited, 35));
        // a daily period does not follow the allowance
        fresh.configure("au2", Some(&node(json!({ "traffic_period": "day" }))));
        assert_eq!((fresh.usage().allowance_bytes, fresh.state()), (None, State::Ok));
    }

    #[test]
    fn the_providers_figure_sets_a_count_that_missed_the_start_of_the_month() {
        let path = std::env::temp_dir().join(format!("fucf-usage-{}.json", uuid::Uuid::new_v4().simple()));
        let plan = || lightsail_plan("ap-southeast-2", "t3.small", "172.26.13.1");
        let limits = Limits::load(&path);
        *limits.plan.write().unwrap() = plan();
        limits.configure("au", Some(&node(json!({}))));
        limits.roll(at("2026-12-10T18:00:00Z"));
        // booted in September: the interfaces count from the first look on
        let m = |v: u64| BTreeMap::from([("ens5".to_string(), v)]);
        limits.meter_nic_each_at(&m(2_600_000_000_000), "boot-1", at("2026-09-29T12:35:34Z"), at("2026-12-10T18:00:00Z"));
        limits.meter_nic_each_at(&m(2_645_700_000_000), "boot-1", 0, at("2026-12-12T10:00:00Z"));
        let usage = limits.usage();
        assert_eq!((usage.nic_bytes, usage.state), (45_700_000_000, State::Ok));
        assert_eq!(usage.nic_since.as_deref(), Some("2026-12-10T18:00:00Z"), "what came before is said to be missing");
        // the provider shows 1.25 TB: from then on the count goes on from it, and the node stops
        let set = |gb: f64, when: &str| node(json!({ "traffic_used_gb": gb, "traffic_used_set_at": when }));
        limits.configure("au", Some(&set(1250.0, "2026-12-12T10:30:00Z")));
        limits.apply_used_set();
        limits.meter_nic_each_at(&m(2_645_700_001_000), "boot-1", 0, at("2026-12-12T10:31:00Z"));
        let usage = limits.usage();
        assert_eq!((usage.nic_bytes, usage.state, usage.nic_since), (1_250_000_001_000, State::Limited, None));
        assert_eq!(usage.used_set_at.as_deref(), Some("2026-12-12T10:30:00Z"));
        // the same figure seen again (every look at the configuration) changes nothing
        limits.apply_used_set();
        assert_eq!(limits.usage().nic_bytes, 1_250_000_001_000);
        // kept across a restart (an update), and the figure is not taken a second time
        limits.save();
        let restarted = Limits::load(&path);
        *restarted.plan.write().unwrap() = plan();
        restarted.configure("au", Some(&set(1250.0, "2026-12-12T10:30:00Z")));
        restarted.roll(at("2026-12-12T11:00:00Z"));
        restarted.meter_nic_each_at(&m(2_645_700_002_000), "boot-1", 0, at("2026-12-12T11:00:00Z"));
        restarted.apply_used_set();
        assert_eq!((restarted.usage().nic_bytes, restarted.state()), (1_250_000_002_000, State::Limited));
        // a figure typed wrong is set again, lower
        restarted.configure("au", Some(&set(800.0, "2026-12-12T11:05:00Z")));
        restarted.apply_used_set();
        assert_eq!((restarted.usage().nic_bytes, restarted.state()), (800_000_000_000, State::Ok));
        // without an allowance the figure counts too
        restarted.configure("au", Some(&node(json!({ "traffic_allowance_gb": 0, "traffic_limit_gb": 700, "traffic_used_gb": 800.0, "traffic_used_set_at": "2026-12-12T11:05:00Z" }))));
        assert_eq!(restarted.state(), State::Limited);
        // next month it starts from zero and the old figure is not taken again
        restarted.configure("au", Some(&set(800.0, "2026-12-12T11:05:00Z")));
        restarted.roll(at("2027-01-01T00:00:01Z"));
        restarted.apply_used_set();
        restarted.meter_nic_each_at(&m(2_645_700_003_000), "boot-1", 0, at("2027-01-01T00:00:05Z"));
        let usage = restarted.usage();
        assert_eq!((usage.nic_bytes, usage.state, usage.used_set_at, usage.nic_since), (1_000, State::Ok, None, None));
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(nic_path(&path)).ok();
    }

    #[test]
    fn a_roll_back_to_a_build_that_did_not_count_the_interfaces_loses_nothing() {
        let dir = std::env::temp_dir().join(format!("fucf-usage-rb-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("usage.json");
        let limits = Limits::load(&path);
        *limits.plan.write().unwrap() = lightsail_plan("ap-southeast-2", "t3.small", "172.26.13.1");
        limits.configure("au", Some(&node(json!({}))));
        limits.roll(at("2026-12-03T00:00:00Z"));
        let m = |v: u64| BTreeMap::from([("ens5".to_string(), v)]);
        limits.meter_nic_each_at(&m(1_000), "boot-1", at("2026-12-02T00:00:00Z"), at("2026-12-03T00:00:00Z"));
        limits.meter_nic_each_at(&m(700_000_000_000), "boot-1", 0, at("2026-12-05T00:00:00Z"));
        limits.save();
        // an older build ran for a while: it rewrote usage.json with what it knows of
        std::fs::write(&path, br#"{"period_start":1796083200,"used":5,"fleet_sent":0,"fleet_received":0,"received_in_used":true}"#).unwrap();
        // back on this build: the interfaces' count goes on, what the older build let pass included
        let back = Limits::load(&path);
        *back.plan.write().unwrap() = lightsail_plan("ap-southeast-2", "t3.small", "172.26.13.1");
        back.configure("au", Some(&node(json!({}))));
        back.roll(at("2026-12-06T00:00:00Z"));
        back.meter_nic_each_at(&m(900_000_000_000), "boot-1", 0, at("2026-12-06T00:00:00Z"));
        let usage = back.usage();
        assert_eq!((usage.nic_bytes, usage.state), (900_000_000_000, State::DnsLimited));
        assert_eq!(usage.nic_since, None, "counted since the machine booted, in this month");
        back.save();
        // a file that cannot be parsed is put aside, not overwritten with zero
        std::fs::write(&path, b"{not json").unwrap();
        let broken = Limits::load(&path);
        assert!(std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("usage.unreadable-")));
        // the interfaces' count beside it still holds
        broken.roll(at("2026-12-06T00:00:00Z"));
        assert_eq!(broken.nic_used.load(Relaxed), 900_000_000_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_count_kept_by_a_build_that_did_not_say_when_it_began() {
        let path = std::env::temp_dir().join(format!("fucf-usage-{}.json", uuid::Uuid::new_v4().simple()));
        std::fs::write(&path, br#"{"period_start":1796083200,"used":42700000000,"received_in_used":true,"nic_used":45700000000,"nic_last":2700000000000,"nic_boot":"boot-1"}"#).unwrap();
        let limits = Limits::load(&path);
        *limits.plan.write().unwrap() = lightsail_plan("ap-southeast-2", "t3.small", "172.26.13.1");
        limits.configure("au", Some(&node(json!({}))));
        limits.roll(at("2026-12-12T10:00:00Z"));
        let usage = limits.usage();
        assert_eq!((usage.nic_bytes, usage.nic_since.as_deref()), (45_700_000_000, Some("2026-12-10T17:53:41Z")));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn other_nodes_are_told_by_address_and_not_this_one() {
        let limits = Limits::default();
        let nodes = vec![node(json!({ "name": "au", "ipv4": "203.0.113.1" })), node(json!({ "name": "eu", "ipv4": "203.0.113.2", "ipv6": "2001:db8::2" }))];
        limits.configure("au", nodes.first());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(limits.is_other_node(ip("203.0.113.2"), &nodes));
        assert!(limits.is_other_node(ip("2001:db8::2"), &nodes));
        assert!(limits.is_other_node(ip("::ffff:203.0.113.2"), &nodes));
        assert!(!limits.is_other_node(ip("203.0.113.1"), &nodes), "this node");
        assert!(!limits.is_other_node(ip("198.51.100.7"), &nodes), "a visitor");
    }

    #[test]
    fn under_a_speed_limit_the_fleet_takes_its_share_from_the_visitors_up_to_a_point() {
        let limits = Limits::default();
        // 8 Mbit/s = 1 MB/s
        limits.configure("au", Some(&node(json!({ "rate_limit_mbps": 8 }))));
        *limits.bucket.lock().unwrap() = (0.0, Instant::now());
        limits.add_fleet(1_500_000, 500_000);
        let wait = limits.throttle(1).as_secs_f64();
        assert!((1.9..=2.01).contains(&wait), "the visitors wait for what the peers exchanged: {wait}");
        // never more than FLEET_AHEAD_SECS of it
        limits.add_fleet(100_000_000, 0);
        let wait = limits.throttle(1).as_secs_f64();
        assert!((9.9..=10.01).contains(&wait), "{wait}");
        // and nothing at all without a speed limit
        let free = Limits::default();
        free.add_fleet(100_000_000, 0);
        assert!(free.throttle(1).is_zero());
    }

    #[test]
    fn a_count_that_moved_a_little_is_not_news() {
        let a = Usage { used_bytes: 100 << 20, fleet_sent_bytes: 10 << 20, ..Default::default() };
        let mut b = a.clone();
        b.used_bytes += 1 << 20;
        b.fleet_sent_bytes += 1 << 20;
        assert!(a.close_to(&b));
        b.used_bytes += 20 << 20;
        assert!(!a.close_to(&b));
        let c = Usage { state: State::DnsLimited, ..a.clone() };
        assert!(!a.close_to(&c), "a new state always is");
    }

    #[tokio::test]
    async fn a_connection_with_another_node_counts_both_ways() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let limits = Arc::new(Limits::default());
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut counted = FleetIo::new(a, Some(limits.clone()));
        let mut plain = FleetIo::new(b, None);
        counted.write_all(&[0u8; 3000]).await.unwrap();
        let mut got = vec![0u8; 3000];
        plain.read_exact(&mut got).await.unwrap();
        plain.write_all(&[0u8; 500]).await.unwrap();
        let mut back = vec![0u8; 500];
        counted.read_exact(&mut back).await.unwrap();
        let usage = limits.usage();
        assert_eq!((usage.used_bytes, usage.fleet_sent_bytes, usage.fleet_received_bytes), (3500, 3000, 500));
    }

    #[test]
    fn notices() {
        let page = notice(Some("limit.cdn.example.net"), "abc");
        assert_eq!((page.status().as_u16(), page.headers()["cache-control"].to_str().unwrap()), (509, "no-store"));
        assert!(asset("page.css").is_some() && asset("mark.svg").is_some() && asset("../state.json").is_none());
        let bare = bare_notice();
        assert_eq!(bare.status().as_u16(), 509);
        assert_eq!(hyper::body::Body::size_hint(bare.body()).exact(), Some(0));
    }

    #[test]
    fn linear_offload_and_dns_silence() {
        let limits = Limits::default();
        let cfg = node(json!({
            "name": "sgp",
            "traffic_dns_gb": 400,
            "traffic_limit_gb": 700,
            "dns_offload_mode": "linear",
            "dns_silent_on_limit": true
        }));
        limits.configure("sgp", Some(&cfg));
        assert_eq!((limits.state(), limits.offload_pct(), limits.dns_silent()), (State::Ok, 0, false));
        limits.add(399 * 1_000_000_000);
        assert_eq!((limits.state(), limits.offload_pct(), limits.dns_silent()), (State::Ok, 0, false));
        // 400 GB: enters Tier 2, silent on port 53, 0% offload at exact boundary
        limits.add(1 * 1_000_000_000);
        assert_eq!((limits.state(), limits.offload_pct(), limits.dns_silent()), (State::DnsLimited, 0, true));
        // 550 GB: halfway between 400 and 700 -> 50% offload
        limits.add(150 * 1_000_000_000);
        assert_eq!((limits.state(), limits.offload_pct(), limits.dns_silent()), (State::DnsLimited, 50, true));
        // 700 GB: Tier 3 -> 100% offload, silent on port 53
        limits.add(150 * 1_000_000_000);
        assert_eq!((limits.state(), limits.offload_pct(), limits.dns_silent()), (State::Limited, 100, true));
        // linear mode without traffic_limit_gb is rejected
        let bad: EdgeNode = serde_json::from_value(json!({
            "name": "bad",
            "ipv4": "203.0.113.1",
            "traffic_dns_gb": 400,
            "dns_offload_mode": "linear"
        }))
        .unwrap();
        assert!(bad.clone().validate(&[]).is_err());
    }
}
