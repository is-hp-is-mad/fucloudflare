//! Masterless peer-to-peer state synchronization and node role coordination.
//!
//! - `NodeRole::Peer`: full read/write control plane, bidirectional anti-entropy
//!   gossip (`GET/POST /client/v4/replication/sync`) + debounced push-notify.
//! - `NodeRole::Accelerate`: pull-only in-memory runtime state, zero local
//!   persistent control-plane files, rejects writes (`409 Conflict`), suppresses
//!   public authoritative NS participation, and pushes telemetry back to peers.

pub mod acme_lease;
pub mod clock;
mod cursors;
pub mod wire;
pub mod storage;

pub use acme_lease::AcmeLease;
pub use clock::{resolve_sync_node_id, unix_ms, HlcClock, SyncMeta};

use crate::auth::Accounts;
use crate::edge::Edge;
use crate::fleet::Fleet;
use crate::node::NodeInfo;
use crate::release::Updater;
use crate::store::Store;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

/// Node role on the fleet (`--role <peer|accelerate>`, `FUCF_ROLE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    #[default]
    Peer,
    Accelerate,
}

impl NodeRole {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeRole::Peer => "peer",
            NodeRole::Accelerate => "accelerate",
        }
    }

    pub fn is_accelerate(self) -> bool {
        self == NodeRole::Accelerate
    }
}

/// Incremental (or full resync) state delta for a single replicated domain
/// (`"config"`, `"accounts"`, and extensible `"kv"` / `"d1"` in M2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainDelta {
    pub domain: String,
    pub epoch: String,
    pub from_rev: u64,
    pub to_rev: u64,
    #[serde(default)]
    pub full_resync: bool,
    pub payload: Value,
}

/// Extensible replication provider implemented by `Store`, `Accounts`, and
/// future M2/M3 storage domains (`KV`, `D1`, etc.).
pub trait SyncProvider: Send + Sync + 'static {
    fn domain(&self) -> &'static str;
    fn current_rev(&self) -> u64;
    fn epoch(&self) -> String;
    fn export_since(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String>;
    fn merge_delta(&self, delta: &DomainDelta, clock: &HlcClock) -> Result<bool, String>;
    /// What a push to a peer sends. A provider may leave out, past a full
    /// resync, what other nodes wrote ([`written_by`]): they push it
    /// themselves, and a peer's pulls, which stay whole, bring whatever a
    /// push missed. By default, everything.
    fn export_own_since(&self, since_rev: u64, peer_epoch: Option<&str>, _me: &str) -> Result<DomainDelta, String> {
        self.export_since(since_rev, peer_epoch)
    }
    /// Everything, for a backup (crate::backup): what a full resync hands a
    /// peer, less whatever only a live node may hold.
    fn export_for_backup(&self) -> Result<DomainDelta, String> {
        self.export_since(0, None)
    }
    /// Handed out only to a peer that asks for the domain by name, and never
    /// pushed: a build that does not know it is not sent it over and over.
    fn passive(&self) -> bool {
        false
    }
}

/// Whether a push of `own`'s changes carries the item stamped `m`: what
/// `own` wrote, what carries no writer, and everything when there is no
/// `own`. A node pushes its own writes only, rather than every change it
/// took from the others too: with n nodes each change crossed the wire
/// about n times as often as it needs to (pulls, unchanged, still carry
/// everything, so what a writer could not push still gets everywhere).
pub fn written_by(m: &SyncMeta, own: Option<&str>) -> bool {
    own.is_none_or(|me| m.node.is_empty() || m.node == me)
}

/// A delta's payload with nothing in it: every list and map empty, at any
/// depth (the config's tombstones are a map of maps), and nothing set.
fn nothing_in(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.values().all(nothing_in),
        _ => false,
    }
}

#[cfg(test)]
pub fn nothing_in_for_test(v: &Value) -> bool {
    nothing_in(v)
}

/// Traffic figures (the zones' counters, web analytics) and security events
/// are not told the other nodes with every report: they wait here until
/// there are enough of them, or until they have waited long enough. A busy
/// node (an attack, a rush of visitors) tells them within seconds; a quiet
/// one now and then, in one go.
#[derive(Default)]
struct Held {
    stats_since: Option<std::time::Instant>,
    events_since: Option<std::time::Instant>,
}

/// Minute buckets (across zones, with zone days of web analytics) that make
/// the traffic figures go at once, and the longest they wait otherwise.
const HOLD_STATS: usize = 300;
const HOLD_STATS_FOR: Duration = Duration::from_secs(10 * 60);
/// Security events that go at once, and the longest they wait otherwise
/// (alerts and the automatic firewall, on the leader, read them).
const HOLD_EVENTS: usize = 50;
const HOLD_EVENTS_FOR: Duration = Duration::from_secs(2 * 60);

impl Held {
    /// Whether the traffic figures, and the security events (which wait
    /// `events_for` at most), go with this report.
    fn due(&mut self, now: std::time::Instant, stats: usize, events: usize, events_for: Duration, force: bool) -> (bool, bool) {
        fn one(since: &mut Option<std::time::Instant>, now: std::time::Instant, waiting: usize, enough: usize, longest: Duration, force: bool) -> bool {
            if waiting == 0 {
                *since = None;
                return false;
            }
            let from = *since.get_or_insert(now);
            let due = force || waiting >= enough || now.duration_since(from) >= longest;
            if due {
                *since = None;
            }
            due
        }
        (
            one(&mut self.stats_since, now, stats, HOLD_STATS, HOLD_STATS_FOR, force),
            one(&mut self.events_since, now, events, HOLD_EVENTS, events_for, force),
        )
    }
}

/// How long security events may wait while the automatic firewall of a zone
/// counts the attacks of the last `window` seconds (the shortest of any
/// zone; none: no zone has it on): the leader must have them well within
/// that time, or it would never count what the other nodes saw.
fn events_wait(window: Option<u32>) -> Duration {
    window.map_or(HOLD_EVENTS_FOR, |w| HOLD_EVENTS_FOR.min(Duration::from_secs(u64::from(w.max(60)) / 4)))
}

/// How long a pull or a push that carries a domain whole may take: such a
/// delta can be large, and one cut off is only asked for (or sent) whole again.
const WHOLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Normalize a peer specification (bare hostname -> `https://<host>`, or full `http(s)://host:port`).
pub fn peer_target(spec: &str) -> anyhow::Result<crate::edge::upstream::Target> {
    let spec = spec.trim();
    let url = if spec.contains("://") { spec.to_string() } else { format!("https://{spec}") };
    let mut target = crate::edge::upstream::Target::from_url(&url).map_err(|e| anyhow::anyhow!("invalid peer '{spec}': {e}"))?;
    // over HTTPS, HTTP/2 where the peer takes it: every call to a peer shares one
    // connection, with its headers compressed (HTTP/1.1 sent them whole each time)
    target.h2_offer = true;
    Ok(target)
}

#[derive(Default)]
struct PeerCursor {
    remote_config_epoch: String,
    remote_config_rev: u64,
    remote_accounts_epoch: String,
    remote_accounts_rev: u64,
    remote_domain_cursors: HashMap<String, (String, u64)>,
    last_pushed_config_rev: u64,
    last_pushed_accounts_rev: u64,
    last_pushed_domain_revs: HashMap<String, u64>,
    /// Per domain (`config`, `accounts`, the providers'): the local epoch
    /// and revision once what was pulled was merged, and the local epoch
    /// of what was pushed; what the cursors on disk are checked against
    /// (see crate::sync::cursors).
    pulled_into: HashMap<String, (String, u64)>,
    pushed_epoch: HashMap<String, String>,
    /// The peer's node name, as its last answer gave it.
    peer_node: String,
    failing: bool,
    /// Pushes that failed in a row, and until when the next one waits (see
    /// [`push_pause`]); a pull that gets through ends the wait.
    push_failures: u32,
    push_after: Option<std::time::Instant>,
    /// Since when this peer's configuration has stood apart from this
    /// node's with nothing new to pull, and when it was last pulled whole
    /// for that (see [`pull_whole_again`]).
    apart_since: Option<std::time::Instant>,
    pulled_whole_at: Option<std::time::Instant>,
}

/// How long a peer's configuration stands apart from this node's, with
/// nothing new to pull, before it is pulled whole again, and how long
/// after one such pull the next may be.
const APART_FOR: Duration = Duration::from_secs(10 * 60);
const WHOLE_AGAIN_AFTER: Duration = Duration::from_secs(6 * 3600);

/// Whether to pull a peer's configuration whole again: the cursors say
/// there is nothing new, yet the two stand apart (two copies of one item
/// stamped alike that differ are sent again only in a whole pull, and
/// settled there; see crate::store). `apart` is this pull's word.
fn pull_whole_again(apart_since: &mut Option<std::time::Instant>, pulled_whole_at: &mut Option<std::time::Instant>, apart: bool, now: std::time::Instant) -> bool {
    if !apart {
        *apart_since = None;
        return false;
    }
    let since = *apart_since.get_or_insert(now);
    if now.duration_since(since) < APART_FOR || pulled_whole_at.is_some_and(|at| now.duration_since(at) < WHOLE_AGAIN_AFTER) {
        return false;
    }
    (*apart_since, *pulled_whole_at) = (None, Some(now));
    true
}

/// How long pushes to a peer wait after `failures` failed in a row: 3 s,
/// doubling up to a minute. A peer that does not answer is not handed the
/// same delta (exported, written and sent anew each time) every few seconds.
fn push_pause(failures: u32) -> Duration {
    PULL_EVERY.saturating_mul(1 << failures.saturating_sub(1).min(5)).min(Duration::from_secs(60))
}

/// How often a peer is pulled from while it has news, and at most how long
/// the pulls are spaced out to while it has none (a change is pushed by the
/// peer that makes it as it is made; the pull only makes sure of it).
const PULL_EVERY: Duration = Duration::from_secs(3);
const PULL_IDLE_MAX: Duration = Duration::from_secs(15);
/// The longest pause between pulls from a full node that pushes to this one
/// lately (crate::fleet::Fleet::pushes_here): what it writes comes by its
/// pushes at once, and so do its reports; the pull is there for what a push
/// missed. The coordinator of rolling updates is pulled from as before (its
/// plan comes with the pull), and a peer with commands for this node says so
/// in its answer to a push, which brings the pull forward.
/// Below the 30 s within which a node counts as in sync (crate::fleet::SYNC_LAG),
/// with room for a slow pull.
const PULL_IDLE_PUSHED: Duration = Duration::from_secs(24);

/// How long an accelerate node asks the node it pulls from to hold a pull that
/// would bring nothing, until something changes there (it gets no pushes):
/// the pull is given this much longer to answer.
const PULL_HOLD_SECS: u64 = 20;

/// The pause before the next pull: back to [`PULL_EVERY`] after a pull that
/// brought news, else a little longer each time, up to `max`.
fn next_pull_pause(pause: Duration, busy: bool, max: Duration) -> Duration {
    if busy {
        PULL_EVERY
    } else {
        (pause + PULL_EVERY).min(max)
    }
}

/// How long a report goes without the node's status at most: it is sent when
/// what it says changed, apart from the figures that change all the time
/// ([`STATUS_VOLATILE`]), and at least this often for those.
const STATUS_EVERY: Duration = Duration::from_secs(55);

/// The parts of a node's status that move with every report (load, memory,
/// counters): a change of them alone does not send the status again before
/// [`STATUS_EVERY`].
const STATUS_VOLATILE: [&str; 8] = ["uptime_seconds", "load", "memory_bytes", "host_memory_available_bytes", "cache", "cache_reserve", "usage", "ddos"];

/// A node's status less what changes all the time (see [`STATUS_VOLATILE`]).
fn steady_status(status: &Value) -> Value {
    let mut steady = status.clone();
    if let Some(map) = steady.as_object_mut() {
        for key in STATUS_VOLATILE {
            map.remove(key);
        }
    }
    steady
}

/// The answer to a pull (`GET /replication/sync`), read as it comes: the
/// deltas straight into their own type, the providers' domains each on
/// its own (one this build cannot read is passed over, the others are still
/// taken). Whatever else a peer sends is ignored.
#[derive(Default, Deserialize)]
#[serde(default)]
struct PullReply<'a> {
    node: Option<String>,
    role: Option<String>,
    version: Option<String>,
    build: Option<String>,
    hlc: Option<WireHlc>,
    config: Option<DomainDelta>,
    accounts: Option<DomainDelta>,
    #[serde(borrow)]
    domains: Option<Vec<&'a RawValue>>,
    release: Value,
    commands: Option<Vec<Value>>,
    /// The peer held the pull until it had news or its time was up (see
    /// [`PULL_HOLD_SECS`]); a build before never says so.
    waited: bool,
}

#[derive(Deserialize)]
struct Envelope<T> {
    #[serde(default = "Option::default")]
    result: Option<T>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct WireHlc {
    ms: u64,
    seq: u64,
}

/// What a push (`POST /replication/sync`) sends, written as it is sent
/// (the deltas are not copied into a `Value` first); the fields a push
/// does not carry are left out, as before.
#[derive(Serialize)]
struct PushBody<'a> {
    node: String,
    role: &'a str,
    version: String,
    build: &'a str,
    hlc: WireHlc,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<&'a DomainDelta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accounts: Option<&'a DomainDelta>,
    #[serde(skip_serializing_if = "<[DomainDelta]>::is_empty")]
    domains: &'a [DomainDelta],
    #[serde(skip_serializing_if = "Option::is_none")]
    telemetry: Option<&'a crate::reports::Report>,
    /// The accelerate nodes in touch with this one, sent with its reports (crate::fleet::Vouch).
    #[serde(skip_serializing_if = "<[crate::fleet::Vouch]>::is_empty")]
    vouched: &'a [crate::fleet::Vouch],
    /// Reports accelerate nodes sent this one itself, passed on once (crate::reports::Reports::relays).
    #[serde(skip_serializing_if = "<[crate::reports::Report]>::is_empty")]
    relayed: &'a [crate::reports::Report],
}

/// A report of this node's that reached no peer: its traffic and security
/// events, sent again with the next one (in their own types, and no more of
/// them than the outboxes they came from keep).
struct Unsent {
    stats: HashMap<String, crate::edge::stats::Series>,
    events: Vec<crate::edge::waf::Event>,
}

/// How long a write waits for a second copy, and what happens if none
/// comes (`--write-copies`, `--write-wait-ms`, `--write-strict`).
///
/// A write a node makes (the configuration, the accounts, a Workers KV key,
/// a D1 statement on its primary) is pushed to the peers at once, and the
/// answer to the write waits until `peers` of them took it (each saves what
/// it takes before it answers a push). So once a write is answered, losing
/// the node for good loses nothing: another node holds it, and hands it on
/// to the rest as any change. If no peer takes it within `wait`, the write
/// stays here and is pushed as usual once a peer answers; `strict` then
/// answers the write with an error rather than as made, so that whoever
/// made it knows only this node has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Durability {
    /// Peers that must hold a write before it is answered (0: none, the
    /// old way).
    pub peers: usize,
    pub wait: Duration,
    pub strict: bool,
}

impl Default for Durability {
    fn default() -> Self {
        Durability { peers: 1, wait: Duration::from_secs(5), strict: false }
    }
}

/// What the writes that waited for a second copy came to (for `/system`).
#[derive(Default)]
pub struct DurableCounts {
    /// Held by enough peers in time.
    pub held: std::sync::atomic::AtomicU64,
    /// Not held by another node in time (pushed later).
    pub short: std::sync::atomic::AtomicU64,
    /// The longest a write waited, in milliseconds.
    pub max_wait_ms: std::sync::atomic::AtomicU64,
}

/// The local revisions a write must reach the peers with: the
/// configuration, the accounts, and the Workers storage (`kv`, `d1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DurableRevs {
    pub config: u64,
    pub accounts: u64,
    pub domains: Vec<(String, u64)>,
}

/// The domains whose writes are waited for (reports and other passive or
/// telemetry domains are not: they change all the time, and are counters).
pub fn durable_domain(domain: &str) -> bool {
    matches!(domain, "kv" | "d1")
}

/// How many peers already hold `want`, by what was last pushed to each.
fn holding(cursors: &[PeerCursor], want: &DurableRevs) -> usize {
    cursors
        .iter()
        .filter(|c| {
            c.last_pushed_config_rev >= want.config
                && c.last_pushed_accounts_rev >= want.accounts
                && want.domains.iter().all(|(d, rev)| c.last_pushed_domain_revs.get(d).copied().unwrap_or(0) >= *rev)
        })
        .count()
}

/// Coordinates periodic anti-entropy pull/push sync, immediate push-notify on
/// mutations, telemetry reporting, and rolling-update directive following.
pub struct PeerSync {
    pub role: NodeRole,
    pub peers: Vec<crate::edge::upstream::Target>,
    pub edge: Arc<Edge>,
    pub store: Arc<Store>,
    pub accounts: Arc<Accounts>,
    pub fleet: Arc<Fleet>,
    pub clock: Arc<HlcClock>,
    /// What this node presents to its peers: the fleet's token, or an
    /// accelerate node's credential (crate::fleetkey).
    pub token: String,
    pub edge_ips: Vec<IpAddr>,
    pub node_name: Option<String>,
    pub updater: Arc<Updater>,
    pub info: Arc<NodeInfo>,
    pub polled: Arc<AtomicBool>,
    /// Where this node's reports are kept for the peers (not on accelerate nodes).
    pub reports: std::sync::OnceLock<Arc<crate::reports::Reports>>,
    /// The roll-outs (crate::release): a full node passes the coordinator's
    /// plan on to the nodes that poll it.
    pub releases: std::sync::OnceLock<Arc<crate::release::Releases>>,
    /// Extra extensible domain providers (M2 KV / D1).
    pub providers: std::sync::RwLock<Vec<Arc<dyn SyncProvider>>>,
    cursors: Mutex<Vec<PeerCursor>>,
    /// One push at a time to each peer: two that overlap would send the same
    /// delta twice and could set the cursor back; a slow peer holds up only
    /// its own pushes.
    pushing: Vec<Mutex<()>>,
    /// Whether each peer takes pushes compressed (said by its last sync
    /// answer, see [`wire`]).
    zstd_push: Vec<AtomicBool>,
    /// Wakes the push to one peer (see `run`).
    push_to: Vec<Notify>,
    /// Brings the next pull from one peer forward (it said it has commands
    /// for this node, see `push_peer_now`).
    pull_wake: Vec<Notify>,
    /// One release taken at a time, whichever peer tells of it.
    releasing: Mutex<()>,
    push_notify: Arc<Notify>,
    boot_id: String,
    report_seq: std::sync::atomic::AtomicU64,
    pending_telemetry: Mutex<Option<Unsent>>,
    /// Since when traffic figures and security events have waited to be told
    /// (see [`Held`]).
    held: std::sync::Mutex<Held>,
    /// The next report takes all that is held (see [`PeerSync::tell_held_now`]).
    tell_all: AtomicBool,
    /// Where the cursors are kept (see crate::sync::cursors); none on an
    /// accelerate node, which keeps nothing and so pulls everything anew.
    cursor_file: std::sync::OnceLock<PathBuf>,
    cursors_dirty: AtomicBool,
    last_told_usage: Mutex<Option<crate::limits::Usage>>,
    last_report_at: Mutex<std::time::Instant>,
    /// The status last told the peers with a report, less its volatile parts,
    /// and when (see [`STATUS_EVERY`]).
    last_status: Mutex<Option<(Value, std::time::Instant)>>,
    /// How writes wait for a second copy (see [`Durability`]).
    durability: std::sync::RwLock<Durability>,
    pub durable_counts: DurableCounts,
}

impl PeerSync {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        role: NodeRole,
        peers: Vec<crate::edge::upstream::Target>,
        edge: Arc<Edge>,
        store: Arc<Store>,
        accounts: Arc<Accounts>,
        fleet: Arc<Fleet>,
        clock: Arc<HlcClock>,
        token: String,
        edge_ips: Vec<IpAddr>,
        node_name: Option<String>,
        updater: Arc<Updater>,
        info: Arc<NodeInfo>,
        polled: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let n = peers.len();
        Arc::new(PeerSync {
            role,
            peers,
            edge,
            store,
            accounts,
            fleet,
            clock,
            token,
            edge_ips,
            node_name,
            updater,
            info,
            polled,
            reports: Default::default(),
            releases: Default::default(),
            providers: std::sync::RwLock::new(Vec::new()),
            cursors: Mutex::new((0..n).map(|_| PeerCursor::default()).collect()),
            pushing: (0..n).map(|_| Mutex::new(())).collect(),
            zstd_push: (0..n).map(|_| AtomicBool::new(false)).collect(),
            push_to: (0..n).map(|_| Notify::new()).collect(),
            pull_wake: (0..n).map(|_| Notify::new()).collect(),
            releasing: Mutex::new(()),
            push_notify: Arc::new(Notify::new()),
            boot_id: uuid::Uuid::new_v4().simple().to_string(),
            report_seq: std::sync::atomic::AtomicU64::new(0),
            pending_telemetry: Mutex::new(None),
            held: Default::default(),
            tell_all: AtomicBool::new(false),
            cursor_file: Default::default(),
            cursors_dirty: AtomicBool::new(false),
            last_told_usage: Mutex::new(None),
            last_report_at: Mutex::new(std::time::Instant::now() - Duration::from_secs(60)),
            last_status: Mutex::new(None),
            durability: std::sync::RwLock::new(Durability::default()),
            durable_counts: DurableCounts::default(),
        })
    }

    pub fn register_provider(&self, provider: Arc<dyn SyncProvider>) {
        self.providers.write().unwrap().push(provider);
    }

    /// Keep the cursors in `path` (see crate::sync::cursors): those found
    /// there are taken up by [`PeerSync::run`], where they still hold.
    pub fn keep_cursors_in(&self, path: PathBuf) {
        let _ = self.cursor_file.set(path);
    }

    /// A peer as the cursors on disk know it.
    fn peer_key(target: &crate::edge::upstream::Target) -> String {
        format!("{}:{}", target.host, target.port)
    }

    /// Where a local domain stands (its epoch and revision).
    fn local_state(&self, domain: &str) -> Option<(String, u64)> {
        match domain {
            "config" => Some((self.store.epoch(), self.store.current_rev())),
            "accounts" => Some((self.accounts.epoch(), self.accounts.current_rev())),
            _ => self.providers.read().unwrap().iter().find(|p| p.domain() == domain).map(|p| (p.epoch(), p.current_rev())),
        }
    }

    /// Take up the cursors kept on disk, those that still hold.
    async fn load_cursors(&self) {
        let Some(path) = self.cursor_file.get().cloned() else { return };
        let mut saved = tokio::task::spawn_blocking(move || cursors::load(&path)).await.unwrap_or_default();
        let mut list = self.cursors.lock().await;
        let mut taken = 0;
        for (idx, target) in self.peers.iter().enumerate() {
            let Some(state) = saved.peers.remove(&Self::peer_key(target)) else { continue };
            let state = cursors::still_valid(state, |d| self.local_state(d));
            let c = &mut list[idx];
            for (domain, p) in state.pulled {
                match domain.as_str() {
                    "config" => (c.remote_config_epoch, c.remote_config_rev) = (p.epoch, p.rev),
                    "accounts" => (c.remote_accounts_epoch, c.remote_accounts_rev) = (p.epoch, p.rev),
                    _ => {
                        c.remote_domain_cursors.insert(domain.clone(), (p.epoch, p.rev));
                    }
                }
                c.pulled_into.insert(domain, (p.local_epoch, p.local_rev));
                taken += 1;
            }
            for (domain, p) in state.pushed {
                match domain.as_str() {
                    "config" => c.last_pushed_config_rev = p.rev,
                    "accounts" => c.last_pushed_accounts_rev = p.rev,
                    _ => {
                        c.last_pushed_domain_revs.insert(domain.clone(), p.rev);
                    }
                }
                c.pushed_epoch.insert(domain, p.local_epoch);
                taken += 1;
            }
        }
        if taken > 0 {
            tracing::info!("sync: taking up from {taken} cursors kept before the restart");
        }
    }

    /// The cursors as they are kept on disk.
    async fn cursors_to_keep(&self) -> cursors::Saved {
        let list = self.cursors.lock().await;
        let mut saved = cursors::Saved { schema: cursors::SCHEMA, ..Default::default() };
        for (target, c) in self.peers.iter().zip(list.iter()) {
            let mut state = cursors::PeerState::default();
            let remote = [("config", &c.remote_config_epoch, c.remote_config_rev), ("accounts", &c.remote_accounts_epoch, c.remote_accounts_rev)];
            let domains = c.remote_domain_cursors.iter().map(|(d, (e, r))| (d.as_str(), e, *r));
            for (domain, epoch, rev) in remote.into_iter().chain(domains) {
                let Some((local_epoch, local_rev)) = c.pulled_into.get(domain).cloned() else { continue };
                if !epoch.is_empty() {
                    state.pulled.insert(domain.to_string(), cursors::Pulled { epoch: epoch.clone(), rev, local_epoch, local_rev });
                }
            }
            let pushed = [("config", c.last_pushed_config_rev), ("accounts", c.last_pushed_accounts_rev)];
            let domains = c.last_pushed_domain_revs.iter().map(|(d, r)| (d.as_str(), *r));
            for (domain, rev) in pushed.into_iter().chain(domains) {
                let Some(local_epoch) = c.pushed_epoch.get(domain).cloned() else { continue };
                if rev > 0 {
                    state.pushed.insert(domain.to_string(), cursors::Pushed { local_epoch, rev });
                }
            }
            if !state.pulled.is_empty() || !state.pushed.is_empty() {
                saved.peers.insert(Self::peer_key(target), state);
            }
        }
        saved
    }

    /// Write the cursors when they moved, at most every few seconds.
    async fn keep_cursors(self: Arc<Self>) {
        let Some(path) = self.cursor_file.get().cloned() else { return };
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if !self.cursors_dirty.swap(false, Ordering::Relaxed) {
                continue;
            }
            let saved = self.cursors_to_keep().await;
            let path = path.clone();
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || cursors::save(&path, &saved)).await {
                tracing::debug!("sync: cannot keep the cursors: {e}");
                self.cursors_dirty.store(true, Ordering::Relaxed);
            }
        }
    }

    pub fn node(&self) -> String {
        crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.as_deref())
    }

    pub fn wake_push(&self) {
        self.push_notify.notify_one();
    }

    pub fn set_durability(&self, d: Durability) {
        *self.durability.write().unwrap() = d;
    }

    pub fn durability(&self) -> Durability {
        *self.durability.read().unwrap()
    }

    /// Whether writes on this node wait for other copies at all.
    pub fn waits_for_copies(&self) -> bool {
        self.durability().peers > 0 && !self.peers.is_empty() && !self.role.is_accelerate()
    }

    /// Where this node's writes stand now (see [`DurableRevs`]).
    pub fn durable_revs(&self) -> DurableRevs {
        let domains = self
            .providers
            .read()
            .unwrap()
            .iter()
            .filter(|p| !p.passive() && durable_domain(p.domain()))
            .map(|p| (p.domain().to_string(), p.current_rev()))
            .collect();
        DurableRevs { config: self.store.current_rev(), accounts: self.accounts.current_rev(), domains }
    }

    /// Wait until enough peers hold every write this node has made so far
    /// (see [`Durability`]): `Ok(n)` with the peers that do, `Err(n)` when
    /// fewer than asked for took them in time. Answers at once when the
    /// peers already have them (a read, or a write pushed meanwhile).
    pub async fn replicated(&self) -> Result<usize, usize> {
        let d = self.durability();
        if !self.waits_for_copies() {
            return Ok(0);
        }
        let want = d.peers.min(self.peers.len());
        let target = self.durable_revs();
        let started = std::time::Instant::now();
        let (mut kicked, mut last_kick) = (false, started);
        loop {
            let (have, answering) = {
                let cursors = self.cursors.lock().await;
                (holding(&cursors, &target), cursors.iter().filter(|c| c.push_failures == 0).count())
            };
            if have >= want {
                if kicked {
                    self.durable_counts.held.fetch_add(1, Ordering::Relaxed);
                    self.durable_counts.max_wait_ms.fetch_max(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                return Ok(have);
            }
            if !kicked || last_kick.elapsed() >= Duration::from_millis(250) {
                // straight to every peer, without the pause that gathers a
                // burst (again now and then: a push under way may have
                // taken what was there before this write)
                self.push_to.iter().for_each(Notify::notify_one);
                (kicked, last_kick) = (true, std::time::Instant::now());
            }
            let waited = started.elapsed();
            // no peer answers at all (this node is cut off, or every other is
            // down): waiting would only slow every write down, unless asked to
            let cut_off = answering == 0 && !d.strict;
            if waited >= d.wait || cut_off {
                self.durable_counts.short.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    "a write is held by {have} other node(s) after {} ms, not {want}: it stays here and is pushed once a peer answers",
                    waited.as_millis()
                );
                return Err(have);
            }
            tokio::time::sleep((d.wait - waited).min(Duration::from_millis(10))).await;
        }
    }

    /// Wait until every full node that answers has taken the configuration as
    /// it is here now (each says so when it is pushed to it), at most
    /// `within`: the nodes that have not. One that does not answer is not
    /// waited for longer than `gone`.
    pub async fn taken_by_all(&self, within: Duration, gone: Duration) -> Vec<String> {
        if self.peers.is_empty() || self.role.is_accelerate() {
            return Vec::new();
        }
        let want = self.store.current_rev();
        let started = std::time::Instant::now();
        let mut kicked: Option<std::time::Instant> = None;
        // (one that did not answer earlier may be back: asked at once, not after its pause)
        self.cursors.lock().await.iter_mut().for_each(|c| c.push_after = None);
        loop {
            let behind: Vec<(String, bool)> = {
                let cursors = self.cursors.lock().await;
                let name = |i: usize, c: &PeerCursor| if c.peer_node.is_empty() { format!("peer {}", i + 1) } else { c.peer_node.clone() };
                cursors.iter().enumerate().filter(|(_, c)| c.last_pushed_config_rev < want).map(|(i, c)| (name(i, c), c.push_failures == 0)).collect()
            };
            let waited = started.elapsed();
            if behind.is_empty() || waited >= within || waited >= gone && behind.iter().all(|(_, answers)| !answers) {
                return behind.into_iter().map(|(name, _)| name).collect();
            }
            if kicked.is_none_or(|at| at.elapsed() >= Duration::from_millis(250)) {
                self.push_to.iter().for_each(Notify::notify_one);
                kicked = Some(std::time::Instant::now());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The names of the nodes this one pushes to, those that said theirs.
    pub async fn peer_nodes(&self) -> Vec<String> {
        self.cursors.lock().await.iter().map(|c| c.peer_node.clone()).filter(|n| !n.is_empty()).collect()
    }

    /// For `/system`: how writes wait for copies here, and how that went.
    pub fn durability_view(&self) -> Value {
        let d = self.durability();
        let c = &self.durable_counts;
        serde_json::json!({
            "copies": if self.waits_for_copies() { d.peers + 1 } else { 1 },
            "wait_ms": d.wait.as_millis() as u64,
            "strict": d.strict,
            "held": c.held.load(Ordering::Relaxed),
            "short": c.short.load(Ordering::Relaxed),
            "max_wait_ms": c.max_wait_ms.load(Ordering::Relaxed),
        })
    }

    /// Push pending local deltas to all peers immediately, bounded by `timeout`
    /// (used for auth-critical mutations and ACME lease claims).
    pub async fn push_now_bounded(&self, timeout: Duration) {
        if self.peers.is_empty() || self.role.is_accelerate() {
            return;
        }
        // (to every peer, those that failed lately included: it is bounded, and must not wait)
        let _ = tokio::time::timeout(timeout, self.push_all(false)).await;
    }

    async fn exchange(
        &self,
        target: &crate::edge::upstream::Target,
        method: hyper::Method,
        path: &str,
        body: Option<Vec<u8>>,
        limit: Duration,
    ) -> Result<bytes::Bytes, String> {
        self.exchange_ext(target, method, path, body, false, limit).await.map(|(bytes, _)| bytes)
    }

    /// A call to a peer: its answer as it was sent (decompressed, see
    /// [`wire`]), and whether the peer takes compressed pushes. With
    /// `pack`, the body goes compressed (only to a peer that said it takes
    /// that).
    async fn exchange_ext(
        &self,
        target: &crate::edge::upstream::Target,
        method: hyper::Method,
        path: &str,
        body: Option<Vec<u8>>,
        pack: bool,
        limit: Duration,
    ) -> Result<(bytes::Bytes, bool), String> {
        use http_body_util::BodyExt;
        let kind = crate::limits::FleetKind::of(path);
        let (body, packed) = match body.as_deref().filter(|_| pack).and_then(|b| wire::pack(b, wire::JSON_LEVEL)) {
            Some(small) => (Some(small), true),
            None => (body, false),
        };
        let exchange = |method: hyper::Method, body: Option<Vec<u8>>| async move {
            let mut req = hyper::Request::builder()
                .method(method)
                .uri(format!("/client/v4{path}"))
                .header("authorization", format!("Bearer {}", self.token))
                .header("x-fucf-node-role", self.role.as_str())
                .header("accept-encoding", wire::ZSTD);
            // a node spoken to by its address answers sync itself (see crate::edge::SYNC_DIRECT);
            // one found by a name is whichever node that resolves to, and passes sync on to the panel's node
            if target.host.parse::<IpAddr>().is_ok() {
                req = req.header(crate::edge::SYNC_DIRECT, crate::fleetkey::direct_seal(&self.token));
            }
            if body.is_some() {
                req = req.header("content-type", "application/json");
            }
            if packed {
                req = req.header("content-encoding", wire::ZSTD);
            }
            let sent = body.as_ref().map_or(0, Vec::len) as u64;
            let req = req.body(crate::edge::full(body.unwrap_or_default())).map_err(|e| Failed::Other(e.to_string()))?;
            let resp = self.edge.upstream.send(target, req).await.map_err(|e| match e {
                crate::edge::upstream::UpstreamError::Down(_) | crate::edge::upstream::UpstreamError::Lost(_) | crate::edge::upstream::UpstreamError::Other(_) => Failed::Connection(format!("{e:?}")),
                _ => Failed::Other(format!("{e:?}")),
            })?;
            let status = resp.status();
            let (parts, incoming) = resp.into_parts();
            let bytes = incoming.collect().await.map_err(|e| Failed::Other(e.to_string()))?.to_bytes();
            if let Some(kind) = kind {
                self.edge.limits.add_fleet_kind(kind, sent + bytes.len() as u64);
            }
            if !status.is_success() {
                return Err(Failed::Other(format!("peer answered {status}")));
            }
            let takes_zstd = parts.headers.contains_key(wire::TAKES_ZSTD);
            let bytes = match wire::is_packed(&parts.headers) {
                true => bytes::Bytes::from(wire::unpack(&bytes, wire::MAX_UNPACKED).map_err(Failed::Other)?),
                false => bytes,
            };
            Ok((bytes, takes_zstd))
        };
        let exchange = async {
            match exchange(method.clone(), body.clone()).await {
                // A connection kept from an earlier call may be closed by the peer just as
                // it is used again: a read asks once more, on a new connection.
                Err(Failed::Connection(_)) if method == hyper::Method::GET => exchange(method, body).await,
                res => res,
            }
        };
        match tokio::time::timeout(limit, exchange).await {
            Ok(res) => res.map_err(Failed::into_string),
            Err(_) => Err("timed out".into()),
        }
    }

    async fn call_peer(
        &self,
        target: &crate::edge::upstream::Target,
        method: hyper::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Value, String> {
        let bytes = self.exchange(target, method, path, body, Duration::from_secs(30)).await?;
        let mut reply: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        Ok(reply["result"].take())
    }

    /// Send this node's report now (for tests across real connections), its
    /// status last told `status_age` ago if given.
    #[cfg(test)]
    pub async fn report_now(&self, status_age: Option<Duration>) {
        *self.last_report_at.lock().await = std::time::Instant::now() - Duration::from_secs(61);
        if let (Some(age), Some((_, at))) = (status_age, self.last_status.lock().await.as_mut()) {
            *at = std::time::Instant::now() - age;
        }
        self.push_all(true).await;
    }

    /// The steady beat, `since` after the last report (for tests across real
    /// connections).
    #[cfg(test)]
    pub async fn beat_after(&self, since: Duration) {
        *self.last_report_at.lock().await = std::time::Instant::now() - since;
        self.push_all(true).await;
    }

    /// One pull from peer `idx`, and whether that peer takes pushes
    /// compressed (for tests across real connections).
    #[cfg(test)]
    pub async fn pull_once(&self, idx: usize) -> Result<bool, String> {
        self.pull_peer(idx).await?;
        Ok(self.zstd_push[idx].load(Ordering::Relaxed))
    }

    /// Call the API of the first peer that answers (in the order of
    /// `--peers`) with the fleet token or this node's accelerate credential:
    /// how an accelerate node, which keeps no configuration, changes the
    /// fleet's (see crate::detect::register; a credential adds and fills in
    /// only its own node's record).
    pub async fn call_peers(&self, method: hyper::Method, path: &str, body: Value) -> Result<Value, String> {
        let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let mut failures = Vec::new();
        for target in &self.peers {
            match self.call_peer(target, method.clone(), path, Some(bytes.clone())).await {
                Ok(v) => return Ok(v),
                Err(e) => failures.push(format!("{}: {e}", target.host)),
            }
        }
        Err(if failures.is_empty() { "no peers".into() } else { failures.join("; ") })
    }

    /// The addresses the peers see this node's requests come from
    /// (`GET /replication/whoami`), asked over IPv4 and over IPv6 apart:
    /// what a host behind NAT can learn of its public addresses. Each with
    /// the peer that said it; only an answer in the family of the
    /// connection counts. Stops once both families are known.
    pub async fn echo_addresses(&self) -> Vec<(IpAddr, String)> {
        let mut out: Vec<(IpAddr, String)> = Vec::new();
        for target in self.peers.iter().take(4) {
            let addrs: Vec<IpAddr> = match target.host.parse::<IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((target.host.as_str(), target.port))).await {
                    Ok(Ok(found)) => found.map(|a| a.ip()).collect(),
                    _ => Vec::new(),
                },
            };
            for v6 in [false, true] {
                if out.iter().any(|(ip, _)| ip.is_ipv6() == v6) {
                    continue;
                }
                let Some(addr) = addrs.iter().find(|a| a.is_ipv6() == v6) else { continue };
                let mut via = target.clone();
                (via.host, via.alternates) = (addr.to_string(), Vec::new());
                let Ok(bytes) = self.exchange(&via, hyper::Method::GET, "/replication/whoami", None, Duration::from_secs(5)).await else { continue };
                let seen = serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| v["result"]["ip"].as_str()?.parse::<IpAddr>().ok());
                if let Some(seen) = seen.map(|ip| ip.to_canonical()).filter(|ip| ip.is_ipv6() == v6) {
                    out.push((seen, target.host.clone()));
                }
            }
            if out.len() == 2 {
                break;
            }
        }
        out
    }

    /// Pull deltas from peer `idx`. Returns whether a new state was adopted,
    /// whether the peer had anything new at all (see [`PeerSync::pull_loop`]),
    /// and whether it held the pull until it had (see [`PULL_HOLD_SECS`]).
    async fn pull_peer(&self, idx: usize) -> Result<(bool, bool, bool), String> {
        let target = &self.peers[idx];
        let (since_cfg, ep_cfg, since_acc, ep_acc, domain_cursors) = {
            let cursors = self.cursors.lock().await;
            let c = &cursors[idx];
            (
                c.remote_config_rev,
                c.remote_config_epoch.clone(),
                c.remote_accounts_rev,
                c.remote_accounts_epoch.clone(),
                c.remote_domain_cursors.clone(),
            )
        };
        let node = self.node();
        let mut path = format!(
            "/replication/sync?since={}&epoch={}&since_accounts={}&epoch_accounts={}&node={}&role={}&version={}&build={}",
            since_cfg,
            utf8_percent_encode(&ep_cfg, NON_ALPHANUMERIC),
            since_acc,
            utf8_percent_encode(&ep_acc, NON_ALPHANUMERIC),
            utf8_percent_encode(&node, NON_ALPHANUMERIC),
            self.role.as_str(),
            utf8_percent_encode(&self.store.version(), NON_ALPHANUMERIC),
            utf8_percent_encode(env!("CARGO_PKG_VERSION"), NON_ALPHANUMERIC),
        );
        if self.updater.enabled() {
            let (trusted, submission, rejected) = self.updater.standing();
            path += &format!(
                "&exe={}&trusted={}&submission={}&rejected={}",
                self.updater.own(),
                u8::from(trusted),
                utf8_percent_encode(&submission, NON_ALPHANUMERIC),
                rejected.join(",")
            );
        }
        // an accelerate node gets no pushes: the peer holds a pull that would bring
        // nothing until something changes there (a build before answers at once)
        if self.role.is_accelerate() {
            path += &format!("&wait={PULL_HOLD_SECS}");
        }
        // which account of rolling updates this full node holds (crate::release::Releases::directive)
        if !self.role.is_accelerate() {
            if let Some(releases) = self.releases.get() {
                path += &format!("&progress={}", releases.progress().map_or(0, |(at, _)| at));
            }
        }
        // what is handed out only when asked for is asked for by name
        let mut domain_cursors = domain_cursors;
        for p in self.providers.read().unwrap().iter().filter(|p| p.passive()) {
            domain_cursors.entry(p.domain().to_string()).or_default();
        }
        if !domain_cursors.is_empty() || !self.providers.read().unwrap().is_empty() {
            let encoded = serde_json::to_string(&domain_cursors).unwrap_or_default();
            path += &format!("&domains={}", utf8_percent_encode(&encoded, NON_ALPHANUMERIC));
        }
        // which reports this node holds already: the peer leaves them out (crate::reports)
        if domain_cursors.contains_key("reports") {
            let held = serde_json::to_string(&self.fleet.reports_held()).unwrap_or_default();
            path += &format!("&have={}", utf8_percent_encode(&held, NON_ALPHANUMERIC));
        }

        // a domain pulled whole may take a while on a slow link: given the time it takes,
        // rather than cut off at 30 s and asked for whole again, over and over
        let whole = since_cfg == 0
            || (!self.role.is_accelerate() && since_acc == 0)
            || self.providers.read().unwrap().iter().filter(|p| !p.passive()).any(|p| !domain_cursors.contains_key(p.domain()));
        let mut wait = if whole { WHOLE_TIMEOUT } else { Duration::from_secs(30) };
        // a held pull takes up to PULL_HOLD_SECS before the answer even starts
        if self.role.is_accelerate() {
            wait += Duration::from_secs(PULL_HOLD_SECS);
        }
        let (bytes, takes_zstd) = self.exchange_ext(target, hyper::Method::GET, &path, None, false, wait).await?;
        self.zstd_push[idx].store(takes_zstd, Ordering::Relaxed);
        let reply: Envelope<PullReply<'_>> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let res = reply.result.unwrap_or_default();
        let waited = res.waited;
        self.polled.store(true, Ordering::Relaxed);

        if let Some(hlc) = res.hlc {
            self.clock.observe(hlc.ms, hlc.seq);
        }

        if let Some(peer_node) = res.node.as_deref().filter(|s| !s.is_empty()) {
            self.cursors.lock().await[idx].peer_node = peer_node.to_string();
            let peer_ver = res.version.as_deref().unwrap_or_default();
            let peer_build = res.build.as_deref().unwrap_or_default();
            // (the role first: it is never taken for a full node in between)
            if let Some(role_str) = res.role.as_deref() {
                self.fleet.set_role(peer_node, role_str);
            }
            self.fleet.seen(peer_node, peer_ver, peer_build);
        }

        // a fellow full node whose configuration is another than this one's
        let peer_apart = !self.role.is_accelerate()
            && res.role.as_deref() == Some("peer")
            && res.version.as_deref().is_some_and(|v| !v.is_empty() && v != self.store.version());

        let commands = res.commands.unwrap_or_default();
        // anything but the reports (handed out on request, never urgent) is news
        let mut busy = !commands.is_empty() || res.config.is_some() || res.accounts.is_some();

        // Execute commands queued for this node.
        for action in commands.iter().filter_map(|a| a.as_str()) {
            match self.info.run(action).await {
                Ok(said) => tracing::info!("asked from panel: {action}: {said}"),
                Err(e) => tracing::warn!("asked from panel: {e}"),
            }
        }

        let mut adopted = false;
        let mut config_changed = false;
        // a domain that cannot be merged keeps its cursor (it is pulled again) and holds
        // up none of the others, nor the release; the pull counts as failed after all
        let mut failed: Option<String> = None;

        if let Some(delta) = res.config {
            let new_ep = delta.epoch.clone();
            let new_rev = delta.to_rev;
            let merged = self.store.merge_delta_async(&delta).await.map_err(|e| format!("config: {e:?}"));
            drop(delta);
            let changed = merged.as_ref().is_ok_and(|c| *c);
            adopted |= changed;
            match merged {
                Ok(_) => {
                    let local = (self.store.epoch(), self.store.current_rev());
                    let mut cursors = self.cursors.lock().await;
                    cursors[idx].remote_config_epoch = new_ep;
                    cursors[idx].remote_config_rev = new_rev;
                    cursors[idx].pulled_into.insert("config".into(), local);
                    self.cursors_dirty.store(true, Ordering::Relaxed);
                }
                Err(e) => failed = failed.or(Some(e)),
            }
            config_changed = changed;
        }
        {
            // compared again now that what was pulled is merged
            let apart = peer_apart && !config_changed && res.version.as_deref() != Some(self.store.version().as_str());
            let mut cursors = self.cursors.lock().await;
            let c = &mut cursors[idx];
            if pull_whole_again(&mut c.apart_since, &mut c.pulled_whole_at, apart, std::time::Instant::now()) {
                tracing::info!("configuration still apart from {}'s with nothing new to pull: pulling it whole", target.host);
                c.remote_config_rev = 0;
                self.cursors_dirty.store(true, Ordering::Relaxed);
            }
        }

        if let Some(delta) = res.accounts {
            let new_ep = delta.epoch.clone();
            let new_rev = delta.to_rev;
            let acc = self.accounts.clone();
            let clk = self.clock.clone();
            let merged = tokio::task::spawn_blocking(move || acc.merge_delta(&delta, &clk)).await.map_err(|e| e.to_string()).and_then(|r| r);
            match merged {
                Ok(changed) => {
                    adopted |= changed;
                    let local = (self.accounts.epoch(), self.accounts.current_rev());
                    let mut cursors = self.cursors.lock().await;
                    cursors[idx].remote_accounts_epoch = new_ep;
                    cursors[idx].remote_accounts_rev = new_rev;
                    cursors[idx].pulled_into.insert("accounts".into(), local);
                    self.cursors_dirty.store(true, Ordering::Relaxed);
                }
                Err(e) => failed = failed.or(Some(format!("accounts: {e}"))),
            }
        }

        if let Some(domains) = res.domains {
            let providers = self.providers.read().unwrap().clone();
            for raw in domains {
                // one at a time: each is read only now, and let go once merged
                let Ok(delta) = serde_json::from_str::<DomainDelta>(raw.get()) else { continue };
                let Some(p) = providers.iter().find(|p| p.domain() == delta.domain).cloned() else { continue };
                busy |= !p.passive();
                let dname = delta.domain.clone();
                let ep = delta.epoch.clone();
                let to_rev = delta.to_rev;
                let clk = self.clock.clone();
                let merging = p.clone();
                let merged = tokio::task::spawn_blocking(move || merging.merge_delta(&delta, &clk)).await.map_err(|e| e.to_string()).and_then(|r| r);
                let changed = match merged {
                    Ok(changed) => changed,
                    Err(e) => {
                        failed = failed.or(Some(format!("{dname}: {e}")));
                        continue;
                    }
                };
                // what is handed out only on request (the reports) is no reason to pull
                // again at once, nor to write the cursors out
                adopted |= changed && !p.passive();
                let local = (p.epoch(), p.current_rev());
                let mut cursors = self.cursors.lock().await;
                cursors[idx].pulled_into.insert(dname.clone(), local);
                cursors[idx].remote_domain_cursors.insert(dname, (ep, to_rev));
                if !p.passive() {
                    self.cursors_dirty.store(true, Ordering::Relaxed);
                }
            }
        }

        let release = res.release;
        if !release.is_null() {
            // a roll-out under way is news: the node's turn may come
            busy |= release["go"] == true || release["revert"] == true || !release["grant"].is_null();
            if self.from_coordinator(&release) {
                // another peer's pull may be taking it already: that one does it, this one looks again next time
                if let Ok(_one) = self.releasing.try_lock() {
                    self.follow_release(target, &release).await;
                }
            }
        }

        match failed {
            Some(e) => Err(format!("merging: {e}")),
            None => Ok((adopted, busy, waited)),
        }
    }

    /// Push local deltas (and telemetry if due) to peer `idx`.
    async fn push_peer(&self, idx: usize, telemetry: Option<&crate::reports::Report>, relayed: &[crate::reports::Report], patient: bool) -> Result<(), String> {
        let _one = self.pushing[idx].lock().await;
        if patient && self.cursors.lock().await[idx].push_after.is_some_and(|at| std::time::Instant::now() < at) {
            return Err("waiting after failed pushes".into());
        }
        let pushed = self.push_peer_now(idx, telemetry, relayed).await;
        let mut cursors = self.cursors.lock().await;
        let c = &mut cursors[idx];
        match &pushed {
            Ok(false) => {}
            Ok(true) => (c.push_failures, c.push_after) = (0, None),
            Err(_) => {
                c.push_failures = c.push_failures.saturating_add(1);
                c.push_after = Some(std::time::Instant::now() + push_pause(c.push_failures));
            }
        }
        pushed.map(drop)
    }

    /// Push what there is to push to peer `idx`: true when something was sent.
    async fn push_peer_now(&self, idx: usize, telemetry: Option<&crate::reports::Report>, relayed: &[crate::reports::Report]) -> Result<bool, String> {
        let target = &self.peers[idx];
        let (last_cfg, last_acc, last_doms, peer_node) = {
            let cursors = self.cursors.lock().await;
            let c = &cursors[idx];
            (c.last_pushed_config_rev, c.last_pushed_accounts_rev, c.last_pushed_domain_revs.clone(), c.peer_node.clone())
        };

        let mut cfg_delta: Option<DomainDelta> = None;
        let mut acc_delta: Option<DomainDelta> = None;
        let mut dom_deltas: Vec<DomainDelta> = Vec::new();
        let mut new_cfg_rev = last_cfg;
        let mut new_acc_rev = last_acc;
        let mut new_dom_revs = last_doms.clone();

        if !self.role.is_accelerate() {
            // past a full resync, the config and the providers send a peer that pulls from
            // this node only this node's own writes (written_by): what it took from the
            // others they push themselves, and the peer's pulls bring whatever a push
            // missed. A peer that does not pull from here is sent everything, as before.
            let own = !peer_node.is_empty() && self.fleet.pulls_here(&peer_node);
            let me = if own { self.store.sync_node_id() } else { String::new() };
            let cur_cfg = self.store.current_rev();
            if cur_cfg > last_cfg {
                let ep = self.store.epoch();
                let d = if own { self.store.export_own_since_async(last_cfg, Some(&ep), &me).await? } else { self.store.export_since_async(last_cfg, Some(&ep)).await? };
                new_cfg_rev = d.to_rev;
                cfg_delta = Some(d);
            }
            let cur_acc = self.accounts.current_rev();
            if cur_acc > last_acc {
                let acc = self.accounts.clone();
                let ep = acc.epoch();
                let d = tokio::task::spawn_blocking(move || acc.export_since(last_acc, Some(&ep)))
                    .await
                    .map_err(|e| e.to_string())??;
                new_acc_rev = d.to_rev;
                acc_delta = Some(d);
            }
            let providers = self.providers.read().unwrap().clone();
            for p in providers.into_iter().filter(|p| !p.passive()) {
                let since = last_doms.get(p.domain()).copied().unwrap_or(0);
                if p.current_rev() > since {
                    let dom = p.domain().to_string();
                    let ep = p.epoch();
                    let me = me.clone();
                    let d = tokio::task::spawn_blocking(move || if own { p.export_own_since(since, Some(&ep), &me) } else { p.export_since(since, Some(&ep)) })
                        .await
                        .map_err(|e| e.to_string())??;
                    new_dom_revs.insert(dom, d.to_rev);
                    dom_deltas.push(d);
                }
            }
        }

        // the local epochs the deltas were taken in (see crate::sync::cursors)
        let mut epochs: Vec<(String, String)> = Vec::new();
        epochs.extend(cfg_delta.as_ref().map(|d| ("config".to_string(), d.epoch.clone())));
        epochs.extend(acc_delta.as_ref().map(|d| ("accounts".to_string(), d.epoch.clone())));
        epochs.extend(dom_deltas.iter().map(|d| (d.domain.clone(), d.epoch.clone())));
        // what moved here was only taken from the others (written_by): nothing to send,
        // and the peer counts as told of it all the same
        let blank = |d: &DomainDelta| !d.full_resync && nothing_in(&d.payload);
        cfg_delta = cfg_delta.filter(|d| !blank(d));
        acc_delta = acc_delta.filter(|d| !blank(d));
        dom_deltas.retain(|d| !blank(d));

        if cfg_delta.is_none() && acc_delta.is_none() && dom_deltas.is_empty() && telemetry.is_none() && relayed.is_empty() {
            if new_cfg_rev != last_cfg || new_acc_rev != last_acc || new_dom_revs != last_doms {
                let mut cursors = self.cursors.lock().await;
                cursors[idx].last_pushed_config_rev = new_cfg_rev;
                cursors[idx].last_pushed_accounts_rev = new_acc_rev;
                cursors[idx].last_pushed_domain_revs = new_dom_revs;
                cursors[idx].pushed_epoch.extend(epochs);
                self.cursors_dirty.store(true, Ordering::Relaxed);
            }
            return Ok(false);
        }

        // with its report, a full node says which accelerate nodes are in touch with it: they
        // sync with whichever node their peer name leads them to, and the nodes that do not
        // pull that one would take them for gone (crate::fleet::Vouch)
        let vouched = if telemetry.is_some() && !self.role.is_accelerate() { self.fleet.vouches() } else { Vec::new() };
        let (ms, seq) = self.clock.current();
        let whole = cfg_delta.iter().chain(acc_delta.iter()).chain(dom_deltas.iter()).any(|d| d.full_resync);
        let body = PushBody {
            node: self.node(),
            role: self.role.as_str(),
            version: self.store.version(),
            build: env!("CARGO_PKG_VERSION"),
            hlc: WireHlc { ms, seq },
            config: cfg_delta.as_ref(),
            accounts: acc_delta.as_ref(),
            domains: &dom_deltas,
            telemetry,
            vouched: &vouched,
            relayed,
        };
        let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        drop((cfg_delta, acc_delta, dom_deltas));
        let pack = self.zstd_push[idx].load(Ordering::Relaxed);
        let wait = if whole { WHOLE_TIMEOUT } else { Duration::from_secs(30) };
        let answer = self.exchange_ext(target, hyper::Method::POST, "/replication/sync", Some(bytes), pack, wait).await?.0;
        let res: Value = serde_json::from_slice::<Value>(&answer).map_err(|e| e.to_string())?["result"].take();
        // the peer has commands for this node: they are taken with a pull, now
        if res["pull"] == true {
            self.pull_wake[idx].notify_one();
        }
        if let Some(peer_node) = res["node"].as_str().filter(|s| !s.is_empty()) {
            self.cursors.lock().await[idx].peer_node = peer_node.to_string();
            let peer_ver = res["version"].as_str().unwrap_or_default();
            let peer_build = res["build"].as_str().unwrap_or_default();
            if let Some(role_str) = res["role"].as_str() {
                self.fleet.set_role(peer_node, role_str);
            }
            self.fleet.seen(peer_node, peer_ver, peer_build);
        }

        let mut cursors = self.cursors.lock().await;
        cursors[idx].last_pushed_config_rev = new_cfg_rev;
        cursors[idx].last_pushed_accounts_rev = new_acc_rev;
        cursors[idx].last_pushed_domain_revs = new_dom_revs;
        if !epochs.is_empty() {
            cursors[idx].pushed_epoch.extend(epochs);
            self.cursors_dirty.store(true, Ordering::Relaxed);
        }
        Ok(true)
    }

    /// This node's report, when one is due, and the usage it tells of.
    /// With them, the status it tells less its volatile parts, when it tells
    /// it (see [`STATUS_EVERY`]).
    /// Before the process stops or starts over: tell the peers, within
    /// `timeout`, what is held back (traffic figures, security events, web
    /// analytics), which would otherwise be lost with the process.
    pub async fn tell_held_now(&self, timeout: Duration) {
        if self.peers.is_empty() || self.role.is_accelerate() {
            return;
        }
        self.tell_all.store(true, Ordering::Relaxed);
        let _ = tokio::time::timeout(timeout, self.push_all(true)).await;
    }

    async fn build_telemetry_if_due(&self, force: bool) -> Option<(crate::reports::Report, crate::limits::Usage, Option<Value>)> {
        let force = force || self.tell_all.swap(false, Ordering::Relaxed);
        let elapsed = self.last_report_at.lock().await.elapsed();
        // past its DNS threshold a node reports less often: the reports are its traffic too
        // (crate::limits), and not one the visitors need (still within the minute that
        // tells the peers it is there, crate::fleet)
        let every = if self.edge.limits.state() >= crate::limits::State::DnsLimited { 45 } else { 15 };
        // a purge applied here is told within seconds: the panel waits on it (see crate::api's purge_progress)
        let purged = self.edge.cache.purge_news(false);
        let every = if purged { 2 } else { every };
        if !force && elapsed < Duration::from_secs(every) {
            return None;
        }
        let seq = self.report_seq.load(Ordering::Relaxed);
        // what the last report that reached no peer carried goes first, as it was (it has
        // that report's number: a peer that took it after all does not count it twice);
        // what came since waits in the outboxes, which keep no more than their retention
        let pending = self.pending_telemetry.lock().await.take();
        let mut web_due = true;
        let Unsent { mut stats, events } = match pending {
            Some(p) => {
                self.edge.stats.prune_outbox();
                p
            }
            None => {
                // an accelerate node keeps nothing on disk: what it holds back would be lost
                // with the process, so it holds nothing
                let window = self.store.snapshot().zones.values().map(|z| &z.zone.settings).filter(|s| s.auto_firewall).map(|s| s.auto_firewall_window).min();
                let (stats_due, events_due) = self.held.lock().unwrap().due(
                    std::time::Instant::now(),
                    self.edge.stats.outbox_minutes() + self.edge.web_analytics.outbox_len(),
                    self.edge.waf.outbox_len(),
                    events_wait(window),
                    force || self.role.is_accelerate(),
                );
                // more web analytics than one report carries: the rest goes with the next ones
                web_due = stats_due || self.edge.web_analytics.outbox_len() > crate::edge::webanalytics::REPORT_BATCH;
                Unsent {
                    stats: if stats_due { self.edge.stats.take_outbox() } else { HashMap::new() },
                    events: if events_due { self.edge.waf.take_outbox() } else { Vec::new() },
                }
            }
        };
        crate::edge::stats::prune_series(&mut stats);
        let web_analytics = if web_due { self.edge.web_analytics.take_outbox() } else { Vec::new() };
        let usage = self.edge.limits.usage();
        // (a client over a rate limit here is to be held back on the other nodes too, while
        // it still is: that does not wait with the figures)
        let nothing_new = stats.is_empty() && events.is_empty() && web_analytics.is_empty() && !self.edge.waf.rate_news();
        // (the count moves with every report sent: what is close to the last told is the same)
        let same_usage = self.last_told_usage.lock().await.as_ref().is_some_and(|told| told.close_to(&usage));
        if !force && seq > 0 && nothing_new && same_usage && !purged && elapsed < Duration::from_secs(60) {
            return None;
        }
        self.edge.cache.purge_news(true);
        let status = self.info.status_async().await;
        // the status goes when it says something new, and now and then for its figures;
        // the peers keep the last one they were told (crate::reports::Reports::take)
        let steady = steady_status(&status);
        let tell = force || self.last_status.lock().await.as_ref().is_none_or(|(told, at)| *told != steady || at.elapsed() >= STATUS_EVERY);
        let status = if tell { status } else { Value::Null };
        let report = crate::reports::Report {
            node: self.node(),
            role: self.role.as_str().to_string(),
            version: self.store.version(),
            build: env!("CARGO_PKG_VERSION").to_string(),
            boot: self.boot_id.clone(),
            seq,
            at: crate::edge::stats::now_secs(),
            stats,
            events,
            usage: Some(usage.clone()),
            status,
            rtt: self.edge.rtt.take_changed(),
            blocks: self.edge.waf.take_blocks(),
            rate: self.edge.waf.rate_report(),
            scripts: self.edge.page_shield.take_outbox(),
            web_analytics,
        };
        Some((report, usage, tell.then_some(steady)))
    }

    async fn push_all(&self, include_telemetry: bool) {
        let tele = if include_telemetry {
            self.build_telemetry_if_due(false).await
        } else {
            None
        };
        let report = tele.as_ref().map(|(r, _, _)| r);
        let relayed = match self.reports.get() {
            Some(reports) if include_telemetry && !self.role.is_accelerate() => reports.relays(),
            _ => Vec::new(),
        };
        let mut futs = Vec::with_capacity(self.peers.len());
        for idx in 0..self.peers.len() {
            futs.push(self.push_peer(idx, report, &relayed, include_telemetry));
        }
        let results = futures_join_all(futs).await;
        if !relayed.is_empty() && !results.iter().any(Result::is_ok) {
            if let Some(reports) = self.reports.get() {
                reports.unsent_relays(relayed);
            }
        }
        // a peer keeps its report for the others to fetch (see crate::reports): told, once it is kept
        let kept = match (self.reports.get(), report) {
            (Some(reports), Some(report)) => reports.own(report.clone()),
            _ => false,
        };
        let any_ok = kept || results.iter().any(Result::is_ok);
        if let Some((report, usage, steady)) = tele {
            if any_ok {
                if let Some(steady) = steady {
                    *self.last_status.lock().await = Some((steady, std::time::Instant::now()));
                }
                self.report_seq.fetch_add(1, Ordering::Relaxed);
                *self.last_told_usage.lock().await = Some(usage);
                *self.last_report_at.lock().await = std::time::Instant::now();
            } else {
                *self.pending_telemetry.lock().await = Some(Unsent { stats: report.stats, events: report.events });
                // the scripts it told go with the next report (crate::edge::pageshield)
                self.edge.page_shield.restore_outbox(report.scripts);
                // and the page views it counted (crate::edge::webanalytics)
                self.edge.web_analytics.restore_outbox(report.web_analytics);
            }
        }
    }

    /// With rolling updates from GitHub on (crate::autoupdate), only the
    /// coordinator's roll-out is followed -- told by it, or passed on by a
    /// peer, which then also hands it on to the nodes that poll this one.
    fn from_coordinator(&self, release: &Value) -> bool {
        let auto = self.store.auto_update();
        if !auto.enabled {
            return true;
        }
        let from = release["coordinator"].as_str().unwrap_or_default();
        if from.is_empty() || !from.eq_ignore_ascii_case(&auto.coordinator) {
            tracing::debug!("a roll-out from {from:?} is not followed: {} coordinates rolling updates", auto.coordinator);
            return false;
        }
        if let Some(releases) = self.releases.get() {
            if !auto.is_coordinator(&self.node()) {
                releases.relay(release);
                if let Some(at) = release["progress_at"].as_u64() {
                    releases.take_progress(at, &release["progress"]);
                }
            }
        }
        true
    }

    async fn follow_release(&self, target: &crate::edge::upstream::Target, release: &Value) {
        let updater = &self.updater;
        let (Some(id), Some(sha), Some(signature)) =
            (release["id"].as_str(), release["sha256"].as_str(), release["signature"].as_str())
        else {
            return;
        };
        if !updater.enabled() {
            return;
        }
        let u = updater.clone();
        let (id_s, sha_s) = (id.to_string(), sha.to_string());
        let _ = tokio::task::spawn_blocking(move || u.forgive(&id_s, &sha_s)).await;

        let revert = release["revert"] == true && updater.own() == sha;
        if revert {
            tracing::warn!("release {sha} is taken back: going back to what ran before");
            let u = updater.clone();
            let sha_s = sha.to_string();
            if let Err(e) = tokio::task::spawn_blocking(move || u.reject(&sha_s)).await.unwrap_or_else(|e| Err(e.to_string())) {
                tracing::error!("{e}");
            }
        } else if release["go"] == true && updater.own() != sha && !updater.rejected().iter().any(|r| r == sha) {
            let bytes = match self
                .exchange(target, hyper::Method::GET, &format!("/releases/{sha}/binary"), None, Duration::from_secs(600))
                .await
            {
                Ok(b) => b,
                Err(e) => return tracing::warn!("cannot fetch release {sha} (trying again): {e}"),
            };
            tracing::info!("release {sha}: it is this node's turn ({} bytes)", bytes.len());
            let (installer, digest, sig) = (updater.clone(), sha.to_string(), signature.to_string());
            let installing = move || installer.install(&digest, &sig, &bytes).and_then(|_| installer.activate(&digest));
            if let Err(e) = tokio::task::spawn_blocking(installing).await.unwrap_or_else(|e| Err(e.to_string())) {
                tracing::error!("cannot take release {sha}: {e}");
                let u = updater.clone();
                let sha_s = sha.to_string();
                let _ = tokio::task::spawn_blocking(move || u.reject(&sha_s)).await;
                return;
            }
        } else {
            return;
        }
        let starter = updater.clone();
        let failure = tokio::task::spawn_blocking(move || starter.relaunch()).await.unwrap_or_else(|e| e.to_string());
        tracing::error!("{failure}");
        if revert {
            std::process::exit(1);
        }
        let u = updater.clone();
        let sha_s = sha.to_string();
        let _ = tokio::task::spawn_blocking(move || u.reject(&sha_s)).await;
    }

    /// Run background anti-entropy pull/push and debounced mutation push-notify.
    pub async fn run(self: Arc<Self>) {
        if self.peers.is_empty() {
            return;
        }
        self.load_cursors().await;
        // Wake push whenever local Store or Accounts mutate (only in peer role).
        if !self.role.is_accelerate() {
            let mut store_rx = self.store.subscribe();
            let n1 = self.push_notify.clone();
            tokio::spawn(async move {
                while store_rx.changed().await.is_ok() {
                    n1.notify_one();
                }
            });
            let mut acc_rx = self.accounts.subscribe();
            let n2 = self.push_notify.clone();
            tokio::spawn(async move {
                while acc_rx.changed().await.is_ok() {
                    n2.notify_one();
                }
            });
        }

        // Pushes on their own, to each peer apart: a change goes out as soon as it is
        // made (after a short pause that gathers a burst of them), never behind a pull,
        // nor behind a push to a peer that is slow or unreachable.
        let fan = self.clone();
        tokio::spawn(async move {
            loop {
                fan.push_notify.notified().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                fan.push_to.iter().for_each(Notify::notify_one);
            }
        });
        for idx in 0..self.peers.len() {
            let this = self.clone();
            tokio::spawn(async move {
                loop {
                    this.push_to[idx].notified().await;
                    if let Err(e) = this.push_peer(idx, None, &[], true).await {
                        tracing::debug!("sync push to {} failed: {e}", this.peers[idx].host);
                    }
                }
            });
        }
        // Each peer pulled from on its own: one that is slow or unreachable (up to the
        // 30 s a call may take) holds up none of the others. The first pull is at once,
        // so accelerate and restarted nodes converge immediately.
        for idx in 0..self.peers.len() {
            let this = self.clone();
            tokio::spawn(async move { this.pull_loop(idx).await });
        }
        // Where each peer's sync stands, kept for after a restart.
        tokio::spawn(self.clone().keep_cursors());
        // This node's configuration versions with when each was replaced: how far
        // behind a replica runs is judged by them (crate::fleet::Fleet::in_sync).
        let noter = self.clone();
        tokio::spawn(async move {
            loop {
                noter.fleet.note_version(&noter.store.version());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        // Reports (and what a push missed) on a steady beat.
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            self.push_all(true).await;
        }
    }

    /// Pull from peer `idx` every 3 s while it has news, and once more right after a
    /// pull that brought something (a burst of changes is often still arriving); a
    /// little less often each time it has none or does not answer, down to every 15 s.
    async fn pull_loop(&self, idx: usize) {
        let mut pause = PULL_EVERY;
        let mut just_adopted = false;
        let mut first = true;
        let mut held = false;
        loop {
            if !just_adopted && !first && !held {
                // brought forward by a peer that has commands for this node (see push_peer_now)
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    _ = self.pull_wake[idx].notified() => {}
                }
            }
            first = false;
            let started = std::time::Instant::now();
            let (adopted, busy, waited) = match self.pull_peer(idx).await {
                Ok(pulled) => {
                    let mut cursors = self.cursors.lock().await;
                    cursors[idx].failing = false;
                    // it answers again: what waits for it is pushed at the next chance
                    cursors[idx].push_after = None;
                    pulled
                }
                Err(e) => {
                    let mut cursors = self.cursors.lock().await;
                    if !cursors[idx].failing {
                        tracing::warn!("sync pull from {} failing: {e}", self.peers[idx].host);
                        cursors[idx].failing = true;
                    }
                    (false, false, false)
                }
            };
            // the peer held the pull until it had news (or its time was up): the next one
            // goes at once, as long as it really was held (never a pull after pull)
            held = waited && started.elapsed() >= HELD_AT_LEAST;
            pause = next_pull_pause(pause, busy || adopted, self.idle_pull_max(idx).await);
            just_adopted = adopted && !just_adopted;
            if just_adopted {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    /// The longest pause between pulls from peer `idx` while it has no news:
    /// longer from a full node that pushes to this one lately (see
    /// [`PULL_IDLE_PUSHED`]), unless it coordinates rolling updates.
    async fn idle_pull_max(&self, idx: usize) -> Duration {
        if self.role.is_accelerate() {
            return PULL_IDLE_MAX;
        }
        let peer = self.cursors.lock().await[idx].peer_node.clone();
        if peer.is_empty() || !self.fleet.pushes_here(&peer) {
            return PULL_IDLE_MAX;
        }
        let auto = self.store.auto_update();
        if auto.enabled && auto.coordinator.eq_ignore_ascii_case(&peer) {
            return PULL_IDLE_MAX;
        }
        PULL_IDLE_PUSHED
    }
}

/// A pull that came back sooner than this was not held by the peer, whatever
/// it says: the next one waits as usual.
const HELD_AT_LEAST: Duration = Duration::from_secs(2);

/// How a call to a peer failed: on the connection (before any answer), or otherwise.
enum Failed {
    Connection(String),
    Other(String),
}

impl Failed {
    fn into_string(self) -> String {
        match self {
            Failed::Connection(s) | Failed::Other(s) => s,
        }
    }
}

pub(crate) async fn futures_join_all<F: std::future::Future>(futs: Vec<F>) -> Vec<F::Output> {
    let mut out = Vec::with_capacity(futs.len());
    let mut pinned: Vec<Option<(usize, std::pin::Pin<Box<F>>)>> =
        futs.into_iter().enumerate().map(|(i, f)| Some((i, Box::pin(f)))).collect();
    out.resize_with(pinned.len(), || None);
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for slot in &mut pinned {
            if let Some((idx, fut)) = slot {
                match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(val) => {
                        out[*idx] = Some(val);
                        *slot = None;
                    }
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().map(|o| o.expect("all futures completed")).collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_write_is_held_by_the_peers_whose_cursor_passed_it() {
        let at = |config, accounts, kv| {
            let mut c = PeerCursor { last_pushed_config_rev: config, last_pushed_accounts_rev: accounts, ..Default::default() };
            c.last_pushed_domain_revs.insert("kv".into(), kv);
            c
        };
        let want = DurableRevs { config: 10, accounts: 3, domains: vec![("kv".into(), 7), ("d1".into(), 0)] };
        let cursors = vec![at(10, 3, 7), at(12, 3, 9), at(10, 2, 7), at(10, 3, 6), at(9, 9, 9)];
        assert_eq!(holding(&cursors, &want), 2, "behind on accounts, on kv, on config: not held");
        assert_eq!(holding(&[], &want), 0);
        assert!(durable_domain("kv") && durable_domain("d1") && !durable_domain("reports"));
    }

    #[test]
    fn apart_with_nothing_to_pull_is_pulled_whole_now_and_then() {
        use std::time::Instant;
        let t0 = Instant::now();
        let (mut since, mut whole) = (None, None);
        assert!(!pull_whole_again(&mut since, &mut whole, true, t0), "apart only just now");
        assert!(!pull_whole_again(&mut since, &mut whole, true, t0 + APART_FOR / 2));
        assert!(!pull_whole_again(&mut since, &mut whole, false, t0 + APART_FOR), "alike again starts over");
        assert_eq!(since, None);
        assert!(!pull_whole_again(&mut since, &mut whole, true, t0 + APART_FOR));
        assert!(pull_whole_again(&mut since, &mut whole, true, t0 + APART_FOR * 2), "apart long enough");
        assert_eq!((since, whole), (None, Some(t0 + APART_FOR * 2)));
        // not again soon after, however long it stays apart
        assert!(!pull_whole_again(&mut since, &mut whole, true, t0 + APART_FOR * 3));
        assert!(!pull_whole_again(&mut since, &mut whole, true, t0 + APART_FOR * 4));
        assert!(pull_whole_again(&mut since, &mut whole, true, t0 + APART_FOR * 2 + WHOLE_AGAIN_AFTER));
    }

    use super::*;

    #[test]
    fn traffic_figures_and_events_wait_until_there_are_enough_or_long_enough() {
        let t0 = std::time::Instant::now();
        let mut held = Held::default();
        // nothing waiting: nothing to send, no clock started
        assert_eq!(held.due(t0, 0, 0, HOLD_EVENTS_FOR, false), (false, false));
        // a few: they wait
        assert_eq!(held.due(t0, 10, 3, HOLD_EVENTS_FOR, false), (false, false));
        assert_eq!(held.due(t0 + Duration::from_secs(60), 12, 4, HOLD_EVENTS_FOR, false), (false, false));
        // events go after two minutes, the figures after ten
        assert_eq!(held.due(t0 + HOLD_EVENTS_FOR, 15, 5, HOLD_EVENTS_FOR, false), (false, true));
        assert_eq!(held.due(t0 + HOLD_EVENTS_FOR + Duration::from_secs(1), 15, 1, HOLD_EVENTS_FOR, false), (false, false), "a new wait for the next ones");
        assert_eq!(held.due(t0 + HOLD_STATS_FOR, 20, 1, HOLD_EVENTS_FOR, false), (true, true), "that one event has waited long enough too");
        // enough of them: at once
        let t1 = t0 + Duration::from_secs(3600);
        assert_eq!(held.due(t1, HOLD_STATS, HOLD_EVENTS, HOLD_EVENTS_FOR, false), (true, true));
        assert_eq!(held.due(t1, 1, 1, HOLD_EVENTS_FOR, true), (true, true), "a forced report takes all");
        // a zone whose automatic firewall looks back a minute: its attacks are told sooner
        assert_eq!((events_wait(None), events_wait(Some(600)), events_wait(Some(60))), (HOLD_EVENTS_FOR, HOLD_EVENTS_FOR, Duration::from_secs(15)));
        let mut held = Held::default();
        assert_eq!(held.due(t1, 0, 3, events_wait(Some(60)), false), (false, false));
        assert_eq!(held.due(t1 + Duration::from_secs(15), 0, 3, events_wait(Some(60)), false), (false, true));
    }
    use serde_json::json;

    #[test]
    fn pulls_space_out_while_a_peer_has_no_news() {
        let mut pause = PULL_EVERY;
        let mut seen = Vec::new();
        for _ in 0..6 {
            pause = next_pull_pause(pause, false, PULL_IDLE_MAX);
            seen.push(pause.as_secs());
        }
        assert_eq!(seen, [6, 9, 12, 15, 15, 15]);
        assert_eq!(next_pull_pause(pause, true, PULL_IDLE_MAX), PULL_EVERY);
        // from a full node that pushes here, up to 30 s
        for _ in 0..10 {
            pause = next_pull_pause(pause, false, PULL_IDLE_PUSHED);
        }
        assert_eq!(pause, PULL_IDLE_PUSHED);
        // and back down when it stops pushing
        assert_eq!(next_pull_pause(pause, false, PULL_IDLE_MAX), PULL_IDLE_MAX);
    }

    #[test]
    fn a_status_is_steady_without_the_figures_that_move_all_the_time() {
        let a = json!({ "build": "1", "load": [0.1], "uptime_seconds": 5, "cache": { "bytes": 1 }, "purges": [], "ddos": { "counted": {} } });
        let b = json!({ "build": "1", "load": [0.9], "uptime_seconds": 20, "cache": { "bytes": 7 }, "purges": [], "ddos": { "counted": { "x": 1 } } });
        assert_eq!(steady_status(&a), steady_status(&b));
        assert_eq!(steady_status(&a), json!({ "build": "1", "purges": [] }));
        // a purge or another build is news
        let c = json!({ "build": "1", "load": [0.1], "purges": [{ "id": "p" }] });
        assert_ne!(steady_status(&a), steady_status(&c));
        assert_eq!(steady_status(&Value::Null), Value::Null);
    }

    #[test]
    fn pushes_to_a_peer_that_fails_wait_longer_each_time() {
        let waits: Vec<u64> = (1..=8).map(|n| push_pause(n).as_secs()).collect();
        assert_eq!(waits, [3, 6, 12, 24, 48, 60, 60, 60]);
    }

    fn delta(domain: &str, rev: u64) -> DomainDelta {
        DomainDelta { domain: domain.into(), epoch: "e1".into(), from_rev: 0, to_rev: rev, full_resync: false, payload: json!({ "items": [1, 2, 3] }) }
    }

    #[test]
    fn a_pull_is_read_as_older_builds_answer_it() {
        // what crate::api::replication_sync answers, in its envelope
        let answer = json!({
            "success": true, "errors": [], "messages": [],
            "result": {
                "node": "eu", "role": "peer", "version": "v9", "build": "0.1.0",
                "hlc": { "ms": 1700000000000u64, "seq": 4 },
                "config": delta("config", 12), "accounts": null,
                // a domain this build cannot read is passed over, not the whole answer
                "domains": [delta("kv", 3), { "domain": "future", "shape": "unknown" }, delta("reports", 9)],
                "release": null, "commands": ["restart"],
                "something_newer": { "a": 1 },
            }
        });
        let bytes = serde_json::to_vec(&answer).unwrap();
        let reply: Envelope<PullReply<'_>> = serde_json::from_slice(&bytes).unwrap();
        let res = reply.result.unwrap();
        assert_eq!((res.node.as_deref(), res.role.as_deref(), res.version.as_deref()), (Some("eu"), Some("peer"), Some("v9")));
        assert_eq!(res.hlc.map(|h| (h.ms, h.seq)), Some((1700000000000, 4)));
        assert_eq!(res.config.unwrap().to_rev, 12);
        assert!(res.accounts.is_none() && res.release.is_null());
        assert_eq!(res.commands.unwrap(), [json!("restart")]);
        let read: Vec<Option<String>> =
            res.domains.unwrap().iter().map(|raw| serde_json::from_str::<DomainDelta>(raw.get()).ok().map(|d| d.domain)).collect();
        assert_eq!(read, [Some("kv".to_string()), None, Some("reports".to_string())]);
        // an answer with nothing in it, or no result at all
        let empty: Envelope<PullReply<'_>> = serde_json::from_slice(br#"{"success":true,"result":{"node":"eu","config":null,"domains":[]}}"#).unwrap();
        let empty = empty.result.unwrap();
        assert!(empty.config.is_none() && empty.domains.unwrap().is_empty() && empty.commands.is_none());
        let none: Envelope<PullReply<'_>> = serde_json::from_slice(br#"{"success":true,"result":null}"#).unwrap();
        assert!(none.result.is_none());
    }

    #[test]
    fn a_push_is_sent_as_before() {
        let (cfg, kv) = (delta("config", 5), [delta("kv", 2)]);
        let report = crate::reports::Report { node: "us".into(), boot: "b1".into(), seq: 3, at: 99, ..Default::default() };
        let body = PushBody {
            node: "us".into(),
            role: "peer",
            version: "v1".into(),
            build: "0.1.0",
            hlc: WireHlc { ms: 10, seq: 1 },
            config: Some(&cfg),
            accounts: None,
            domains: &kv,
            telemetry: Some(&report),
            vouched: &[],
            relayed: &[],
        };
        let sent: Value = serde_json::from_slice(&serde_json::to_vec(&body).unwrap()).unwrap();
        // what the body was built as before (a `json!` with the fields a push carries)
        let mut before = json!({ "node": "us", "role": "peer", "version": "v1", "build": "0.1.0", "hlc": { "ms": 10, "seq": 1 } });
        before["config"] = serde_json::to_value(&cfg).unwrap();
        before["domains"] = serde_json::to_value(&kv).unwrap();
        before["telemetry"] = serde_json::to_value(&report).unwrap();
        assert_eq!(sent, before);
        // nothing to send of a kind: left out, as before (an older build takes no `domains: null`)
        let bare = PushBody { config: None, domains: &[], telemetry: None, ..body };
        let sent: Value = serde_json::from_slice(&serde_json::to_vec(&bare).unwrap()).unwrap();
        assert_eq!(sent.as_object().unwrap().keys().collect::<Vec<_>>(), ["build", "hlc", "node", "role", "version"]);
        // and the report reads as the telemetry older builds take (crate::api's TelemetryPush has the same fields)
        let back: crate::reports::Report = serde_json::from_value(before["telemetry"].clone()).unwrap();
        assert_eq!((back.boot.as_str(), back.seq, back.at), ("b1", 3, 99));
    }
}
