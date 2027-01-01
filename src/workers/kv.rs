//! Workers KV (`env.<BINDING>`): disk-backed key-value namespaces with
//! TTL, metadata, prefix/cursor pagination, and HLC/LWW peer sync.

use crate::sync::clock::{unix_ms, HlcClock, SyncMeta};
use crate::sync::storage::{self, Forward, Fwd, Placement};
use crate::sync::{DomainDelta, SyncProvider};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::Bytes;
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_KEY_BYTES: usize = 512;
pub const MAX_VALUE_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_METADATA_BYTES: usize = 1024;
pub const MIN_TTL_SECS: u64 = 60;
const DEFAULT_LIST_LIMIT: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvNamespace {
    pub id: String,
    pub title: String,
    /// Whose namespace it is (crate::tenancy::Reach): `None`, the
    /// administrators'. Left out while `None`, so older nodes read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvEntryMeta {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Bytes of the value, for the quotas of users' namespaces
    /// (crate::workers::quota); entries from before it was kept have none,
    /// and their blob is measured instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// The limits in effect, which the store asks for when a user's namespace
/// is made or written (set once by whoever opens the store).
type LimitsSource = Box<dyn Fn() -> crate::workers::quota::WorkerLimits + Send + Sync>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct KvIndex {
    epoch: String,
    local_rev: u64,
    namespaces: BTreeMap<String, KvNamespace>,
    ns_tombstones: BTreeMap<String, SyncMeta>,
    /// `(namespace_id, key)` -> entry metadata
    entries: BTreeMap<String, BTreeMap<String, KvEntryMeta>>,
    entry_tombstones: BTreeMap<String, BTreeMap<String, SyncMeta>>,
    /// Where each namespace's primary is (crate::sync::storage).
    placements: BTreeMap<String, Placement>,
    /// Keys dropped here because they had long expired (see
    /// `sweep_expired`): `(namespace_id, key)` -> the stamp they had and when
    /// they were dropped, so that an older value of the key that a peer
    /// still holds does not come back with a delta. A peer that was away
    /// while the value lived is told of it from here (see `export_of`), or it
    /// would go on serving the older one. Kept [`SWEPT_KEPT_SECS`].
    swept: BTreeMap<String, BTreeMap<String, (SyncMeta, u64)>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KvSyncEntry {
    ns_id: String,
    key: String,
    expiration: Option<u64>,
    metadata: Option<Value>,
    value_b64: String,
    sync: SyncMeta,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct KvDeltaPayload {
    namespaces: Vec<KvNamespace>,
    ns_tombstones: Vec<(String, SyncMeta)>,
    entries: Vec<KvSyncEntry>,
    entry_tombstones: Vec<(String, String, SyncMeta)>,
    /// (Not known to older builds, which leave it out.)
    placements: Vec<(String, Placement)>,
}

/// The values a node without a disk of its own keeps, up to
/// [`MEM_VALUES`]: past that some are let go, and asked of the namespace's
/// primary when they are read.
#[derive(Default)]
struct MemBlobs {
    values: HashMap<(String, String), Bytes>,
    bytes: usize,
}

const MEM_VALUES: usize = 128 << 20;
/// A value larger than this is not kept there at all.
const MEM_VALUE: usize = 8 << 20;

impl MemBlobs {
    fn insert(&mut self, id: (String, String), value: Bytes) {
        self.remove(&id);
        if value.len() > MEM_VALUE {
            return;
        }
        while self.bytes + value.len() > MEM_VALUES {
            let Some(other) = self.values.keys().next().cloned() else { break };
            self.remove(&other);
        }
        self.bytes += value.len();
        self.values.insert(id, value);
    }

    fn get(&self, id: &(String, String)) -> Option<&Bytes> {
        self.values.get(id)
    }

    fn remove(&mut self, id: &(String, String)) {
        if let Some(old) = self.values.remove(id) {
            self.bytes -= old.len();
        }
    }

    fn drop_namespace(&mut self, ns: &str) {
        let bytes = &mut self.bytes;
        self.values.retain(|(n, _), v| {
            let keep = n != ns;
            if !keep {
                *bytes -= v.len();
            }
            keep
        });
    }

    #[cfg(test)]
    fn contains_key(&self, id: &(String, String)) -> bool {
        self.values.contains_key(id)
    }
}

pub struct KvStore {
    dir: Option<PathBuf>,
    read_only: AtomicBool,
    clock: Arc<HlcClock>,
    sync_node: std::sync::RwLock<String>,
    index: Mutex<KvIndex>,
    write_lock: Mutex<()>,
    /// In-memory blob fallback for `open_ephemeral` (`--role accelerate`).
    mem_blobs: Mutex<MemBlobs>,
    /// Where the quotas of users' namespaces come from; none: no quotas.
    limits: std::sync::OnceLock<LimitsSource>,
    /// How writes reach a namespace's primary on another node.
    forward: std::sync::OnceLock<Arc<dyn Forward>>,
    /// Keys the primary lately said it lacks too, and primaries lately not
    /// reached, with when: not asked again for a while (see `ask_primary`).
    misses: Mutex<HashMap<(String, String), Instant>>,
    unreached: Mutex<HashMap<String, Instant>>,
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// How long past its expiration a key is still kept (and taken in from a
/// peer), so that nodes whose clocks differ a little agree on what is gone.
const EXPIRED_GRACE_SECS: u64 = 600;
/// How long the stamp of a key dropped for having expired is kept, and that
/// of a key deleted.
const SWEPT_KEPT_SECS: u64 = 30 * 86_400;
/// How many such stamps of each kind a namespace keeps, the newest ones: the
/// index is written whole at every change, and short-lived keys (sign-ins
/// begun and left) must not make it grow for a month. Stamps younger than
/// [`STAMP_SAFE_SECS`] of deleted keys are kept whatever their number: peers
/// are still hearing of them.
const STAMPS_KEPT: usize = if cfg!(test) { 50 } else { 20_000 };
const STAMP_SAFE_SECS: u64 = 3600;
/// The expiration under which a dropped key's stamp is told: long past, so
/// that a node (of an older build too) takes it for an expired value.
const SWEPT_EXPIRATION: u64 = 1;
/// How often each node drops its long-expired keys.
pub const SWEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

fn now_secs() -> u64 {
    unix_ms() / 1000
}

/// Drop the stamps of expired and deleted keys that are too old, or too many
/// (see [`STAMPS_KEPT`]). Whether any went.
fn trim_stamps(idx: &mut KvIndex, now: u64) -> bool {
    /// Keep what is young enough, and of that the newest `STAMPS_KEPT` (and all younger than `safe`).
    fn trim<V>(stamps: &mut BTreeMap<String, V>, at: impl Fn(&V) -> u64, now: u64, safe: u64) -> bool {
        let before = stamps.len();
        stamps.retain(|_, v| now.saturating_sub(at(v)) <= SWEPT_KEPT_SECS);
        if stamps.len() > STAMPS_KEPT {
            let mut times: Vec<u64> = stamps.values().map(&at).collect();
            times.sort_unstable_by(|a, b| b.cmp(a));
            let oldest = times[STAMPS_KEPT - 1].min(now.saturating_sub(safe));
            // (of those of the very same second only as many as fit)
            let mut room = STAMPS_KEPT.saturating_sub(times.iter().filter(|t| **t > oldest).count());
            stamps.retain(|_, v| match at(v).cmp(&oldest) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal if room > 0 => {
                    room -= 1;
                    true
                }
                _ => false,
            });
        }
        stamps.len() != before
    }
    let mut any = false;
    for m in idx.swept.values_mut() {
        any |= trim(m, |(_, at)| *at, now, 0);
    }
    for m in idx.entry_tombstones.values_mut() {
        any |= trim(m, |t| t.updated_ms / 1000, now, STAMP_SAFE_SECS);
    }
    idx.swept.retain(|_, m| !m.is_empty());
    idx.entry_tombstones.retain(|_, m| !m.is_empty());
    any
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn key_blob_name(key: &str) -> String {
    let d = digest(&SHA256, key.as_bytes());
    let mut s = String::with_capacity(68);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push_str(".bin");
    s
}

pub(crate) fn is_valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// What a put must keep to, wherever it is made: checked again by the
/// primary for a put another node sent it.
fn validate_put(key: &str, value: &[u8], metadata: Option<&Value>) -> Result<(), String> {
    validate_key(key)?;
    if value.len() > MAX_VALUE_BYTES {
        return Err(format!("KV value exceeds {MAX_VALUE_BYTES} bytes"));
    }
    if let Some(m) = metadata {
        let serialized = serde_json::to_vec(m).map_err(|e| e.to_string())?;
        if serialized.len() > MAX_METADATA_BYTES {
            return Err(format!("KV metadata exceeds {MAX_METADATA_BYTES} bytes"));
        }
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(format!("KV key length must be 1..={MAX_KEY_BYTES} bytes"));
    }
    if key == "." || key == ".." {
        return Err("KV key cannot be '.' or '..'".into());
    }
    Ok(())
}

/// How long a read waits for a namespace's primary (see `KvStore::ask_primary`).
const PRIMARY_READ_LIMIT: Duration = Duration::from_millis(1500);
/// How long a key the primary lacked is not asked for again.
const MISS_KEPT: Duration = Duration::from_secs(10);
/// How long a primary that did not answer a read is not asked again.
const UNREACHED_KEPT: Duration = Duration::from_secs(30);
/// How many such keys are remembered at most.
const MISSES_HELD: usize = 10_000;

impl KvStore {
    pub fn open(dir: PathBuf, clock: Arc<HlcClock>, sync_node: String) -> anyhow::Result<Arc<Self>> {
        crate::auth::private_dir(&dir)?;
        let idx_path = dir.join("index.json");
        let mut idx: KvIndex = match std::fs::read(&idx_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| anyhow::anyhow!("corrupt KV index {}: {e}", idx_path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => KvIndex::default(),
            Err(e) => return Err(e.into()),
        };
        if idx.epoch.is_empty() {
            idx.epoch = new_id();
        }
        Ok(Arc::new(KvStore {
            dir: Some(dir),
            read_only: AtomicBool::new(false),
            clock,
            sync_node: std::sync::RwLock::new(sync_node),
            index: Mutex::new(idx),
            write_lock: Mutex::new(()),
            mem_blobs: Mutex::default(),
            limits: std::sync::OnceLock::new(),
            forward: std::sync::OnceLock::new(),
            misses: Mutex::default(),
            unreached: Mutex::default(),
        }))
    }

    pub fn open_ephemeral(clock: Arc<HlcClock>, sync_node: String) -> Arc<Self> {
        let mut idx = KvIndex::default();
        idx.epoch = new_id();
        Arc::new(KvStore {
            dir: None,
            read_only: AtomicBool::new(true),
            clock,
            sync_node: std::sync::RwLock::new(sync_node),
            index: Mutex::new(idx),
            write_lock: Mutex::new(()),
            mem_blobs: Mutex::default(),
            limits: std::sync::OnceLock::new(),
            forward: std::sync::OnceLock::new(),
            misses: Mutex::default(),
            unreached: Mutex::default(),
        })
    }

    /// In memory, and taking writes (for tests).
    #[cfg(test)]
    pub fn open_ephemeral_writable(clock: Arc<HlcClock>, sync_node: String) -> Arc<Self> {
        let kv = Self::open_ephemeral(clock, sync_node);
        kv.read_only.store(false, Ordering::Relaxed);
        kv
    }

    /// Hold users' namespaces to the quotas `limits` gives
    /// (crate::workers::quota), asked for at each write.
    pub fn set_limits(&self, limits: impl Fn() -> crate::workers::quota::WorkerLimits + Send + Sync + 'static) {
        let _ = self.limits.set(Box::new(limits));
    }

    /// Bytes of an entry's value: as kept, or measured.
    fn entry_size(&self, ns_id: &str, e: &KvEntryMeta) -> u64 {
        if let Some(n) = e.size {
            return n;
        }
        match &self.dir {
            Some(dir) => std::fs::metadata(dir.join("blobs").join(ns_id).join(key_blob_name(&e.key))).map_or(0, |m| m.len()),
            None => self.mem_blobs.lock().unwrap().get(&(ns_id.to_string(), e.key.clone())).map_or(0, |b| b.len() as u64),
        }
    }

    /// What the account `owner` keeps: namespaces, keys that have not
    /// expired, and the bytes of their values; `skip` (a namespace and a
    /// key) is left out, as a put is about to replace it.
    fn usage_in(&self, idx: &KvIndex, owner: Option<&str>, skip: Option<(&str, &str)>) -> (u64, u64, u64) {
        let now = now_secs();
        let mut out = (0, 0, 0);
        for ns in idx.namespaces.values().filter(|n| n.owner.as_deref() == owner) {
            out.0 += 1;
            for e in idx.entries.get(&ns.id).into_iter().flat_map(|m| m.values()) {
                if e.expiration.is_some_and(|exp| exp <= now) || skip == Some((ns.id.as_str(), e.key.as_str())) {
                    continue;
                }
                out.1 += 1;
                out.2 += self.entry_size(&ns.id, e);
            }
        }
        out
    }

    /// What the account `owner` keeps: `{namespaces, keys, bytes}`.
    pub fn usage(&self, owner: Option<&str>) -> Value {
        let idx = self.index.lock().unwrap();
        let (namespaces, keys, bytes) = self.usage_in(&idx, owner, None);
        json!({ "namespaces": namespaces, "keys": keys, "bytes": bytes })
    }

    fn save_index_snapshot(&self, idx: &KvIndex) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let data = serde_json::to_vec(idx).map_err(|e| e.to_string())?;
        let tmp = dir.join(format!("index.{}.tmp", uuid::Uuid::new_v4().simple()));
        std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, dir.join("index.json")).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn write_blob(&self, ns_id: &str, key: &str, value: &[u8]) -> Result<(), String> {
        if !is_valid_id(ns_id) {
            return Err("invalid namespace id".into());
        }
        if let Some(dir) = &self.dir {
            let ns_dir = dir.join("blobs").join(ns_id);
            std::fs::create_dir_all(&ns_dir).map_err(|e| e.to_string())?;
            let path = ns_dir.join(key_blob_name(key));
            let tmp = ns_dir.join(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
            std::fs::write(&tmp, value).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        } else {
            self.mem_blobs.lock().unwrap().insert((ns_id.to_string(), key.to_string()), Bytes::copy_from_slice(value));
        }
        Ok(())
    }

    fn read_blob(&self, ns_id: &str, key: &str) -> Result<Option<Bytes>, String> {
        if !is_valid_id(ns_id) {
            return Err("invalid namespace id".into());
        }
        if let Some(dir) = &self.dir {
            let path = dir.join("blobs").join(ns_id).join(key_blob_name(key));
            match std::fs::read(&path) {
                Ok(b) => Ok(Some(Bytes::from(b))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        } else {
            Ok(self.mem_blobs.lock().unwrap().get(&(ns_id.to_string(), key.to_string())).cloned())
        }
    }

    fn remove_blob(&self, ns_id: &str, key: &str) {
        if !is_valid_id(ns_id) {
            return;
        }
        if let Some(dir) = &self.dir {
            let path = dir.join("blobs").join(ns_id).join(key_blob_name(key));
            let _ = std::fs::remove_file(path);
        } else {
            self.mem_blobs.lock().unwrap().remove(&(ns_id.to_string(), key.to_string()));
        }
    }

    fn stamp(&self, idx: &mut KvIndex, deleted: bool) -> SyncMeta {
        idx.local_rev = idx.local_rev.saturating_add(1);
        let node = self.sync_node.read().unwrap().clone();
        self.clock.stamp(&node, deleted, idx.local_rev)
    }

    // ---- Primaries (crate::sync::storage) ----

    /// Writes to a namespace whose primary is another node are sent there.
    pub fn set_forward(&self, forward: Arc<dyn Forward>) {
        let _ = self.forward.set(forward);
    }

    fn me(&self) -> String {
        self.sync_node.read().unwrap().clone()
    }

    pub fn placement(&self, ns_id: &str) -> Option<Placement> {
        self.index.lock().unwrap().placements.get(ns_id).cloned()
    }

    /// Where a write to `ns_id` goes, when not here: its primary; for a
    /// namespace with none yet, made here unless this node writes nothing
    /// (accelerate), which asks the leader.
    fn primary_route(&self, ns_id: &str) -> Option<(Arc<dyn Forward>, String)> {
        let f = self.forward.get()?.clone();
        let node = match self.placement(ns_id) {
            Some(p) => p.node,
            None if self.read_only.load(Ordering::Relaxed) => f.leader(),
            None => return None,
        };
        (!node.is_empty() && node != f.me()).then_some((f, node))
    }

    fn leader_route(&self) -> Option<(Arc<dyn Forward>, String)> {
        let f = self.forward.get()?.clone();
        let leader = f.leader();
        (!leader.is_empty() && leader != f.me()).then_some((f, leader))
    }

    /// Send a write to `node`: its answer; `None` when it is to be made here
    /// after all (that node is down or runs an older build, and this one
    /// may write: KV stays available, last write wins as before).
    fn sent(&self, f: &Arc<dyn Forward>, node: &str, req: Value) -> Result<Option<Value>, String> {
        match f.call(node, req) {
            Ok(v) => Ok(Some(v)),
            Err(Fwd::Refused(e)) => Err(e),
            Err(e) if self.read_only.load(Ordering::Relaxed) => Err(format!("KV write not made: {e}")),
            Err(e) => {
                tracing::warn!("KV write made on this node instead of on {node}: {e}");
                Ok(None)
            }
        }
    }

    /// Take what the primary did (`{"delta": KvDeltaPayload}`) at once.
    fn adopt(&self, v: &Value) {
        if v["delta"].is_null() {
            return;
        }
        let delta = DomainDelta { domain: "kv".into(), epoch: String::new(), from_rev: 0, to_rev: 0, full_resync: false, payload: v["delta"].clone() };
        if let Err(e) = self.merge_delta(&delta, &self.clock) {
            tracing::warn!("KV write made on the primary, not yet here: {e}");
        }
    }

    /// A key this node does not hold, asked of its namespace's primary,
    /// which every write goes through: what another node wrote moments ago
    /// (an authorization code the sign-in's callback lands elsewhere for)
    /// is read before gossip brings it. A key deleted here is not asked
    /// for; a key held here is never asked for, so a hit costs what it did.
    /// A miss on a node that is not the primary costs one round trip, at
    /// most `PRIMARY_READ_LIMIT`; then nothing for `MISS_KEPT` when the
    /// primary lacks it too, or for `UNREACHED_KEPT` when it did not answer
    /// (an older build, down, slow): the read is then the miss it was.
    fn ask_primary(&self, ns_id: &str, key: &str) -> Option<(Bytes, Option<Value>)> {
        let f = self.forward.get()?.clone();
        let primary = self.placement(ns_id).map(|p| p.node).filter(|n| !n.is_empty() && *n != f.me())?;
        {
            let idx = self.index.lock().unwrap();
            if idx.entry_tombstones.get(ns_id).is_some_and(|m| m.contains_key(key)) {
                return None;
            }
        }
        let now = Instant::now();
        let id = (ns_id.to_string(), key.to_string());
        if self.unreached.lock().unwrap().get(&primary).is_some_and(|t| now.duration_since(*t) < UNREACHED_KEPT)
            || self.misses.lock().unwrap().get(&id).is_some_and(|t| now.duration_since(*t) < MISS_KEPT)
        {
            return None;
        }
        let req = json!({ "store": "kv", "op": "get", "ns_id": ns_id, "key": key });
        let v = match f.call_within(&primary, req, PRIMARY_READ_LIMIT) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("KV read of a key not here: {primary} not asked again for a while: {e}");
                self.unreached.lock().unwrap().insert(primary, now);
                return None;
            }
        };
        let entry = (v["found"] == json!(true)).then(|| KvSyncEntry::deserialize(&v["entry"]).ok()).flatten();
        let Some(entry) = entry.filter(|e| e.ns_id == ns_id && e.key == key && e.expiration.is_none_or(|exp| exp > now_secs())) else {
            let mut misses = self.misses.lock().unwrap();
            if misses.len() >= MISSES_HELD {
                misses.retain(|_, t| now.duration_since(*t) < MISS_KEPT);
                if misses.len() >= MISSES_HELD {
                    misses.clear();
                }
            }
            misses.insert(id, now);
            return None;
        };
        let value = B64.decode(&entry.value_b64).ok()?;
        let metadata = entry.metadata.clone();
        // kept here as a write the primary made is (gossip would bring it the same way)
        self.adopt(&json!({ "delta": { "entries": [entry] } }));
        Some((Bytes::from(value), metadata))
    }

    /// The answer to `ask_primary`: the key as this node holds it.
    fn held(&self, ns_id: &str, key: &str) -> Result<Value, String> {
        validate_key(key)?;
        let entry = {
            let idx = self.index.lock().unwrap();
            idx.entries.get(ns_id).and_then(|m| m.get(key)).cloned()
        };
        let Some(entry) = entry.filter(|e| e.expiration.is_none_or(|exp| exp > now_secs())) else {
            return Ok(json!({ "found": false }));
        };
        let Some(bytes) = self.read_blob(ns_id, key)? else {
            return Ok(json!({ "found": false }));
        };
        let entry = KvSyncEntry { ns_id: ns_id.into(), key: key.into(), expiration: entry.expiration, metadata: entry.metadata, value_b64: B64.encode(&bytes), sync: entry.sync };
        Ok(json!({ "found": true, "entry": entry }))
    }

    /// Wait until another node holds the write just made here (see
    /// crate::sync::Durability).
    fn durable(&self) -> Result<(), String> {
        match self.forward.get() {
            Some(f) => f.replicated().map_err(|e| format!("the KV write was made but is not on another node yet: {e}")),
            None => Ok(()),
        }
    }

    /// The namespaces with their primaries.
    pub fn primaries(&self) -> Vec<(String, String)> {
        let idx = self.index.lock().unwrap();
        idx.placements.iter().filter(|(id, _)| idx.namespaces.contains_key(*id)).map(|(id, p)| (id.clone(), p.node.clone())).collect()
    }

    /// The namespaces without a primary (made by older builds).
    pub fn unplaced(&self) -> Vec<String> {
        let idx = self.index.lock().unwrap();
        idx.namespaces.keys().filter(|id| !idx.placements.contains_key(*id)).cloned().collect()
    }

    /// Give `ns_id` its first primary, unless it has one.
    pub fn place(&self, ns_id: &str, node: &str) {
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if !idx.namespaces.contains_key(ns_id) || idx.placements.contains_key(ns_id) {
            return;
        }
        let sync = self.stamp(&mut idx, false);
        idx.placements.insert(ns_id.into(), Placement { node: node.into(), term: 1, sync, ..Default::default() });
        if self.save_index_snapshot(&idx).is_ok() {
            *self.index.lock().unwrap() = idx;
        }
    }

    /// Make `node` the primary of `ns_id`. KV needs no hand-over: what the
    /// old primary wrote last reaches the new one by gossip, and the newest
    /// write of each key wins there as everywhere.
    pub fn set_primary(&self, ns_id: &str, node: &str) -> Result<Placement, String> {
        let node = node.trim().to_ascii_lowercase();
        if node.is_empty() {
            return Err("name the node that is to be the primary".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if !idx.namespaces.contains_key(ns_id) {
            return Err(format!("KV namespace '{ns_id}' not found"));
        }
        let term = idx.placements.get(ns_id).map_or(0, |p| p.term) + 1;
        let sync = self.stamp(&mut idx, false);
        let p = Placement { node, term, sync, ..Default::default() };
        idx.placements.insert(ns_id.into(), p.clone());
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        Ok(p)
    }

    /// A write another node sent here (`POST /replication/storage`).
    pub fn serve(&self, req: &Value) -> Result<Value, Fwd> {
        let s = |k: &str| req[k].as_str().unwrap_or_default().to_string();
        let refused = Fwd::Refused;
        let op = s("op");
        // a write for a namespace whose primary this node is not: sent on
        if matches!(op.as_str(), "put" | "delete" | "copy_ns") {
            let ns = if op == "copy_ns" { s("to") } else { s("ns_id") };
            if let Some((f, primary)) = self.placement(&ns).map(|p| p.node).filter(|n| *n != self.me()).and_then(|n| Some((self.forward.get()?.clone(), n))) {
                return storage::pass_on(&*f, &primary, req);
            }
        }
        match op.as_str() {
            "put" => {
                let value = B64.decode(s("value_b64")).map_err(|e| refused(e.to_string()))?;
                let metadata = Some(req["metadata"].clone()).filter(|m| !m.is_null());
                validate_put(&s("key"), &value, metadata.as_ref()).map_err(refused)?;
                let sync = self.put_here(&s("ns_id"), &s("key"), &value, req["expiration"].as_u64(), metadata).map_err(refused)?;
                self.durable().map_err(refused)?;
                Ok(json!({ "sync": sync }))
            }
            "delete" => {
                validate_key(&s("key")).map_err(refused)?;
                let sync = self.delete_here(&s("ns_id"), &s("key")).map_err(refused)?;
                self.durable().map_err(refused)?;
                Ok(json!({ "sync": sync }))
            }
            // a read of a key the asking node lacks (`ask_primary`): what is here, never sent on
            "get" => self.held(&s("ns_id"), &s("key")).map_err(refused),
            "copy_ns" => {
                let copied = self.copy_here(&s("from"), &s("to")).map_err(refused)?;
                self.durable().map_err(refused)?;
                Ok(json!({ "copied": copied }))
            }
            "create_ns" => {
                // the account it is made for, held to its quota here
                let owner = req["owner"].as_str().filter(|o| !o.is_empty()).map(str::to_string);
                let (ns, p) = self.create_here(&s("title"), owner, &s("primary")).map_err(refused)?;
                Ok(json!({ "namespace": ns, "delta": { "namespaces": [&ns], "placements": [[&ns.id, p]] } }))
            }
            "rename_ns" => {
                let ns = self.rename_here(&s("ns_id"), &s("title")).map_err(refused)?;
                Ok(json!({ "namespace": ns, "delta": { "namespaces": [&ns] } }))
            }
            "delete_ns" => {
                let tomb = self.delete_ns_here(&s("ns_id")).map_err(refused)?;
                Ok(json!({ "delta": { "ns_tombstones": [[s("ns_id"), tomb]] } }))
            }
            other => Err(refused(format!("unknown KV request '{other}'"))),
        }
    }

    // ---- Namespace management ----

    pub fn list_namespaces(&self) -> Vec<KvNamespace> {
        self.index.lock().unwrap().namespaces.values().cloned().collect()
    }

    pub fn get_namespace(&self, id: &str) -> Option<KvNamespace> {
        self.index.lock().unwrap().namespaces.get(id).cloned()
    }

    pub fn create_namespace(&self, title: &str) -> Result<KvNamespace, String> {
        self.create_namespace_for(title, None)
    }

    /// Make a namespace of the account `owner` (`None`: the
    /// administrators'); a user's account stays within its quota of
    /// namespaces. Titles are unique within an account.
    pub fn create_namespace_for(&self, title: &str, owner: Option<String>) -> Result<KvNamespace, String> {
        self.create_namespace_on(title, owner, None)
    }

    /// Make a namespace of `owner` whose primary is `primary` (by default
    /// this node). It is made on the leader, so that two nodes never make
    /// two namespaces of one title, and the leader holds the account to its
    /// quota.
    pub fn create_namespace_on(&self, title: &str, owner: Option<String>, primary: Option<&str>) -> Result<KvNamespace, String> {
        let primary = primary.map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()).unwrap_or_else(|| self.me());
        if let Some((f, leader)) = self.leader_route() {
            let req = json!({ "store": "kv", "op": "create_ns", "title": title, "owner": owner, "primary": primary });
            match self.sent(&f, &leader, req) {
                Ok(Some(v)) => {
                    self.adopt(&v);
                    return serde_json::from_value(v["namespace"].clone()).map_err(|e| e.to_string());
                }
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
        self.create_here(title, owner, &primary).map(|(ns, _)| ns)
    }

    fn create_here(&self, title: &str, owner: Option<String>, primary: &str) -> Result<(KvNamespace, Placement), String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let title = title.trim();
        if title.is_empty() || title.len() > 64 {
            return Err("namespace title must be 1..=64 characters".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if idx.namespaces.values().any(|n| n.title == title && n.owner == owner) {
            return Err(format!("KV namespace '{title}' already exists"));
        }
        if let (Some(_), Some(limits)) = (&owner, self.limits.get()) {
            let max = limits().kv_namespaces;
            crate::workers::quota::Quota::KvNamespaces.within(self.usage_in(&idx, owner.as_deref(), None).0 + 1, max)?;
        }
        let ts = now_iso();
        let sync = self.stamp(&mut idx, false);
        let ns = KvNamespace {
            id: new_id(),
            title: title.to_string(),
            owner,
            created_on: ts.clone(),
            modified_on: ts,
            sync,
        };
        let placement = Placement { node: primary.to_string(), term: 1, sync: self.stamp(&mut idx, false), ..Default::default() };
        idx.ns_tombstones.remove(&ns.id);
        idx.namespaces.insert(ns.id.clone(), ns.clone());
        idx.placements.insert(ns.id.clone(), placement.clone());
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        Ok((ns, placement))
    }

    pub fn rename_namespace(&self, id: &str, title: &str) -> Result<KvNamespace, String> {
        if let Some((f, leader)) = self.leader_route() {
            match self.sent(&f, &leader, json!({ "store": "kv", "op": "rename_ns", "ns_id": id, "title": title }))? {
                Some(v) => {
                    self.adopt(&v);
                    return serde_json::from_value(v["namespace"].clone()).map_err(|e| e.to_string());
                }
                None => {}
            }
        }
        self.rename_here(id, title)
    }

    fn rename_here(&self, id: &str, title: &str) -> Result<KvNamespace, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let title = title.trim();
        if title.is_empty() || title.len() > 64 {
            return Err("namespace title must be 1..=64 characters".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        let Some(owner) = idx.namespaces.get(id).map(|n| n.owner.clone()) else {
            return Err("namespace not found".into());
        };
        if idx.namespaces.values().any(|n| n.id != id && n.title == title && n.owner == owner) {
            return Err(format!("KV namespace '{title}' already exists"));
        }
        let sync = self.stamp(&mut idx, false);
        let ns = idx.namespaces.get_mut(id).unwrap();
        ns.title = title.to_string();
        ns.modified_on = now_iso();
        ns.sync = sync;
        let out = ns.clone();
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        Ok(out)
    }

    pub fn delete_namespace(&self, id: &str) -> Result<(), String> {
        if let Some((f, leader)) = self.leader_route() {
            match self.sent(&f, &leader, json!({ "store": "kv", "op": "delete_ns", "ns_id": id }))? {
                Some(v) => {
                    self.adopt(&v);
                    return Ok(());
                }
                None => {}
            }
        }
        self.delete_ns_here(id).map(|_| ())
    }

    fn delete_ns_here(&self, id: &str) -> Result<SyncMeta, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if idx.namespaces.remove(id).is_none() {
            return Err("namespace not found".into());
        }
        let tomb = self.stamp(&mut idx, true);
        idx.ns_tombstones.insert(id.to_string(), tomb.clone());
        idx.entries.remove(id);
        idx.entry_tombstones.remove(id);
        idx.swept.remove(id);
        idx.placements.remove(id);
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        if let Some(dir) = &self.dir {
            if is_valid_id(id) {
                let _ = std::fs::remove_dir_all(dir.join("blobs").join(id));
            }
        } else {
            self.mem_blobs.lock().unwrap().drop_namespace(id);
        }
        Ok(tomb)
    }

    // ---- Key-Value Operations ----

    pub fn get_with_metadata(&self, ns_id: &str, key: &str) -> Result<Option<(Bytes, Option<Value>)>, String> {
        validate_key(key)?;
        let now = now_secs();
        let entry = {
            let idx = self.index.lock().unwrap();
            if !idx.namespaces.contains_key(ns_id) {
                return Err(format!("KV namespace '{ns_id}' not found"));
            }
            idx.entries.get(ns_id).and_then(|m| m.get(key)).cloned()
        };
        let Some(entry) = entry else {
            return Ok(self.ask_primary(ns_id, key));
        };
        if entry.expiration.is_some_and(|exp| exp <= now) {
            return Ok(None);
        }
        let Some(bytes) = self.read_blob(ns_id, key)? else {
            // (let go of here for want of room: see `MemBlobs`)
            return Ok(if self.dir.is_none() { self.ask_primary(ns_id, key) } else { None });
        };
        Ok(Some((bytes, entry.metadata)))
    }

    pub fn put(
        &self,
        ns_id: &str,
        key: &str,
        value: &[u8],
        expiration: Option<u64>,
        expiration_ttl: Option<u64>,
        metadata: Option<Value>,
    ) -> Result<(), String> {
        validate_put(key, value, metadata.as_ref())?;
        let exp = match (expiration, expiration_ttl) {
            (Some(_), Some(_)) => return Err("cannot specify both expiration and expirationTtl".into()),
            (Some(e), None) => Some(e),
            (None, Some(ttl)) => {
                if ttl < MIN_TTL_SECS {
                    return Err(format!("expirationTtl must be >= {MIN_TTL_SECS} seconds"));
                }
                Some(now_secs().saturating_add(ttl))
            }
            (None, None) => None,
        };
        if let Some((f, primary)) = self.primary_route(ns_id) {
            let req = json!({
                "store": "kv", "op": "put", "ns_id": ns_id, "key": key,
                "value_b64": B64.encode(value), "expiration": exp, "metadata": metadata,
            });
            if let Some(v) = self.sent(&f, &primary, req)? {
                let sync: SyncMeta = serde_json::from_value(v["sync"].clone()).map_err(|e| e.to_string())?;
                let entry = KvSyncEntry { ns_id: ns_id.into(), key: key.into(), expiration: exp, metadata, value_b64: B64.encode(value), sync };
                self.adopt(&json!({ "delta": { "entries": [entry] } }));
                return Ok(());
            }
        }
        self.put_here(ns_id, key, value, exp, metadata)?;
        self.durable()
    }

    fn put_here(&self, ns_id: &str, key: &str, value: &[u8], exp: Option<u64>, metadata: Option<Value>) -> Result<SyncMeta, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let _w = self.write_lock.lock().unwrap();
        {
            let idx = self.index.lock().unwrap();
            let Some(ns) = idx.namespaces.get(ns_id) else {
                return Err(format!("KV namespace '{ns_id}' not found"));
            };
            // a user's account keeps its keys and bytes within its quotas
            if let (Some(owner), Some(limits)) = (ns.owner.as_deref(), self.limits.get()) {
                let l = limits();
                let (_, keys, bytes) = self.usage_in(&idx, Some(owner), Some((ns_id, key)));
                crate::workers::quota::Quota::KvKeys.within(keys + 1, l.kv_keys)?;
                crate::workers::quota::Quota::KvBytes.within(bytes + value.len() as u64, l.kv_bytes)?;
            }
        }
        self.write_blob(ns_id, key, value)?;
        let mut idx = self.index.lock().unwrap().clone();
        let sync = self.stamp(&mut idx, false);
        if let Some(tombs) = idx.entry_tombstones.get_mut(ns_id) {
            tombs.remove(key);
        }
        idx.entries.entry(ns_id.to_string()).or_default().insert(
            key.to_string(),
            KvEntryMeta {
                key: key.to_string(),
                expiration: exp,
                metadata,
                size: Some(value.len() as u64),
                sync: sync.clone(),
            },
        );
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        Ok(sync)
    }

    pub fn delete(&self, ns_id: &str, key: &str) -> Result<(), String> {
        validate_key(key)?;
        if let Some((f, primary)) = self.primary_route(ns_id) {
            if let Some(v) = self.sent(&f, &primary, json!({ "store": "kv", "op": "delete", "ns_id": ns_id, "key": key }))? {
                let tomb: SyncMeta = serde_json::from_value(v["sync"].clone()).map_err(|e| e.to_string())?;
                self.adopt(&json!({ "delta": { "entry_tombstones": [[ns_id, key, tomb]] } }));
                return Ok(());
            }
        }
        self.delete_here(ns_id, key)?;
        self.durable()
    }

    /// Drops, on this node only, the keys that expired more than
    /// [`EXPIRED_GRACE_SECS`] ago, with their values; answers how many.
    /// Every node sees the same expiration and drops them by itself, so
    /// nothing is stamped or passed on, and a copy that comes back with a
    /// delta is not taken in (see `apply_delta`). Without this, keys written
    /// with a TTL (sessions, sign-in codes) stayed in the index for good and
    /// every write rewrote an index that only grew.
    pub fn sweep_expired(&self) -> usize {
        let now = now_secs();
        let cutoff = now.saturating_sub(EXPIRED_GRACE_SECS);
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        let mut gone: Vec<(String, String, SyncMeta)> = Vec::new();
        for (ns_id, entries) in idx.entries.iter_mut() {
            entries.retain(|key, e| {
                let keep = !e.expiration.is_some_and(|exp| exp <= cutoff);
                if !keep {
                    gone.push((ns_id.clone(), key.clone(), e.sync.clone()));
                }
                keep
            });
        }
        let trimmed = trim_stamps(&mut idx, now);
        if gone.is_empty() && !trimmed {
            return 0;
        }
        idx.entries.retain(|_, m| !m.is_empty());
        for (ns_id, key, sync) in &gone {
            idx.swept.entry(ns_id.clone()).or_default().insert(key.clone(), (sync.clone(), now));
        }
        trim_stamps(&mut idx, now);
        if let Err(e) = self.save_index_snapshot(&idx) {
            tracing::warn!("kv: expired keys not dropped, the index could not be saved: {e}");
            return 0;
        }
        *self.index.lock().unwrap() = idx;
        for (ns_id, key, _) in &gone {
            self.remove_blob(ns_id, key);
        }
        gone.len()
    }

    fn delete_here(&self, ns_id: &str, key: &str) -> Result<SyncMeta, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        if !idx.namespaces.contains_key(ns_id) {
            return Err(format!("KV namespace '{ns_id}' not found"));
        }
        idx.entries.get_mut(ns_id).and_then(|m| m.remove(key));
        let tomb = self.stamp(&mut idx, true);
        idx.entry_tombstones.entry(ns_id.to_string()).or_default().insert(key.to_string(), tomb.clone());
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        self.remove_blob(ns_id, key);
        Ok(tomb)
    }

    /// How many entries of a namespace have not expired.
    pub fn live_count(&self, ns_id: &str) -> Result<usize, String> {
        let now = now_secs();
        let idx = self.index.lock().unwrap();
        if !idx.namespaces.contains_key(ns_id) {
            return Err(format!("KV namespace '{ns_id}' not found"));
        }
        Ok(idx.entries.get(ns_id).map_or(0, |m| m.values().filter(|e| !e.expiration.is_some_and(|exp| exp <= now)).count()))
    }

    /// Make the namespace `to` hold what `from` holds: every entry of `to`
    /// is deleted, then every entry of `from` that has not expired is put
    /// there with its value, expiration and metadata. Each change is
    /// stamped like a single put or delete, so it replicates the same way;
    /// the index is written once. `from` is only read. The number of
    /// entries copied.
    pub fn copy_namespace(&self, from: &str, to: &str) -> Result<usize, String> {
        // made by the primary of `to`, from what it holds of `from`
        if let Some((f, primary)) = self.primary_route(to) {
            if let Some(v) = self.sent(&f, &primary, json!({ "store": "kv", "op": "copy_ns", "from": from, "to": to }))? {
                return Ok(v["copied"].as_u64().unwrap_or(0) as usize);
            }
        }
        let copied = self.copy_here(from, to)?;
        self.durable()?;
        Ok(copied)
    }

    fn copy_here(&self, from: &str, to: &str) -> Result<usize, String> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err("read-only accelerate node".into());
        }
        if from == to {
            return Err("a namespace cannot be copied into itself".into());
        }
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        for id in [from, to] {
            if !idx.namespaces.contains_key(id) {
                return Err(format!("KV namespace '{id}' not found"));
            }
        }
        let now = now_secs();
        let source: Vec<KvEntryMeta> = idx
            .entries
            .get(from)
            .map(|m| m.values().filter(|e| !e.expiration.is_some_and(|exp| exp <= now)).cloned().collect())
            .unwrap_or_default();
        let mut copied: Vec<(KvEntryMeta, Bytes)> = Vec::with_capacity(source.len());
        for e in source {
            // an entry whose value is gone is not there for a reader either
            if let Some(bytes) = self.read_blob(from, &e.key)? {
                copied.push((e, bytes));
            }
        }
        let old_keys: Vec<String> = idx.entries.get(to).map(|m| m.keys().cloned().collect()).unwrap_or_default();
        for key in &old_keys {
            idx.entries.get_mut(to).and_then(|m| m.remove(key));
            let tomb = self.stamp(&mut idx, true);
            idx.entry_tombstones.entry(to.to_string()).or_default().insert(key.clone(), tomb);
        }
        for (e, bytes) in &copied {
            self.write_blob(to, &e.key, bytes)?;
            let sync = self.stamp(&mut idx, false);
            if let Some(tombs) = idx.entry_tombstones.get_mut(to) {
                tombs.remove(&e.key);
            }
            idx.entries.entry(to.to_string()).or_default().insert(
                e.key.clone(),
                KvEntryMeta { key: e.key.clone(), expiration: e.expiration, metadata: e.metadata.clone(), size: e.size, sync },
            );
        }
        self.save_index_snapshot(&idx)?;
        *self.index.lock().unwrap() = idx;
        for key in old_keys.iter().filter(|k| !copied.iter().any(|(e, _)| &e.key == *k)) {
            self.remove_blob(to, key);
        }
        Ok(copied.len())
    }

    pub fn list(
        &self,
        ns_id: &str,
        prefix: Option<&str>,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Value, String> {
        let now = now_secs();
        let limit = limit.unwrap_or(DEFAULT_LIST_LIMIT).clamp(1, DEFAULT_LIST_LIMIT);
        let idx = self.index.lock().unwrap();
        if !idx.namespaces.contains_key(ns_id) {
            return Err(format!("KV namespace '{ns_id}' not found"));
        }
        let mut keys: Vec<Value> = Vec::new();
        let mut next_cursor: Option<String> = None;
        if let Some(map) = idx.entries.get(ns_id) {
            let iter = match cursor {
                Some(c) if !c.is_empty() => map.range::<str, _>((std::ops::Bound::Excluded(c), std::ops::Bound::Unbounded)),
                _ => map.range::<str, _>(..),
            };
            for (k, entry) in iter {
                if let Some(pfx) = prefix {
                    if !k.starts_with(pfx) {
                        continue;
                    }
                }
                if entry.expiration.is_some_and(|e| e <= now) {
                    continue;
                }
                if keys.len() >= limit {
                    next_cursor = keys.last().and_then(|v| v["name"].as_str()).map(String::from);
                    break;
                }
                let mut item = json!({ "name": k });
                if let Some(exp) = entry.expiration {
                    item["expiration"] = json!(exp);
                }
                if let Some(meta) = &entry.metadata {
                    item["metadata"] = meta.clone();
                }
                keys.push(item);
            }
        }
        let list_complete = next_cursor.is_none();
        let mut out = json!({
            "keys": keys,
            "list_complete": list_complete,
        });
        if let Some(c) = next_cursor {
            out["cursor"] = json!(c);
        }
        Ok(out)
    }
}

/// Bytes of values one delta takes along (at least one value).
const DELTA_BYTES: usize = 16 << 20;

impl KvStore {
    /// The delta since `since_rev` (crate::sync::SyncProvider); with `own`,
    /// past a full resync, only what that node wrote (crate::sync::written_by).
    /// What goes out is picked under the lock and the values read after it,
    /// so that a small delta neither copies the whole index nor holds up writes.
    fn export_of(&self, since_rev: u64, peer_epoch: Option<&str>, own: Option<&str>) -> Result<DomainDelta, String> {
        let mut payload = KvDeltaPayload::default();
        let mut wanted: Vec<(String, String, Option<u64>, Option<Value>, SyncMeta)> = Vec::new();
        let (epoch, mut to_rev, full_resync) = {
            let idx = self.index.lock().unwrap();
            let full_resync = peer_epoch != Some(idx.epoch.as_str()) || since_rev == 0 || since_rev > idx.local_rev;
            let threshold = if full_resync { 0 } else { since_rev };
            let own = own.filter(|_| !full_resync);
            let fresh = |m: &SyncMeta| full_resync || (m.local_rev > threshold && crate::sync::written_by(m, own));
            payload.namespaces = idx.namespaces.values().filter(|ns| fresh(&ns.sync)).cloned().collect();
            payload.ns_tombstones = idx.ns_tombstones.iter().filter(|(_, t)| fresh(t)).map(|(id, t)| (id.clone(), t.clone())).collect();
            for (ns_id, entries) in &idx.entries {
                for (k, entry) in entries {
                    if fresh(&entry.sync) {
                        wanted.push((ns_id.clone(), k.clone(), entry.expiration, entry.metadata.clone(), entry.sync.clone()));
                    }
                }
            }
            for (ns_id, tombs) in &idx.entry_tombstones {
                for (k, t) in tombs {
                    if fresh(t) {
                        payload.entry_tombstones.push((ns_id.clone(), k.clone(), t.clone()));
                    }
                }
            }
            // what was dropped for having expired: its stamp alone, for a peer that did not
            // hear of the value while it lived and may hold an older one that has not
            // expired (the peers that did hear of it are past this revision)
            for (ns_id, keys) in &idx.swept {
                for (key, (sync, _)) in keys {
                    let newer = idx.entries.get(ns_id).is_some_and(|m| m.contains_key(key)) || idx.entry_tombstones.get(ns_id).is_some_and(|m| m.contains_key(key));
                    if fresh(sync) && !newer {
                        payload.entries.push(KvSyncEntry { ns_id: ns_id.clone(), key: key.clone(), expiration: Some(SWEPT_EXPIRATION), metadata: None, value_b64: String::new(), sync: sync.clone() });
                    }
                }
            }
            payload.placements = idx.placements.iter().filter(|(_, p)| fresh(&p.sync)).map(|(id, p)| (id.clone(), p.clone())).collect();
            (idx.epoch.clone(), idx.local_rev, full_resync)
        };
        // What is sent at once has an end: the values in the order they were
        // written here, as far as there is room for them, and the peer, which
        // is told it got no further than that, asks for the rest next.
        wanted.sort_by_key(|(.., sync)| sync.local_rev);
        let mut room = DELTA_BYTES;
        let mut first = true;
        for (ns_id, key, expiration, metadata, sync) in wanted {
            // a value written again since it was picked is newer than its stamp here: it
            // goes out with the next delta, under its own stamp, so this one is left out
            // rather than sent with a value it was not stamped for
            let still = {
                let idx = self.index.lock().unwrap();
                idx.entries.get(&ns_id).and_then(|m| m.get(&key)).is_some_and(|e| e.sync == sync)
            };
            if !still {
                continue;
            }
            if let Ok(Some(bytes)) = self.read_blob(&ns_id, &key) {
                if bytes.len() > room && !first {
                    to_rev = sync.local_rev.saturating_sub(1);
                    break;
                }
                (room, first) = (room.saturating_sub(bytes.len() + 128), false);
                payload.entries.push(KvSyncEntry { ns_id, key, expiration, metadata, value_b64: B64.encode(&bytes), sync });
            }
        }
        Ok(DomainDelta {
            domain: "kv".into(),
            epoch,
            from_rev: if full_resync { 0 } else { since_rev },
            to_rev,
            full_resync,
            payload: serde_json::to_value(payload).map_err(|e| e.to_string())?,
        })
    }
}

impl SyncProvider for KvStore {
    fn domain(&self) -> &'static str {
        "kv"
    }

    fn current_rev(&self) -> u64 {
        self.index.lock().unwrap().local_rev
    }

    fn epoch(&self) -> String {
        self.index.lock().unwrap().epoch.clone()
    }

    fn export_since(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        self.export_of(since_rev, peer_epoch, None)
    }

    fn export_own_since(&self, since_rev: u64, peer_epoch: Option<&str>, me: &str) -> Result<DomainDelta, String> {
        self.export_of(since_rev, peer_epoch, Some(me))
    }

    fn merge_delta(&self, delta: &DomainDelta, clock: &HlcClock) -> Result<bool, String> {
        if delta.domain != "kv" {
            return Err("wrong domain for KvStore".into());
        }
        let payload = KvDeltaPayload::deserialize(&delta.payload).map_err(|e| e.to_string())?;
        let _w = self.write_lock.lock().unwrap();
        let mut idx = self.index.lock().unwrap().clone();
        let mut changed = false;

        let now_ms = unix_ms();
        let observe = |m: &mut SyncMeta| {
            m.clamp_skew(now_ms);
            clock.observe(m.updated_ms, m.seq);
        };

        for mut ns in payload.namespaces {
            if !is_valid_id(&ns.id) {
                continue;
            }
            observe(&mut ns.sync);
            let tomb = idx.ns_tombstones.get(&ns.id);
            if tomb.is_some_and(|t| !ns.sync.wins_over(t)) {
                continue;
            }
            let cur = idx.namespaces.get(&ns.id).map(|x| &x.sync);
            if cur.is_none_or(|c| ns.sync.wins_over(c)) {
                idx.local_rev = idx.local_rev.saturating_add(1);
                ns.sync.local_rev = idx.local_rev;
                idx.ns_tombstones.remove(&ns.id);
                idx.namespaces.insert(ns.id.clone(), ns);
                changed = true;
            }
        }

        for (id, mut tomb) in payload.ns_tombstones {
            if !is_valid_id(&id) {
                continue;
            }
            tomb.deleted = true;
            observe(&mut tomb);
            let cur_live = idx.namespaces.get(&id).map(|x| &x.sync);
            let cur_tomb = idx.ns_tombstones.get(&id);
            let wins_live = cur_live.is_none_or(|c| tomb.wins_over(c));
            let wins_tomb = cur_tomb.is_none_or(|c| tomb.wins_over(c));
            if wins_live && wins_tomb {
                idx.local_rev = idx.local_rev.saturating_add(1);
                tomb.local_rev = idx.local_rev;
                // kept even when there was nothing here to remove: it is passed on, and
                // keeps an older copy from coming back
                idx.namespaces.remove(&id);
                changed = true;
                idx.entries.remove(&id);
                idx.entry_tombstones.remove(&id);
                idx.swept.remove(&id);
                idx.placements.remove(&id);
                idx.ns_tombstones.insert(id.clone(), tomb);
                if let Some(dir) = &self.dir {
                    let _ = std::fs::remove_dir_all(dir.join("blobs").join(&id));
                } else {
                    self.mem_blobs.lock().unwrap().drop_namespace(&id);
                }
            }
        }

        for (id, mut p) in payload.placements {
            if !is_valid_id(&id) || idx.ns_tombstones.contains_key(&id) {
                continue;
            }
            observe(&mut p.sync);
            if idx.placements.get(&id).is_none_or(|cur| p.wins_over(cur)) {
                idx.local_rev = idx.local_rev.saturating_add(1);
                p.sync.local_rev = idx.local_rev;
                idx.placements.insert(id, p);
                changed = true;
            }
        }

        for mut e in payload.entries {
            if !is_valid_id(&e.ns_id) {
                continue;
            }
            observe(&mut e.sync);
            if !idx.namespaces.contains_key(&e.ns_id) {
                continue;
            }
            let tomb = idx.entry_tombstones.get(&e.ns_id).and_then(|m| m.get(&e.key));
            if tomb.is_some_and(|t| !e.sync.wins_over(t)) {
                continue;
            }
            // a value older than one dropped here for having expired does not come back
            let swept = idx.swept.get(&e.ns_id).and_then(|m| m.get(&e.key));
            if swept.is_some_and(|(m, _)| !e.sync.wins_over(m)) {
                continue;
            }
            let cur = idx.entries.get(&e.ns_id).and_then(|m| m.get(&e.key)).map(|x| &x.sync);
            if cur.is_none_or(|c| e.sync.wins_over(c)) {
                // newer, but long expired: what this node holds of the key is out of date
                // all the same, so it goes, and the newer stamp is kept (as sweep_expired does)
                if e.expiration.is_some_and(|exp| exp <= now_secs().saturating_sub(EXPIRED_GRACE_SECS)) {
                    if idx.entries.get_mut(&e.ns_id).and_then(|m| m.remove(&e.key)).is_some() {
                        self.remove_blob(&e.ns_id, &e.key);
                    }
                    idx.local_rev = idx.local_rev.saturating_add(1);
                    e.sync.local_rev = idx.local_rev;
                    idx.swept.entry(e.ns_id.clone()).or_default().insert(e.key.clone(), (e.sync.clone(), now_secs()));
                    changed = true;
                    continue;
                }
                // one value that cannot be read holds up none of the others
                let Ok(bytes) = B64.decode(&e.value_b64) else {
                    tracing::warn!("kv sync: value of a key in namespace {} cannot be read: left out", e.ns_id);
                    continue;
                };
                self.write_blob(&e.ns_id, &e.key, &bytes)?;
                idx.local_rev = idx.local_rev.saturating_add(1);
                e.sync.local_rev = idx.local_rev;
                if let Some(tombs) = idx.entry_tombstones.get_mut(&e.ns_id) {
                    tombs.remove(&e.key);
                }
                idx.entries.entry(e.ns_id).or_default().insert(
                    e.key.clone(),
                    KvEntryMeta {
                        key: e.key,
                        expiration: e.expiration,
                        metadata: e.metadata,
                        size: Some(bytes.len() as u64),
                        sync: e.sync,
                    },
                );
                changed = true;
            }
        }

        for (ns_id, key, mut tomb) in payload.entry_tombstones {
            if !is_valid_id(&ns_id) {
                continue;
            }
            tomb.deleted = true;
            observe(&mut tomb);
            let cur_live = idx.entries.get(&ns_id).and_then(|m| m.get(&key)).map(|x| &x.sync);
            let cur_tomb = idx.entry_tombstones.get(&ns_id).and_then(|m| m.get(&key));
            if cur_live.is_none_or(|c| tomb.wins_over(c)) && cur_tomb.is_none_or(|c| tomb.wins_over(c)) {
                idx.local_rev = idx.local_rev.saturating_add(1);
                tomb.local_rev = idx.local_rev;
                idx.entries.get_mut(&ns_id).and_then(|m| m.remove(&key));
                changed = true;
                idx.entry_tombstones.entry(ns_id.clone()).or_default().insert(key.clone(), tomb);
                self.remove_blob(&ns_id, &key);
            }
        }

        if changed {
            self.save_index_snapshot(&idx)?;
            *self.index.lock().unwrap() = idx;
        }
        Ok(changed)
    }
}

// ---- Worker Host Functions ----

#[derive(Deserialize)]
struct KvGetReq {
    ns_id: String,
    keys: Vec<String>,
}

#[derive(Deserialize)]
struct KvPutReq {
    ns_id: String,
    key: String,
    value_b64: String,
    expiration: Option<u64>,
    #[serde(rename = "expirationTtl")]
    expiration_ttl: Option<u64>,
    metadata: Option<Value>,
}

#[derive(Deserialize)]
struct KvDelReq {
    ns_id: String,
    key: String,
}

#[derive(Deserialize)]
struct KvListReq {
    ns_id: String,
    prefix: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

pub fn host_kv_get(
    kv: &Arc<KvStore>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: KvGetReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let kv = kv.clone();
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let mut items = Vec::with_capacity(req.keys.len());
            for k in req.keys {
                match kv.get_with_metadata(&req.ns_id, &k)? {
                    Some((bytes, metadata)) => items.push(json!({
                        "key": k,
                        "value_b64": B64.encode(&bytes),
                        "metadata": metadata,
                    })),
                    None => items.push(json!({
                        "key": k,
                        "value_b64": Value::Null,
                        "metadata": Value::Null,
                    })),
                }
            }
            Ok(serde_json::to_string(&items).unwrap_or_else(|_| "[]".into()))
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

pub fn host_kv_put(
    kv: &Arc<KvStore>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: KvPutReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let bytes = B64.decode(&req.value_b64).map_err(|e| e.to_string())?;
    let kv = kv.clone();
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            kv.put(&req.ns_id, &req.key, &bytes, req.expiration, req.expiration_ttl, req.metadata)?;
            Ok("true".into())
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

pub fn host_kv_delete(
    kv: &Arc<KvStore>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: KvDelReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let kv = kv.clone();
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            kv.delete(&req.ns_id, &req.key)?;
            Ok("true".into())
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

pub fn host_kv_list(
    kv: &Arc<KvStore>,
    runtime: &tokio::runtime::Handle,
    arg_json: &str,
) -> Result<String, String> {
    let req: KvListReq = serde_json::from_str(arg_json).map_err(|e| e.to_string())?;
    let kv = kv.clone();
    runtime.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let v = kv.list(&req.ns_id, req.prefix.as_deref(), req.limit, req.cursor.as_deref())?;
            Ok(v.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_kv_directory_is_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fucf-kv-mode-{}", uuid::Uuid::new_v4().simple()));
        let _kv = KvStore::open(dir.clone(), Arc::new(HlcClock::default()), "au".into()).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keys_long_expired_are_dropped_and_not_taken_in_again() {
        let clk = Arc::new(HlcClock::default());
        let a = KvStore::open_ephemeral_writable(clk.clone(), "au".into());
        let ns = a.create_namespace("sessions").unwrap();
        a.put(&ns.id, "old", b"1", None, Some(3600), None).unwrap();
        a.put(&ns.id, "just", b"2", None, Some(3600), None).unwrap();
        a.put(&ns.id, "keep", b"3", None, None, None).unwrap();
        let backdate = |kv: &KvStore, key: &str, by: u64| {
            let mut idx = kv.index.lock().unwrap();
            idx.entries.get_mut(&ns.id).unwrap().get_mut(key).unwrap().expiration = Some(now_secs() - by);
        };
        // one expired long ago, one only a moment ago (clocks may differ a little)
        backdate(&a, "old", EXPIRED_GRACE_SECS + 60);
        backdate(&a, "just", 60);
        let full = a.export_since(0, None).unwrap();
        assert_eq!(a.sweep_expired(), 1);
        assert_eq!(a.sweep_expired(), 0, "nothing left to drop");
        let idx = a.index.lock().unwrap().clone();
        let keys: Vec<_> = idx.entries[&ns.id].keys().cloned().collect();
        assert_eq!(keys, vec!["just".to_string(), "keep".to_string()]);
        assert!(idx.entry_tombstones.get(&ns.id).is_none_or(|t| t.is_empty()), "no tombstone: nothing to pass on");
        assert!(!a.mem_blobs.lock().unwrap().contains_key(&(ns.id.clone(), "old".to_string())), "its value is gone too");
        assert!(a.get_with_metadata(&ns.id, "keep").unwrap().is_some());

        // a peer that still sends the long-expired key does not bring it back
        let b = KvStore::open_ephemeral_writable(Arc::new(HlcClock::default()), "eu".into());
        b.merge_delta(&full, &clk).unwrap();
        let idx = b.index.lock().unwrap().clone();
        assert!(!idx.entries[&ns.id].contains_key("old"));
        assert!(idx.entries[&ns.id].contains_key("just") && idx.entries[&ns.id].contains_key("keep"));

        // a node that still holds an older value of a key that has since expired long
        // ago does not keep serving that older value, and does not take it back
        let c = KvStore::open_ephemeral_writable(Arc::new(HlcClock::default()), "us".into());
        let ns2 = a.create_namespace("codes").unwrap();
        a.put(&ns2.id, "k", b"v1", None, None, None).unwrap();
        c.merge_delta(&a.export_since(0, None).unwrap(), &clk).unwrap();
        let older = a.export_since(0, None).unwrap();
        a.put(&ns2.id, "k", b"v2", None, Some(3600), None).unwrap();
        {
            let mut idx = a.index.lock().unwrap();
            idx.entries.get_mut(&ns2.id).unwrap().get_mut("k").unwrap().expiration = Some(now_secs() - EXPIRED_GRACE_SECS - 60);
        }
        c.merge_delta(&a.export_since(0, None).unwrap(), &clk).unwrap();
        assert!(c.get_with_metadata(&ns2.id, "k").unwrap().is_none(), "v1 is gone");
        assert!(!c.index.lock().unwrap().entries.get(&ns2.id).is_some_and(|m| m.contains_key("k")));
        c.merge_delta(&older, &clk).unwrap();
        assert!(!c.index.lock().unwrap().entries.get(&ns2.id).is_some_and(|m| m.contains_key("k")), "the older value does not come back");
        // the same on the node that swept it
        assert_eq!(a.sweep_expired(), 1);
        a.merge_delta(&older, &clk).unwrap();
        assert!(!a.index.lock().unwrap().entries.get(&ns2.id).is_some_and(|m| m.contains_key("k")));
    }

    #[test]
    fn the_stamps_of_gone_keys_stay_few() {
        let a = KvStore::open_ephemeral_writable(Arc::new(HlcClock::default()), "au".into());
        let ns = a.create_namespace("sessions").unwrap();
        for i in 0..STAMPS_KEPT + 20 {
            a.put(&ns.id, &format!("begun{i}"), b"1", None, Some(60), None).unwrap();
            a.put(&ns.id, &format!("done{i}"), b"1", None, Some(60), None).unwrap();
            a.delete(&ns.id, &format!("done{i}")).unwrap();
        }
        let now = now_secs();
        let age = |by: u64| {
            let mut idx = a.index.lock().unwrap();
            idx.entries.get_mut(&ns.id).into_iter().flat_map(|m| m.values_mut()).for_each(|e| e.expiration = Some(now - EXPIRED_GRACE_SECS - 60));
            idx.entry_tombstones.get_mut(&ns.id).into_iter().flat_map(|m| m.values_mut()).enumerate().for_each(|(i, t)| t.updated_ms = (now - by - i as u64) * 1000);
        };
        let kept = || {
            let idx = a.index.lock().unwrap();
            (idx.swept.get(&ns.id).map_or(0, |m| m.len()), idx.entry_tombstones.get(&ns.id).map_or(0, |m| m.len()))
        };
        age(0);
        assert_eq!(a.sweep_expired(), STAMPS_KEPT + 20);
        assert_eq!(kept(), (STAMPS_KEPT, STAMPS_KEPT + 20), "peers may still be hearing of what was deleted just now");
        age(STAMP_SAFE_SECS + 60);
        a.sweep_expired();
        assert_eq!(kept(), (STAMPS_KEPT, STAMPS_KEPT));
        assert!(a.index.lock().unwrap().entry_tombstones[&ns.id].values().all(|t| t.updated_ms / 1000 > now - STAMP_SAFE_SECS - 61 - STAMPS_KEPT as u64), "the newest stay");
        age(SWEPT_KEPT_SECS + 60);
        a.sweep_expired();
        assert_eq!(kept().1, 0);
        // a key that was deleted can be written again
        a.put(&ns.id, "done1", b"2", None, None, None).unwrap();
        assert_eq!(&a.get_with_metadata(&ns.id, "done1").unwrap().unwrap().0[..], b"2");
    }

    #[test]
    fn a_node_that_was_away_while_a_value_lived_and_expired_drops_its_older_one() {
        let clk = Arc::new(HlcClock::default());
        let open = |name: &str| KvStore::open_ephemeral_writable(Arc::new(HlcClock::default()), name.into());
        let (a, away, next) = (KvStore::open_ephemeral_writable(clk.clone(), "au".into()), open("us2"), open("us3"));
        let ns = a.create_namespace("flags").unwrap();
        a.put(&ns.id, "k", b"for good", None, None, None).unwrap();
        a.put(&ns.id, "back", b"for good", None, None, None).unwrap();
        for kv in [&away, &next] {
            kv.merge_delta(&a.export_since(0, None).unwrap(), &clk).unwrap();
        }
        let (epoch, seen) = (a.epoch(), a.current_rev());
        // written again with a lifetime while `away` is not there, expired, and dropped
        for key in ["k", "back"] {
            a.put(&ns.id, key, b"for an hour", None, Some(3600), None).unwrap();
            a.index.lock().unwrap().entries.get_mut(&ns.id).unwrap().get_mut(key).unwrap().expiration = Some(now_secs() - EXPIRED_GRACE_SECS - 60);
        }
        assert_eq!(a.sweep_expired(), 2);
        // one of them is written once more after that: the new value is what counts
        a.put(&ns.id, "back", b"again", None, None, None).unwrap();

        // it comes back and asks for what is new since then
        let delta = a.export_since(seen, Some(&epoch)).unwrap();
        assert!(!delta.full_resync);
        assert!(away.merge_delta(&delta, &clk).unwrap());
        assert!(away.get_with_metadata(&ns.id, "k").unwrap().is_none(), "the value it held is out of date");
        assert_eq!(&away.get_with_metadata(&ns.id, "back").unwrap().unwrap().0[..], b"again");
        assert!(!away.merge_delta(&delta, &clk).unwrap(), "told once is enough");
        // and passes it on to a node that hears of it only from there
        next.merge_delta(&away.export_since(0, None).unwrap(), &clk).unwrap();
        assert!(next.get_with_metadata(&ns.id, "k").unwrap().is_none());
        // a peer that is up to date is sent nothing
        let none: KvDeltaPayload = serde_json::from_value(a.export_since(a.current_rev(), Some(&epoch)).unwrap().payload).unwrap();
        assert!(none.entries.is_empty());
        // a namespace that is deleted leaves no stamps behind
        a.delete_namespace(&ns.id).unwrap();
        assert!(a.index.lock().unwrap().swept.is_empty());
    }

    #[test]
    fn a_kv_push_carries_only_what_the_node_wrote_and_tombstones_are_kept() {
        let clk_a = Arc::new(HlcClock::default());
        let clk_b = Arc::new(HlcClock::default());
        let a = KvStore::open_ephemeral_writable(clk_a.clone(), "au".into());
        let b = KvStore::open_ephemeral_writable(clk_b.clone(), "eu".into());
        let ns = a.create_namespace("sessions").unwrap();
        a.put(&ns.id, "mine", b"1", None, None, None).unwrap();
        assert!(b.merge_delta(&a.export_since(0, None).unwrap(), &clk_b).unwrap());
        let ep = b.epoch();
        let before = b.current_rev();

        // a key b took from a, and one it wrote
        a.put(&ns.id, "theirs", b"2", None, None, None).unwrap();
        assert!(b.merge_delta(&a.export_since(0, None).unwrap(), &clk_b).unwrap());
        b.put(&ns.id, "own", b"3", None, None, None).unwrap();
        let pushed = b.export_own_since(before, Some(&ep), "eu").unwrap();
        let p = KvDeltaPayload::deserialize(&pushed.payload).unwrap();
        assert_eq!(p.entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(), vec!["own"]);
        let pulled = KvDeltaPayload::deserialize(&b.export_since(before, Some(&ep)).unwrap().payload).unwrap();
        assert_eq!(pulled.entries.len(), 2);

        // a delete of a key this node never had is kept and passed on all the same
        let c = KvStore::open_ephemeral_writable(Arc::new(HlcClock::default()), "us".into());
        assert!(c.merge_delta(&a.export_since(0, None).unwrap(), &clk_b).unwrap());
        let c_rev = c.current_rev();
        a.put(&ns.id, "brief", b"x", None, None, None).unwrap();
        a.delete(&ns.id, "brief").unwrap();
        let only_tomb = a.export_since(0, None).unwrap();
        assert!(c.merge_delta(&only_tomb, &clk_b).unwrap());
        let out = KvDeltaPayload::deserialize(&c.export_since(c_rev, Some(&c.epoch())).unwrap().payload).unwrap();
        assert!(out.entry_tombstones.iter().any(|(_, k, _)| k == "brief"));

        // a value that cannot be read is left out; the rest is taken
        let mut bad = a.export_since(0, None).unwrap();
        let fresh = KvStore::open_ephemeral_writable(Arc::new(HlcClock::default()), "sgp".into());
        let entries = bad.payload["entries"].as_array_mut().unwrap();
        entries[0]["value_b64"] = json!("***");
        let n = entries.len();
        assert!(fresh.merge_delta(&bad, &clk_b).unwrap());
        let kept = KvDeltaPayload::deserialize(&fresh.export_since(0, None).unwrap().payload).unwrap();
        assert_eq!(kept.entries.len(), n - 1);
    }

    #[test]
    fn kv_crud_ttl_bounds_list_and_sync() {
        let dir_a = std::env::temp_dir().join(format!("fucf-kv-a-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-kv-b-{}", uuid::Uuid::new_v4().simple()));
        let clk_a = Arc::new(HlcClock::default());
        let clk_b = Arc::new(HlcClock::default());
        let a = KvStore::open(dir_a.clone(), clk_a.clone(), "au".into()).unwrap();
        let b = KvStore::open(dir_b.clone(), clk_b.clone(), "eu".into()).unwrap();

        let ns = a.create_namespace("sessions").unwrap();
        assert_eq!(a.list_namespaces().len(), 1);

        // Bounds checks
        assert!(a.put(&ns.id, &"x".repeat(513), b"v", None, None, None).is_err());
        assert!(a.put(&ns.id, "k1", b"v", None, Some(30), None).is_err()); // TTL < 60
        let big_meta = json!({ "pad": "x".repeat(1100) });
        assert!(a.put(&ns.id, "k1", b"v", None, None, Some(big_meta)).is_err());

        // Put with metadata & future TTL
        a.put(&ns.id, "user:1", b"alice", None, Some(120), Some(json!({"role": "admin"}))).unwrap();
        a.put(&ns.id, "user:2", b"bob", None, None, None).unwrap();
        a.put(&ns.id, "other:1", b"carol", None, None, None).unwrap();
        // Expired entry
        a.put(&ns.id, "user:expired", b"old", Some(1), None, None).unwrap();

        let got = a.get_with_metadata(&ns.id, "user:1").unwrap().unwrap();
        assert_eq!(got.0.as_ref(), b"alice");
        assert_eq!(got.1, Some(json!({"role": "admin"})));
        assert!(a.get_with_metadata(&ns.id, "user:expired").unwrap().is_none());

        // Prefix + cursor pagination
        let page1 = a.list(&ns.id, Some("user:"), Some(1), None).unwrap();
        assert_eq!(page1["keys"].as_array().unwrap().len(), 1);
        assert_eq!(page1["list_complete"], false);
        let cur = page1["cursor"].as_str().unwrap();
        let page2 = a.list(&ns.id, Some("user:"), Some(10), Some(cur)).unwrap();
        assert_eq!(page2["keys"].as_array().unwrap().len(), 1);
        assert_eq!(page2["list_complete"], true);

        // Sync A -> B
        let d0 = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&d0, &clk_b).unwrap());
        assert_eq!(b.get_with_metadata(&ns.id, "user:1").unwrap().unwrap().0.as_ref(), b"alice");

        // Delete on A & incremental sync to B
        let rev_b = d0.to_rev;
        let ep_a = d0.epoch;
        a.delete(&ns.id, "user:1").unwrap();
        let d1 = a.export_since(rev_b, Some(&ep_a)).unwrap();
        assert!(!d1.full_resync);
        assert!(b.merge_delta(&d1, &clk_b).unwrap());
        assert!(b.get_with_metadata(&ns.id, "user:1").unwrap().is_none());

        // Ephemeral accelerate node rejects writes
        let accel = KvStore::open_ephemeral(Arc::new(HlcClock::default()), "jp".into());
        assert!(accel.create_namespace("ro").is_err());
        assert!(accel.merge_delta(&a.export_since(0, None).unwrap(), &clk_b).unwrap());
        assert_eq!(accel.get_with_metadata(&ns.id, "user:2").unwrap().unwrap().0.as_ref(), b"bob");

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[test]
    fn a_namespace_is_copied_with_expiration_and_metadata_and_the_copy_replicates() {
        let dir_a = std::env::temp_dir().join(format!("fucf-kv-ca-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-kv-cb-{}", uuid::Uuid::new_v4().simple()));
        let clk_b = Arc::new(HlcClock::default());
        let a = KvStore::open(dir_a.clone(), Arc::new(HlcClock::default()), "au".into()).unwrap();
        let b = KvStore::open(dir_b.clone(), clk_b.clone(), "eu".into()).unwrap();
        let from = a.create_namespace("old").unwrap().id;
        let to = a.create_namespace("new").unwrap().id;
        let later = now_secs() + 3600;
        a.put(&from, "session:1", b"{\"u\":1}", Some(later), None, Some(json!({ "ip": "192.0.2.1" }))).unwrap();
        a.put(&from, "plain", &[0u8, 255, 7], None, None, None).unwrap();
        a.put(&from, "gone", b"old", Some(1), None, None).unwrap();
        a.put(&to, "stale", b"x", None, None, None).unwrap();
        a.put(&to, "plain", b"replaced", None, None, None).unwrap();
        // the peer has the target's old entries
        let d0 = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&d0, &clk_b).unwrap());
        assert_eq!(a.live_count(&from).unwrap(), 2, "the expired entry does not count");

        assert_eq!(a.copy_namespace(&from, &to).unwrap(), 2);
        let listed = a.list(&to, None, None, None).unwrap();
        let keys: Vec<(String, Option<u64>, Option<Value>)> = listed["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| (k["name"].as_str().unwrap().to_string(), k["expiration"].as_u64(), k.get("metadata").cloned().filter(|m| !m.is_null())))
            .collect();
        assert_eq!(keys, vec![("plain".to_string(), None, None), ("session:1".to_string(), Some(later), Some(json!({ "ip": "192.0.2.1" })))]);
        assert_eq!(a.get_with_metadata(&to, "plain").unwrap().unwrap().0.as_ref(), &[0u8, 255, 7]);
        assert!(a.get_with_metadata(&to, "stale").unwrap().is_none(), "what the target held is gone");
        assert!(a.get_with_metadata(&to, "gone").unwrap().is_none(), "expired entries are not copied");
        assert_eq!(a.live_count(&from).unwrap(), 2, "the source is only read");
        assert_eq!(a.get_with_metadata(&from, "plain").unwrap().unwrap().0.as_ref(), &[0u8, 255, 7]);

        // the copy reaches the peer as ordinary puts and deletes
        let d1 = a.export_since(d0.to_rev, Some(&d0.epoch)).unwrap();
        assert!(!d1.full_resync);
        assert!(b.merge_delta(&d1, &clk_b).unwrap());
        assert_eq!(b.get_with_metadata(&to, "session:1").unwrap().unwrap(), (Bytes::from_static(b"{\"u\":1}"), Some(json!({ "ip": "192.0.2.1" }))));
        assert!(b.get_with_metadata(&to, "stale").unwrap().is_none());
        assert_eq!(b.live_count(&to).unwrap(), 2);

        // refusals
        assert!(a.copy_namespace(&from, &from).is_err());
        assert!(a.copy_namespace(&from, "0123456789abcdef0123456789abcdef").unwrap_err().contains("not found"));
        assert!(a.live_count("0123456789abcdef0123456789abcdef").is_err());
        let accel = KvStore::open_ephemeral(Arc::new(HlcClock::default()), "jp".into());
        assert!(accel.copy_namespace(&from, &to).is_err());

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }
}
