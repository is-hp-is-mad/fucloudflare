//! Cache Reserve: a third tier of the edge cache, below memory and disk
//! (Cloudflare's name). What the disk tier lets go of a zone whose setting
//! `cache_reserve` is on is kept here, in a directory of its own
//! (`--cache-reserve-dir`, which may be another disk), until it has not been
//! used for the retention period or the size cap pushes it out; a hit here
//! is served and put back on disk and in memory.
//!
//! What keeps this correct:
//! - The reserve keeps the disk tier's files as they are (moved, not
//!   rewritten), so it holds exactly what the disk tier held: the same key
//!   (with its compression and custom parts), headers, tags, freshness and,
//!   for objects kept in chunks (crate::edge::chunked), the entry and each
//!   chunk under their own keys. Whatever the cache never stored (private,
//!   no-store, an unsupported `Vary`) never gets here, and what is read back
//!   is served by the same rules as any other cached entry (fresh, stale
//!   while revalidating, stale if the origin fails).
//! - File names are the disk tier's: a hash of the key and an extension;
//!   nothing of the URL ever becomes part of a path.
//! - Writes are off the request path: the disk tier's writer thread hands
//!   over a file (renamed aside within its own directory) and this tier's
//!   thread moves it in. At most [`QUEUE`] handovers wait; when that many
//!   do, what is evicted is dropped instead of waiting.
//! - Purges: every removal bumps a count (`epoch`). A handover carries the
//!   count as it was while the entry was still in the disk tier's index,
//!   and a read here the count as it was when the file was found; either is
//!   void when the count has moved since. A purge goes to the disk tier
//!   first and here second, so an entry the disk tier was letting go at
//!   that moment never comes back here, and a read that was under way is
//!   not served or put back into the upper tiers.
//! - The index is rebuilt at start from the files themselves (their head
//!   says what they are, their modification time when they were last used):
//!   there is no second index file that a crash could leave out of step
//!   with the files.
//!
//! Like Cloudflare's, only objects fresh for at least [`MIN_TTL`] are kept.
//! Cloudflare also asks for a `Content-Length` header; the length of every
//! object the cache stores is known (it is read whole first), so that rule
//! is not needed here. Cloudflare's size limit is R2's; here it is
//! `--cache-reserve-max-object-mb` (the cache itself keeps nothing over
//! crate::edge::cache::MAX_OBJECT).

use super::cache::{self, Cache};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// The value of the zone setting `cache_reserve` that opts a zone in.
pub const ON: &str = "on";
/// What the setting may be (Cloudflare's).
pub const VALUES: [&str; 2] = ["off", ON];
/// Objects fresh for less than this are not kept (Cloudflare's rule: a
/// freshness of at least 10 hours).
pub const MIN_TTL: Duration = Duration::from_secs(10 * 3600);
/// The retention period by default: an object unused this long is dropped
/// (Cloudflare's default, 30 days since the last request).
pub const RETENTION_DAYS: u64 = 30;
/// Handovers and touches that may wait for this tier's thread; past that
/// they are dropped rather than waited for.
const QUEUE: usize = 1024;
/// How often objects past their retention are looked for.
const SWEEP: Duration = Duration::from_secs(600);

/// Where the reserve is and how much it keeps.
#[derive(Clone, Debug)]
pub struct Config {
    pub dir: PathBuf,
    /// Total size of its files.
    pub max_bytes: u64,
    /// Largest file it takes.
    pub max_object: u64,
    /// An object not used for this long is dropped.
    pub retention: Duration,
}

/// What the disk tier hands over with a file it evicts.
pub(super) struct Handover {
    pub(super) key: String,
    pub(super) file: PathBuf,
    pub(super) size: u64,
    pub(super) zone_id: String,
    pub(super) url: String,
    pub(super) tags: Vec<String>,
    pub(super) chunk: bool,
    pub(super) stored_ms: u64,
}

struct Meta {
    file: PathBuf,
    size: u64,
    zone_id: String,
    url: String,
    /// The origin's `Cache-Tag`s (a chunk carries its object's).
    tags: Vec<String>,
    /// A chunk of an object kept in chunks: not counted as an object of its own.
    chunk: bool,
    stored_ms: u64,
    /// When it was last written or read here (also the file's modification
    /// time, so that it outlives a restart).
    used_ms: u64,
}

#[derive(Default)]
struct Index {
    map: HashMap<String, Meta>,
    bytes: u64,
}

/// What this tier's thread and the request path share.
struct Shared {
    cfg: Config,
    index: Mutex<Index>,
    /// Bumped by every removal whose file is deleted later (see the module notes).
    epoch: AtomicU64,
    /// Handovers and touches waiting.
    pending: AtomicUsize,
    /// Tells apart the names files are renamed aside to.
    seq: AtomicU64,
}

enum Job {
    Put { handover: Handover, staged: PathBuf, name: OsString, epoch: u64 },
    Touch(PathBuf),
    Remove(Vec<PathBuf>),
    Flush(mpsc::Sender<()>),
}

pub struct Reserve {
    shared: Arc<Shared>,
    jobs: Mutex<mpsc::Sender<Job>>,
    /// The zones whose setting `cache_reserve` is on.
    zones: RwLock<HashSet<String>>,
}

fn now_ms() -> u64 {
    cache::unix_ms(SystemTime::now())
}

/// Mark a file as used now (its modification time is when it was last used).
fn touch(path: &Path) {
    let _ = std::fs::File::options().write(true).open(path).and_then(|f| f.set_modified(SystemTime::now()));
}

/// Move a file, also to another file system (copied, then removed).
fn move_file(from: &Path, to: &Path) -> bool {
    if std::fs::rename(from, to).is_ok() {
        return true;
    }
    let copied = std::fs::copy(from, to).is_ok();
    let _ = std::fs::remove_file(from);
    if !copied {
        let _ = std::fs::remove_file(to);
    }
    copied
}

fn remove_all(files: Vec<PathBuf>) {
    for f in files {
        let _ = std::fs::remove_file(f);
    }
}

/// Is it worth keeping: still fresh, or still usable when the origin fails,
/// or one the origin can be asked about (it has a validator)?
fn useful(stored_ms: u64, ttl_ms: u64, validator: bool, now: u64) -> bool {
    validator || cache::keep_until(stored_ms, ttl_ms) > now
}

/// Take the least recently used out of the index until it fits again (10% to spare).
fn evict(index: &mut Index, max_bytes: u64) -> Vec<PathBuf> {
    if index.bytes <= max_bytes {
        return Vec::new();
    }
    let mut all: Vec<(u64, String)> = index.map.iter().map(|(k, m)| (m.used_ms, k.clone())).collect();
    all.sort();
    let goal = max_bytes / 10 * 9;
    let mut files = Vec::new();
    for (_, k) in all {
        if index.bytes <= goal {
            break;
        }
        if let Some(m) = index.map.remove(&k) {
            index.bytes -= m.size;
            files.push(m.file);
        }
    }
    files
}

impl Reserve {
    /// Open (or create) the reserve in `cfg.dir`: the index is rebuilt from
    /// the files there; what is past its retention, over the caps or no
    /// longer of use goes. Blocking: call it off the async runtime.
    pub fn open(cfg: Config) -> std::io::Result<Reserve> {
        std::fs::create_dir_all(&cfg.dir)?;
        let now = now_ms();
        let retention = cfg.retention.as_millis() as u64;
        let mut found: Vec<(String, Meta)> = Vec::new();
        for item in std::fs::read_dir(&cfg.dir)?.flatten() {
            let path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tmp") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if !name.ends_with(".c") && !name.ends_with(".k") {
                continue;
            }
            let used_ms = item.metadata().and_then(|m| m.modified()).map_or(0, cache::unix_ms);
            match cache::read_head(&path) {
                Some((head, size))
                    if used_ms.saturating_add(retention) > now
                        && (size as u64) <= cfg.max_object
                        && useful(head.stored_ms, head.ttl_ms, head.has_validator(), now) =>
                {
                    let meta = Meta {
                        file: path,
                        size: size as u64,
                        tags: head.tags(),
                        chunk: !cache::is_object(&head.piece),
                        zone_id: head.zone_id,
                        url: head.url,
                        stored_ms: head.stored_ms,
                        used_ms,
                    };
                    found.push((head.key, meta));
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        // one key in a `.c` and a `.k` file: the one used last stays
        found.sort_by_key(|(_, m)| m.used_ms);
        let mut index = Index::default();
        for (key, meta) in found {
            index.bytes += meta.size;
            let file = meta.file.clone();
            if let Some(old) = index.map.insert(key, meta) {
                index.bytes -= old.size;
                if old.file != file {
                    let _ = std::fs::remove_file(&old.file);
                }
            }
        }
        remove_all(evict(&mut index, cfg.max_bytes));
        tracing::info!("edge cache reserve: {} ({} objects, {} MiB of {} MiB)", cfg.dir.display(), index.map.len(), index.bytes >> 20, cfg.max_bytes >> 20);
        let shared = Arc::new(Shared { cfg, index: Mutex::new(index), epoch: AtomicU64::new(0), pending: AtomicUsize::new(0), seq: AtomicU64::new(0) });
        let (tx, rx) = mpsc::channel::<Job>();
        let worker = shared.clone();
        std::thread::Builder::new().name("fucf-cache-reserve".into()).spawn(move || work(rx, worker))?;
        Ok(Reserve { shared, jobs: Mutex::new(tx), zones: RwLock::default() })
    }

    /// The zones whose objects are kept and served here.
    pub(super) fn set_zones(&self, zones: HashSet<String>) {
        *self.zones.write().unwrap() = zones;
    }

    fn zone_on(&self, zone_id: &str) -> bool {
        self.zones.read().unwrap().contains(zone_id)
    }

    /// Bytes and objects held, and the size it may grow to.
    pub fn usage(&self) -> (u64, usize, u64) {
        let index = self.shared.index.lock().unwrap();
        (index.bytes, index.map.len(), self.shared.cfg.max_bytes)
    }

    /// The purge count a handover is checked against (see the module notes).
    pub(super) fn epoch(&self) -> u64 {
        self.shared.epoch.load(Ordering::SeqCst)
    }

    /// Does the reserve take an entry the disk tier lets go: of a zone that
    /// has it on, fresh for at least [`MIN_TTL`], within the size caps, and
    /// still of use?
    pub(super) fn eligible(&self, zone_id: &str, size: u64, stored_ms: u64, ttl_ms: u64, validator: bool, now: u64) -> bool {
        let cfg = &self.shared.cfg;
        ttl_ms >= MIN_TTL.as_millis() as u64
            && size <= cfg.max_object
            && size <= cfg.max_bytes
            && useful(stored_ms, ttl_ms, validator, now)
            && self.zone_on(zone_id)
    }

    /// Take over an evicted file of the disk tier: it is renamed aside in
    /// its directory at once (so that a later write of the same key there
    /// cannot be taken instead) and moved in by this tier's thread. When
    /// too many wait, or it cannot be renamed, the file to remove is handed
    /// back.
    pub(super) fn take(&self, handover: Handover, epoch: u64) -> Result<(), PathBuf> {
        let shared = &self.shared;
        let Some(name) = handover.file.file_name().map(OsStr::to_os_string) else {
            return Err(handover.file);
        };
        if shared.pending.fetch_add(1, Ordering::SeqCst) >= QUEUE {
            shared.pending.fetch_sub(1, Ordering::SeqCst);
            return Err(handover.file);
        }
        // still ends in `.tmp`: the disk tier clears such files at start
        let staged = handover.file.with_extension(format!("{}.tmp", shared.seq.fetch_add(1, Ordering::Relaxed)));
        if std::fs::rename(&handover.file, &staged).is_err() {
            shared.pending.fetch_sub(1, Ordering::SeqCst);
            return Err(handover.file);
        }
        let back = staged.clone();
        if self.jobs.lock().unwrap().send(Job::Put { handover, staged, name, epoch }).is_err() {
            shared.pending.fetch_sub(1, Ordering::SeqCst);
            return Err(back);
        }
        Ok(())
    }

    /// The file of the entry under `key`, if there is one of a zone that
    /// has the reserve on and it is within its retention, and the purge
    /// count to hand to [`Reserve::confirm`] once it is read.
    pub(super) fn find(&self, key: &str) -> Option<(PathBuf, u64)> {
        let shared = &self.shared;
        let mut index = shared.index.lock().unwrap();
        let (file, on, used_ms) = index.map.get(key).map(|m| (m.file.clone(), self.zone_on(&m.zone_id), m.used_ms))?;
        if !on {
            return None;
        }
        if used_ms.saturating_add(shared.cfg.retention.as_millis() as u64) <= now_ms() {
            let gone = index.map.remove(key).map(|m| {
                index.bytes -= m.size;
                m.file
            });
            shared.epoch.fetch_add(1, Ordering::SeqCst);
            drop(index);
            self.send_removal(gone.into_iter().collect());
            return None;
        }
        Some((file, shared.epoch.load(Ordering::SeqCst)))
    }

    /// May what was read from `file` for `key` be served: nothing was
    /// removed since [`Reserve::find`] and it is still the entry's file?
    /// If so it counts as used now.
    pub(super) fn confirm(&self, key: &str, file: &Path, epoch: u64) -> bool {
        let shared = &self.shared;
        let mut index = shared.index.lock().unwrap();
        if shared.epoch.load(Ordering::SeqCst) != epoch {
            return false;
        }
        let Some(meta) = index.map.get_mut(key).filter(|m| m.file == file) else {
            return false;
        };
        meta.used_ms = now_ms();
        drop(index);
        // its file's time too, so that a restart knows; skipped when busy
        if shared.pending.fetch_add(1, Ordering::SeqCst) >= QUEUE || self.jobs.lock().unwrap().send(Job::Touch(file.to_path_buf())).is_err() {
            shared.pending.fetch_sub(1, Ordering::SeqCst);
        }
        true
    }

    fn send_removal(&self, files: Vec<PathBuf>) {
        if !files.is_empty() {
            let _ = self.jobs.lock().unwrap().send(Job::Remove(files));
        }
    }

    /// Forget the entry under exactly `key` (and void any handover of it
    /// that is under way).
    pub(super) fn forget(&self, key: &str) {
        let shared = &self.shared;
        let mut index = shared.index.lock().unwrap();
        shared.epoch.fetch_add(1, Ordering::SeqCst);
        let gone = index.map.remove(key).map(|m| {
            index.bytes -= m.size;
            m.file
        });
        drop(index);
        self.send_removal(gone.into_iter().collect());
    }

    /// Drop what `pred` (zone, URL, tags) picks, chunks included, whatever
    /// zone has the reserve on now; voids every handover under way. Returns
    /// how many objects went (chunks do not count).
    pub(super) fn remove_where(&self, pred: &dyn Fn(&str, &str, &[String]) -> bool) -> usize {
        let shared = &self.shared;
        let mut index = shared.index.lock().unwrap();
        shared.epoch.fetch_add(1, Ordering::SeqCst);
        let doomed: Vec<String> = index.map.iter().filter(|(_, m)| pred(&m.zone_id, &m.url, &m.tags)).map(|(k, _)| k.clone()).collect();
        let (mut files, mut objects) = (Vec::new(), 0);
        for k in doomed {
            if let Some(m) = index.map.remove(&k) {
                index.bytes -= m.size;
                objects += usize::from(!m.chunk);
                files.push(m.file);
            }
        }
        drop(index);
        self.send_removal(files);
        objects
    }

    pub(super) fn clear(&self) {
        self.remove_where(&|_, _, _| true);
    }

    /// Wait until what was handed over is in (tests, shutdown).
    pub(super) fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        if self.jobs.lock().unwrap().send(Job::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }
}

impl Shared {
    /// Move a handed over file in, unless a removal came since it was handed
    /// over; the same version already here only counts as used again.
    fn put(&self, handover: Handover, staged: &Path, name: &OsStr, epoch: u64) {
        let dest = self.cfg.dir.join(name);
        let now = now_ms();
        {
            let mut index = self.index.lock().unwrap();
            let current = self.epoch.load(Ordering::SeqCst) == epoch;
            if let Some(m) = index.map.get_mut(&handover.key).filter(|m| current && m.file == dest && m.stored_ms == handover.stored_ms) {
                m.used_ms = now;
                drop(index);
                touch(&dest);
                let _ = std::fs::remove_file(staged);
                return;
            }
        }
        let tmp = dest.with_extension("tmp");
        if !move_file(staged, &tmp) {
            return;
        }
        // its time here starts now, not when the disk tier wrote it
        touch(&tmp);
        let mut index = self.index.lock().unwrap();
        if self.epoch.load(Ordering::SeqCst) != epoch || std::fs::rename(&tmp, &dest).is_err() {
            drop(index);
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        let meta = Meta {
            file: dest.clone(),
            size: handover.size,
            zone_id: handover.zone_id,
            url: handover.url,
            tags: handover.tags,
            chunk: handover.chunk,
            stored_ms: handover.stored_ms,
            used_ms: now,
        };
        if let Some(old) = index.map.insert(handover.key, meta) {
            index.bytes -= old.size;
            // the key went from a `.c` to a `.k` file or back
            if old.file != dest {
                let _ = std::fs::remove_file(&old.file);
            }
        }
        index.bytes += handover.size;
        let doomed = evict(&mut index, self.cfg.max_bytes);
        drop(index);
        remove_all(doomed);
    }

    /// Drop what was not used for the retention period.
    fn sweep(&self) {
        let deadline = now_ms().saturating_sub(self.cfg.retention.as_millis() as u64);
        let mut index = self.index.lock().unwrap();
        let old: Vec<String> = index.map.iter().filter(|(_, m)| m.used_ms <= deadline).map(|(k, _)| k.clone()).collect();
        let mut files = Vec::new();
        for k in old {
            if let Some(m) = index.map.remove(&k) {
                index.bytes -= m.size;
                files.push(m.file);
            }
        }
        drop(index);
        // removed here, in the thread that also moves files in: no handover can be hit
        remove_all(files);
    }
}

fn work(rx: mpsc::Receiver<Job>, shared: Arc<Shared>) {
    let mut swept = Instant::now();
    loop {
        match rx.recv_timeout(SWEEP) {
            Ok(Job::Put { handover, staged, name, epoch }) => {
                shared.put(handover, &staged, &name, epoch);
                shared.pending.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(Job::Touch(file)) => {
                touch(&file);
                shared.pending.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(Job::Remove(files)) => remove_all(files),
            Ok(Job::Flush(done)) => {
                let _ = done.send(());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        if swept.elapsed() >= SWEEP {
            shared.sweep();
            swept = Instant::now();
        }
    }
}

/// The zones that have the reserve on.
pub fn zones_on(snap: &crate::store::Snapshot) -> HashSet<String> {
    snap.zones.values().filter(|z| z.zone.settings.cache_reserve == ON).map(|z| z.zone.id.clone()).collect()
}

/// Keep the cache's list of reserve zones in step with the configuration.
pub async fn follow(store: Arc<crate::store::Store>, cache: Arc<Cache>) {
    let mut changes = store.subscribe();
    loop {
        cache.set_reserve_zones(zones_on(&store.snapshot()));
        if changes.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::cache::{Entry, Piece};
    use crate::edge::chunked::chunk_key;
    use bytes::Bytes;
    use hyper::header::{self, HeaderMap};
    use hyper::StatusCode;

    const HOUR: Duration = Duration::from_secs(3600);
    const DAY_S: u64 = 86400;
    const CSS: &str = "https|a.test/a.css|ae=";

    fn temp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fucf-reserve-{tag}-{}", uuid::Uuid::new_v4().simple()))
    }

    fn config(dir: &Path) -> Config {
        Config { dir: dir.to_path_buf(), max_bytes: 1 << 20, max_object: 64 * 1024, retention: Duration::from_secs(86400) }
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir).map(|d| d.flatten().map(|f| f.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        names.sort();
        names
    }

    /// Memory smaller than every object here (so what is not on disk must
    /// come from the reserve), a 64 KiB disk tier and a reserve below it,
    /// on for zones `z` and `y`.
    struct Tiers {
        cache: Cache,
        disk: PathBuf,
        reserve: PathBuf,
    }

    impl Tiers {
        fn new(change: impl FnOnce(&mut Config)) -> Tiers {
            Tiers::at(temp("disk"), temp("res"), change)
        }

        fn at(disk: PathBuf, reserve: PathBuf, change: impl FnOnce(&mut Config)) -> Tiers {
            let cache = Cache::with_disk(2000, disk.clone(), 64 * 1024).unwrap();
            let mut cfg = config(&reserve);
            change(&mut cfg);
            assert!(cache.attach_reserve(Reserve::open(cfg).unwrap()).is_ok());
            cache.set_reserve_zones(["z".to_string(), "y".to_string()].into());
            Tiers { cache, disk, reserve }
        }

        /// The same directories in a new process.
        fn reopen(mut self) -> Tiers {
            self.cache.flush();
            let (disk, reserve) = (std::mem::take(&mut self.disk), std::mem::take(&mut self.reserve));
            drop(self);
            Tiers::at(disk, reserve, |_| ())
        }

        /// Fill the disk tier with objects of a zone without the reserve, so
        /// that what was there before is evicted, and wait for the handovers.
        fn push_out(&self) {
            for i in 0..24 {
                self.cache.put(format!("https|f.test/filler{i}|ae="), entry("f", &format!("f.test/filler{i}"), "", 4000, DAY_S));
            }
            self.cache.flush();
        }

        fn objects(&self) -> usize {
            self.cache.reserve_usage().unwrap().1
        }
    }

    impl Drop for Tiers {
        fn drop(&mut self) {
            for dir in [&self.disk, &self.reserve] {
                if !dir.as_os_str().is_empty() {
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
        }
    }

    /// A `200` of `n` bytes with an entity tag, fresh for `ttl_s` seconds.
    fn entry(zone: &str, url: &str, tags: &str, n: usize, ttl_s: u64) -> Entry {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "text/css".parse().unwrap());
        headers.insert(header::ETAG, "\"v1\"".parse().unwrap());
        if !tags.is_empty() {
            headers.insert("cache-tag", tags.parse().unwrap());
        }
        Entry { status: StatusCode::OK, headers, body: Bytes::from(vec![b'x'; n]), stored: Instant::now(), ttl: Duration::from_secs(ttl_s), zone_id: zone.into(), url: url.into(), piece: None }
    }

    #[tokio::test]
    async fn what_the_disk_tier_lets_go_is_served_from_the_reserve_and_put_back_above() {
        let t = Tiers::new(|_| ());
        t.cache.put(CSS.into(), entry("z", "a.test/a.css", "", 4000, DAY_S));
        t.cache.flush();
        let name = files(&t.disk).into_iter().next().expect("on disk first");
        t.push_out();
        assert_eq!(t.objects(), 1, "only the zone with the reserve on; the fillers were removed");
        assert_eq!(files(&t.reserve), vec![name.clone()], "the disk tier's file, moved over");
        assert!(!files(&t.disk).contains(&name), "and gone from the disk tier");

        let back = t.cache.lookup("https|a.test/a.css|ae=br").await.expect("a hit in the reserve, under the shared key");
        assert!(back.fresh() && back.body.len() == 4000 && back.headers[header::CONTENT_TYPE] == "text/css");
        assert_eq!(back.zone_id, "z");
        t.cache.flush();
        assert!(files(&t.disk).contains(&name), "refilled into the disk tier");
        assert_eq!(t.objects(), 1, "and still kept in the reserve");
        // evicted again: the same version is only marked as used again
        t.push_out();
        assert_eq!((t.objects(), files(&t.reserve)), (1, vec![name]));
        assert!(t.cache.lookup(CSS).await.is_some());

        // one reserve per cache, and none without a disk tier
        let second = temp("second");
        assert!(t.cache.attach_reserve(Reserve::open(config(&second)).unwrap()).is_err());
        assert!(Cache::new(1 << 20).attach_reserve(Reserve::open(config(&second)).unwrap()).is_err());
        assert!(Cache::new(1 << 20).reserve_usage().is_none());
        let _ = std::fs::remove_dir_all(second);
    }

    #[tokio::test]
    async fn the_age_and_freshness_of_an_object_come_back_from_the_reserve_unchanged() {
        let t = Tiers::new(|_| ());
        let two_hours_old = Entry { stored: Instant::now().checked_sub(2 * HOUR).unwrap(), ..entry("z", "a.test/a.css", "", 4000, 11 * 3600) };
        t.cache.put(CSS.into(), two_hours_old);
        // expired, but it can be revalidated
        let expired = Entry { stored: Instant::now().checked_sub(12 * HOUR).unwrap(), ..entry("z", "a.test/old.css", "", 4000, 10 * 3600) };
        t.cache.put("https|a.test/old.css|ae=".into(), expired);
        t.push_out();
        assert_eq!(t.objects(), 2);
        let back = t.cache.lookup(CSS).await.unwrap();
        let age = back.stored.elapsed();
        assert!(back.fresh() && age >= 2 * HOUR - Duration::from_secs(60) && age < 2 * HOUR + Duration::from_secs(60), "{age:?}");
        assert_eq!(back.ttl, Duration::from_secs(11 * 3600));
        let old = t.cache.lookup("https|a.test/old.css|ae=").await.unwrap();
        assert!(!old.fresh() && old.has_validator(), "served by the stale rules: revalidated, not a hit");
    }

    #[tokio::test]
    async fn a_compressed_copy_comes_back_only_for_visitors_who_take_its_coding() {
        let t = Tiers::new(|_| ());
        let mut br = entry("z", "a.test/b.css", "", 4000, DAY_S);
        br.headers.insert(header::CONTENT_ENCODING, "br".parse().unwrap());
        t.cache.put("https|a.test/b.css|ae=br,gzip".into(), br);
        t.push_out();
        assert_eq!(t.objects(), 1);
        assert!(t.cache.lookup("https|a.test/b.css|ae=gzip").await.is_none());
        assert!(t.cache.lookup("https|a.test/b.css|ae=").await.is_none());
        let back = t.cache.lookup("https|a.test/b.css|ae=br,gzip").await.unwrap();
        assert_eq!(back.headers[header::CONTENT_ENCODING], "br");
    }

    #[tokio::test]
    async fn a_zone_with_the_reserve_off_has_nothing_written_and_nothing_read_back() {
        let t = Tiers::new(|_| ());
        t.cache.set_reserve_zones(HashSet::new());
        t.cache.put(CSS.into(), entry("z", "a.test/a.css", "", 4000, DAY_S));
        t.push_out();
        assert_eq!(t.objects(), 0);
        assert!(files(&t.reserve).is_empty());
        assert!(t.cache.lookup(CSS).await.is_none());

        // kept while it was on; turned off, it is not served but stays until it ages out or is purged
        t.cache.set_reserve_zones(["z".to_string()].into());
        t.cache.put(CSS.into(), entry("z", "a.test/a.css", "", 4000, DAY_S));
        t.push_out();
        assert_eq!(t.objects(), 1);
        t.cache.set_reserve_zones(["y".to_string()].into());
        assert!(t.cache.lookup(CSS).await.is_none());
        assert_eq!(t.objects(), 1);
        t.cache.set_reserve_zones(["z".to_string()].into());
        assert!(t.cache.lookup(CSS).await.is_some());
    }

    const KEEP: &str = "https|b.test/keep.css|ae=";

    /// An object kept in chunks (its entry and three chunks, tagged `big`
    /// and `video`) and an object of zone `y` tagged `big`, all pushed into
    /// the reserve. Gives the key of the object's entry.
    fn chunked(t: &Tiers) -> String {
        let base = "https|a.test/v.mp4|ae=".to_string();
        let fill = "f1".to_string();
        for n in 0..3 {
            let chunk = Entry { piece: Some(Piece::Chunk { fill: fill.clone(), n }), ..entry("z", "a.test/v.mp4", "big, video", 3000, DAY_S) };
            t.cache.put_exact(chunk_key(&base, n), chunk);
        }
        let meta = Entry { body: Bytes::new(), piece: Some(Piece::Meta { fill, total: 9000 }), ..entry("z", "a.test/v.mp4", "big, video", 0, DAY_S) };
        t.cache.put_exact(base.clone(), meta);
        t.cache.put(KEEP.into(), entry("y", "b.test/keep.css", "big", 3000, DAY_S));
        t.push_out();
        assert_eq!(t.objects(), 5, "the entry, three chunks, and the other zone's object");
        base
    }

    /// Is the entry there, which chunks, and the other zone's object?
    async fn left(t: &Tiers, base: &str) -> (bool, Vec<bool>, bool) {
        let mut chunks = Vec::new();
        for n in 0..3 {
            chunks.push(t.cache.lookup_exact(&chunk_key(base, n)).await.is_some());
        }
        (t.cache.lookup_exact(base).await.is_some(), chunks, t.cache.lookup(KEEP).await.is_some())
    }

    #[tokio::test]
    async fn every_kind_of_purge_clears_the_reserve_chunks_and_all() {
        type Purge = Box<dyn Fn(&Cache) -> usize>;
        let kinds: Vec<(&str, Purge)> = vec![
            ("url", Box::new(|c: &Cache| c.purge_urls("z", &["https://a.test/v.mp4".into()], false))),
            ("prefix", Box::new(|c: &Cache| c.purge_urls("z", &["a.test/v".into()], true))),
            // what the API makes of `hosts`
            ("host", Box::new(|c: &Cache| c.purge_urls("z", &["a.test/".into()], true))),
            ("tag", Box::new(|c: &Cache| c.purge_tags("z", &["video".into(), "none".into()]))),
            // a tag shared with the other zone's object: only the zone named
            ("shared tag", Box::new(|c: &Cache| c.purge_tags("z", &["big".into()]))),
            ("everything", Box::new(|c: &Cache| c.purge_zone("z"))),
        ];
        for (kind, purge) in kinds {
            let t = Tiers::new(|_| ());
            let base = chunked(&t);
            assert_eq!(purge(&t.cache), 1, "{kind}: one object, its chunks go with it");
            t.cache.flush();
            assert_eq!((t.objects(), files(&t.reserve).len()), (1, 1), "{kind}: only the other zone's object is left");
            assert_eq!(left(&t, &base).await, (false, vec![false; 3], true), "{kind}");
        }
        // a purge that matches nothing takes nothing
        let t = Tiers::new(|_| ());
        let base = chunked(&t);
        assert_eq!(t.cache.purge_urls("z", &["https://a.test/v.mp4?x".into()], false) + t.cache.purge_tags("z", &["vide".into()]) + t.cache.purge_zone("other"), 0);
        assert_eq!(left(&t, &base).await, (true, vec![true; 3], true));
        // the node's "empty the cache" takes every zone's
        let t = Tiers::new(|_| ());
        chunked(&t);
        t.cache.clear();
        t.cache.flush();
        assert_eq!((t.objects(), files(&t.reserve).len()), (0, 0));
        // and the removal of one key, as the chunked path does
        let t = Tiers::new(|_| ());
        let base = chunked(&t);
        t.cache.remove(&chunk_key(&base, 1));
        t.cache.flush();
        assert_eq!(left(&t, &base).await, (true, vec![true, false, true], true));
    }

    #[tokio::test]
    async fn the_reserve_keeps_to_its_size_and_lets_the_least_recently_used_go() {
        let t = Tiers::new(|c| c.max_bytes = 20_000);
        for i in 0..10 {
            t.cache.put(format!("https|a.test/{i}.css|ae="), entry("z", &format!("a.test/{i}.css"), "", 4000, DAY_S));
        }
        t.push_out();
        let (bytes, objects, max) = t.cache.reserve_usage().unwrap();
        assert!(bytes <= max && objects > 0 && objects < 10, "{bytes} {objects}");
        assert_eq!(files(&t.reserve).len(), objects);
        assert!(t.cache.lookup("https|a.test/0.css|ae=").await.is_none(), "the first to come went first");
        assert!(t.cache.lookup("https|a.test/9.css|ae=").await.is_some());
    }

    #[tokio::test]
    async fn short_lived_oversized_and_useless_objects_are_not_kept() {
        let t = Tiers::new(|c| c.max_object = 3500);
        t.cache.put("https|a.test/hour.css|ae=".into(), entry("z", "a.test/hour.css", "", 1000, 3600));
        t.cache.put("https|a.test/big.css|ae=".into(), entry("z", "a.test/big.css", "", 4000, DAY_S));
        let mut dead = Entry { stored: Instant::now().checked_sub(200 * HOUR).unwrap(), ..entry("z", "a.test/dead.css", "", 1000, 10 * 3600) };
        dead.headers.remove(header::ETAG);
        t.cache.put("https|a.test/dead.css|ae=".into(), dead);
        t.cache.put("https|a.test/ok.css|ae=".into(), entry("z", "a.test/ok.css", "", 1000, 10 * 3600));
        t.push_out();
        assert_eq!(t.objects(), 1, "only the one fresh for ten hours, small enough and of use");
        assert!(t.cache.lookup("https|a.test/ok.css|ae=").await.is_some());

        let dir = temp("rules");
        let r = Reserve::open(config(&dir)).unwrap();
        r.set_zones(["z".to_string()].into());
        let now = now_ms();
        let ten_hours = MIN_TTL.as_millis() as u64;
        assert!(r.eligible("z", 1000, now, ten_hours, false, now));
        assert!(!r.eligible("z", 1000, now, ten_hours - 1, true, now), "under ten hours");
        assert!(!r.eligible("other", 1000, now, ten_hours, true, now), "a zone without the reserve");
        assert!(!r.eligible("z", 64 * 1024 + 1, now, ten_hours, true, now), "over the largest object");
        let long_ago = now - ten_hours - 8 * 24 * 3600 * 1000;
        assert!(!r.eligible("z", 1000, long_ago, ten_hours, false, now), "past serving stale and nothing to revalidate with");
        assert!(r.eligible("z", 1000, long_ago, ten_hours, true, now), "it can still be revalidated");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_restart_keeps_what_is_in_the_reserve_and_drops_what_was_unused_too_long() {
        let t = Tiers::new(|_| ());
        t.cache.put(CSS.into(), entry("z", "a.test/a.css", "", 4000, DAY_S));
        t.cache.put("https|a.test/idle.css|ae=".into(), entry("z", "a.test/idle.css", "", 4000, DAY_S));
        t.push_out();
        assert_eq!(t.objects(), 2);
        let reserve = t.reserve.clone();
        // the idle one was last used two days ago (the retention is one day)
        let idle = files(&reserve).into_iter().find(|n| cache::read_head(&reserve.join(n)).unwrap().0.url == "a.test/idle.css").unwrap();
        let two_days_ago = SystemTime::now() - Duration::from_secs(2 * 86400);
        std::fs::File::options().write(true).open(reserve.join(&idle)).unwrap().set_modified(two_days_ago).unwrap();
        // a file left half moved in, and one that is no cache file
        std::fs::write(reserve.join("x.tmp"), b"partial").unwrap();
        std::fs::write(reserve.join("junk.c"), b"not a cache file").unwrap();

        let t = t.reopen();
        assert_eq!(t.objects(), 1, "the index is rebuilt from the files");
        assert_eq!(files(&reserve).len(), 1, "the idle, the partial and the broken file are gone");
        assert!(t.cache.lookup("https|a.test/a.css|ae=gzip").await.is_some_and(|e| e.fresh() && e.body.len() == 4000));
        assert!(t.cache.lookup("https|a.test/idle.css|ae=").await.is_none());
    }

    /// A real cache file of zone `z` (written by a disk tier) and what the
    /// disk tier would hand over with it.
    fn cache_file(url: &str) -> (PathBuf, Handover) {
        let dir = temp("one");
        let cache = Cache::with_disk(1 << 20, dir.clone(), 1 << 20).unwrap();
        cache.put(format!("https|{url}|ae="), entry("z", url, "", 4000, DAY_S));
        cache.flush();
        let file = std::fs::read_dir(&dir).unwrap().flatten().next().unwrap().path();
        let (head, size) = cache::read_head(&file).unwrap();
        let handover = Handover { key: head.key.clone(), file, size: size as u64, tags: head.tags(), chunk: false, zone_id: head.zone_id, url: head.url, stored_ms: head.stored_ms };
        (dir, handover)
    }

    #[test]
    fn a_handover_or_a_read_that_a_purge_overtook_is_void() {
        let dir = temp("void");
        let r = Reserve::open(config(&dir)).unwrap();
        r.set_zones(["z".to_string()].into());
        let (disk, h) = cache_file("a.test/a.css");
        let before = r.epoch();
        assert_eq!(r.remove_where(&|_, _, _| false), 0, "a purge that matches nothing here yet");
        assert!(r.take(h, before).is_ok());
        r.flush();
        assert_eq!(r.usage().1, 0, "the purge may have been for it");
        assert!(files(&dir).is_empty() && files(&disk).is_empty(), "nothing left on either side");

        let (disk2, h) = cache_file("a.test/a.css");
        let key = h.key.clone();
        assert!(r.take(h, r.epoch()).is_ok());
        r.flush();
        assert_eq!(r.usage().1, 1);
        let (file, epoch) = r.find(&key).unwrap();
        r.forget("some other key");
        assert!(!r.confirm(&key, &file, epoch), "a read under way while something was removed is not served");
        let (file, epoch) = r.find(&key).unwrap();
        assert!(r.confirm(&key, &file, epoch));
        assert!(!r.confirm(&key, &dir.join("another.c"), epoch), "nor one of another file");
        for d in [dir, disk, disk2] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn an_object_unused_past_its_retention_is_not_served() {
        let dir = temp("idle");
        let r = Reserve::open(config(&dir)).unwrap();
        r.set_zones(["z".to_string()].into());
        let (disk, h) = cache_file("a.test/a.css");
        let key = h.key.clone();
        assert!(r.take(h, r.epoch()).is_ok());
        r.flush();
        assert!(r.find(&key).is_some());
        r.shared.index.lock().unwrap().map.get_mut(&key).unwrap().used_ms = 0;
        assert!(r.find(&key).is_none());
        r.flush();
        assert_eq!((r.usage().1, files(&dir).len()), (0, 0), "and it is gone");
        for d in [dir, disk] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn a_full_queue_drops_the_handover_instead_of_waiting() {
        let dir = temp("full");
        let r = Reserve::open(config(&dir)).unwrap();
        r.set_zones(["z".to_string()].into());
        let (disk, h) = cache_file("a.test/a.css");
        let file = h.file.clone();
        r.shared.pending.store(QUEUE, Ordering::SeqCst);
        assert_eq!(r.take(h, r.epoch()), Err(file.clone()), "handed back to be removed");
        assert!(file.exists(), "not moved aside either");
        assert_eq!(r.shared.pending.load(Ordering::SeqCst), QUEUE);
        r.shared.pending.store(0, Ordering::SeqCst);
        for d in [dir, disk] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[tokio::test]
    async fn file_names_come_from_a_hash_of_the_key_never_from_the_url() {
        let t = Tiers::new(|_| ());
        let url = "a.test/../../etc/passwd";
        t.cache.put(format!("https|{url}|ae="), entry("z", url, "", 4000, DAY_S));
        t.cache.put("https|a.test/%2e%2e%2f%00x|ae=".into(), entry("z", "a.test/%2e%2e%2f%00x", "", 4000, DAY_S));
        t.push_out();
        let names = files(&t.reserve);
        assert_eq!(names.len(), 2);
        for name in names {
            let (stem, ext) = name.rsplit_once('.').unwrap();
            assert!(stem.len() == 43 && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && ext == "c", "{name}");
        }
        assert!(t.cache.lookup(&format!("https|{url}|ae=")).await.is_some());
    }

    #[tokio::test]
    async fn the_zones_with_the_reserve_on_follow_their_setting() {
        let store = crate::store::testutil::temp_store();
        let on = store.create_zone("example.com").unwrap().id;
        store.create_zone("example.net").unwrap();
        assert!(zones_on(&store.snapshot()).is_empty(), "off by default");
        store.update_setting(&on, "cache_reserve", serde_json::json!("on")).unwrap();
        assert_eq!(zones_on(&store.snapshot()), [on.clone()].into());
        for bad in [serde_json::json!("ON"), serde_json::json!(true), serde_json::json!(""), serde_json::json!(1)] {
            assert!(store.update_setting(&on, "cache_reserve", bad.clone()).is_err(), "{bad}");
        }
        assert_eq!(zones_on(&store.snapshot()), [on.clone()].into(), "a refused change changes nothing");
        store.update_setting(&on, "cache_reserve", serde_json::json!("off")).unwrap();
        assert!(zones_on(&store.snapshot()).is_empty());

        // the cache follows the configuration: turned on, the zone's evicted objects go to the reserve
        let (disk, reserve) = (temp("follow-disk"), temp("follow-res"));
        let cache = Arc::new(Cache::with_disk(2000, disk.clone(), 64 * 1024).unwrap());
        assert!(cache.attach_reserve(Reserve::open(config(&reserve)).unwrap()).is_ok());
        let store = Arc::new(store);
        tokio::spawn(follow(store.clone(), cache.clone()));
        store.update_setting_async(&on, "cache_reserve", serde_json::json!("on")).await.unwrap();
        let push_out = |cache: &Cache| {
            cache.put(CSS.into(), entry(&on, "a.test/a.css", "", 4000, DAY_S));
            for i in 0..24 {
                cache.put(format!("https|f.test/filler{i}|ae="), entry("f", &format!("f.test/filler{i}"), "", 4000, DAY_S));
            }
            cache.flush();
        };
        for _ in 0..100 {
            if cache.reserve_usage().unwrap().1 > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            push_out(&cache);
        }
        assert_eq!(cache.reserve_usage().unwrap().1, 1);
        assert!(cache.lookup(CSS).await.is_some());
        store.update_setting_async(&on, "cache_reserve", serde_json::json!("off")).await.unwrap();
        let mut served = true;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cache.remove(CSS);
            push_out(&cache);
            served = cache.lookup(CSS).await.is_some();
            if !served {
                break;
            }
        }
        assert!(!served, "turned off: evicted objects are no longer kept or read back");
        for d in [disk, reserve] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
