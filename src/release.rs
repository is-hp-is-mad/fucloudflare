//! Rolling updates: the fleet replaces its own binary, one node at a time,
//! and goes back to what it ran before when that does not work out.
//!
//! A release is a binary signed with the operator's key (Ed25519; the nodes
//! only know the public half, so the API token alone cannot make them run
//! anything). It is uploaded to the primary, which then lets the replicas
//! take it one after the other -- the next one only once the one before
//! is back, in sync and has passed its trial -- and takes it itself last.
//!
//! On a node, the binary that the service manager starts stays where it is
//! and acts as a launcher: at start it looks into `<data-dir>/releases` and,
//! if a properly signed release is current there, becomes that release
//! (`exec`). A release is on trial at first. It goes back to what ran
//! before it -- an earlier release, or the launcher's own binary -- when it
//!
//! - does not stay up for the length of the trial, twice in a row;
//! - stays up but fails its self-test at the end of the trial (the node's
//!   listeners do not answer, a replica cannot reach its primary);
//! - hangs, so that it never gets to the self-test (a watchdog thread).
//!
//! The roll-out stops at the first node where that happens, or that does
//! not come back at all, and the nodes that had taken the release before
//! are told to go back as well, again one at a time: a failed update leaves
//! the whole fleet on what it ran before. Withdrawing a release by hand
//! does the same.
//!
//! A binary installed by hand (a new launcher) overrides all of this: the
//! releases that were rolled out on top of the one before are forgotten.

use crate::acme::{b64, unb64};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a release has to stay up to be trusted with the node.
const TRIAL: Duration = Duration::from_secs(45);
/// Starts a release gets to prove itself.
const TRIAL_STARTS: u32 = 2;
/// How long after the trial a release may take to pass its self-test
/// before the watchdog decides that it hangs.
const WATCHDOG: Duration = Duration::from_secs(60);
/// How long a release on trial may take from its start to its self-test,
/// however slow its start-up is, before it counts as hung.
pub const STARTUP_WATCHDOG: Duration = Duration::from_secs(600);
/// Set for the process a launcher turned into, to the launcher's path: it
/// never launches in circles, and knows what to turn into to start over.
const LAUNCHED: &str = "FUCF_LAUNCHED";

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    crate::acme::sha256(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What a signature is made over: the digest of the binary, in a sentence
/// that cannot be mistaken for anything else signed with the key.
fn statement(sha256: &str) -> Vec<u8> {
    format!("fucf release {sha256}").into_bytes()
}

/// A new signing key: `(private key to keep, public key for the nodes)`.
pub fn keygen() -> Result<(String, String), String> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).map_err(|_| "cannot generate a key")?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "cannot use the generated key")?;
    Ok((b64(pkcs8.as_ref()), b64(pair.public_key().as_ref())))
}

/// The public half of a private key.
pub fn public_key(private_key: &str) -> Result<String, String> {
    let pkcs8 = unb64(private_key.trim()).ok_or("the private key is not base64url")?;
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| "the private key is not an Ed25519 key")?;
    Ok(b64(pair.public_key().as_ref()))
}

/// The statement of a signature that also says when it was made, so that a
/// node can refuse a release signed before the one it trusts already.
fn statement_at(sha256: &str, at: u64) -> Vec<u8> {
    format!("fucf release v2 {sha256} signed {at}").into_bytes()
}

fn key_pair(private_key: &str) -> Result<Ed25519KeyPair, String> {
    let pkcs8 = unb64(private_key.trim()).ok_or("the private key is not base64url")?;
    Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| "the private key is not an Ed25519 key".to_string())
}

/// A signature with its time: `2.<unix seconds>.<signature>`.
pub fn sign(private_key: &str, sha256: &str) -> Result<String, String> {
    sign_at(private_key, sha256, crate::auth::unix_now() as u64)
}

pub fn sign_at(private_key: &str, sha256: &str, at: u64) -> Result<String, String> {
    let pair = key_pair(private_key)?;
    Ok(format!("2.{at}.{}", b64(pair.sign(&statement_at(sha256, at)).as_ref())))
}

/// The old kind of signature, without a time: the only kind builds before
/// the timed one take, for the release that brings this build to them.
pub fn sign_legacy(private_key: &str, sha256: &str) -> Result<String, String> {
    Ok(b64(key_pair(private_key)?.sign(&statement(sha256)).as_ref()))
}

/// When a signature says it was made (`None` for the old kind).
pub fn signed_at(signature: &str) -> Option<u64> {
    let rest = signature.trim().strip_prefix("2.")?;
    rest.split_once('.')?.0.parse().ok()
}

pub fn verify(public_key: &str, sha256: &str, signature: &str) -> Result<(), String> {
    let key = unb64(public_key.trim()).filter(|k| k.len() == 32).ok_or("the release key is not a 32-byte base64url public key")?;
    let signature = signature.trim();
    let (statement, sig) = match signature.strip_prefix("2.") {
        Some(rest) => {
            let (at, sig) = rest.split_once('.').ok_or("the signature is malformed")?;
            let at: u64 = at.parse().map_err(|_| "the signature's time is not a number")?;
            (statement_at(sha256, at), sig)
        }
        None => (statement(sha256), signature),
    };
    let sig = unb64(sig).ok_or("the signature is not base64url")?;
    UnparsedPublicKey::new(&ED25519, key).verify(&statement, &sig).map_err(|_| "the signature does not match the release key".to_string())
}

// ---------------------------------------------------------- on a node ----

/// A release that passed its trial is given up once the launcher had to
/// start it more than this many times ...
const CRASH_STARTS: usize = 5;
/// ... within this many seconds, without it staying up for `STABLE` between.
const CRASH_WINDOW: u64 = 30 * 60;
/// How long a release has to stay up for its earlier starts to be forgotten.
const STABLE: Duration = Duration::from_secs(15 * 60);

/// The launcher is about to turn into the committed release once more:
/// count it, and give the release up when it keeps being started.
fn note_start(state: &mut Local, own: &str, now: u64) {
    let Some(current) = state.current.clone().filter(|c| state.committed && c != own) else {
        return;
    };
    if state.crash_of.as_deref() != Some(current.as_str()) {
        (state.crash_of, state.crash_starts) = (Some(current.clone()), Vec::new());
    }
    state.crash_starts.retain(|at| now.saturating_sub(*at) < CRASH_WINDOW);
    state.crash_starts.push(now);
    if state.crash_starts.len() > CRASH_STARTS {
        tracing::error!(
            "release {current} had to be started {} times in {} min: it does not stay up here, going back to what ran before",
            state.crash_starts.len(),
            CRASH_WINDOW / 60
        );
        state.reject(&current);
        (state.crash_of, state.crash_starts) = (None, Vec::new());
    }
}

/// What a node knows about the releases it holds (`releases/state.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Local {
    /// The release to run, by digest.
    current: Option<String>,
    /// What ran before it: where to go back to.
    previous: Option<String>,
    /// `current` stayed up through its trial.
    committed: bool,
    /// Times `current` was started without getting that far.
    starts: u32,
    /// Releases that failed their trial here; never run again.
    bad: Vec<String>,
    /// Digest of the launcher all of this was rolled out on top of.
    base: Option<String>,
    /// The last submission this node heard of (see `Updater::forgive`).
    submission: Option<String>,
    /// When the newest release that passed its trial here was signed: a
    /// release signed earlier, or with the old kind of signature once there
    /// is such a time, is not installed (no going back to a known hole).
    floor: u64,
    /// When the launcher turned into `crash_of`, a release that had passed
    /// its trial (unix seconds, recent ones only): a release that only
    /// fails later (it leaks, it crashes after minutes) is given up too.
    crash_starts: Vec<u64>,
    crash_of: Option<String>,
}

impl Local {
    fn reject(&mut self, sha256: &str) {
        if !self.bad.iter().any(|b| b == sha256) {
            self.bad.push(sha256.to_string());
            let excess = self.bad.len().saturating_sub(16);
            self.bad.drain(..excess);
        }
        if self.current.as_deref() == Some(sha256) {
            // what ran before had proven itself
            (self.current, self.committed, self.starts) = (self.previous.take(), true, 0);
        } else if self.previous.as_deref() == Some(sha256) {
            self.previous = None;
        }
    }
}

/// Which release to run on a node whose own binary is `own`. Counts the
/// start if it is one more attempt of a release on trial, and drops
/// releases that used up their attempts (or are not `usable`: not on disk,
/// not signed) in favour of the one before.
fn pick(state: &mut Local, own: &str, usable: impl Fn(&str) -> bool) -> Option<String> {
    loop {
        let current = state.current.clone()?;
        let rejected = state.bad.contains(&current);
        if !rejected && current == own {
            return Some(current); // running already
        }
        if !rejected && usable(&current) && (state.committed || state.starts < TRIAL_STARTS) {
            if !state.committed {
                state.starts += 1;
            }
            return Some(current);
        }
        state.reject(&current);
    }
}

pub struct Updater {
    dir: PathBuf,
    /// Public key releases must be signed with; without one nothing is ever run.
    key: Option<String>,
    /// Digest of the binary this process runs.
    own: String,
    /// The binary the service manager starts: what to turn into to start over.
    launcher: PathBuf,
    /// This process is a release that a launcher turned into.
    launched: bool,
    trial: Duration,
    /// Run right before the process turns into another binary.
    before_exec: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Cached `releases/state.json` so `standing()` / `on_trial()` / `rejected()` never block on disk I/O.
    local: Mutex<Local>,
    lock: Mutex<()>,
}

impl Updater {
    pub fn new(data_dir: &Path, key: Option<String>) -> Updater {
        let exe = std::env::current_exe().unwrap_or_default();
        // the file may have been replaced since this process started
        let own = std::fs::read("/proc/self/exe").or_else(|_| std::fs::read(&exe)).map(|bytes| sha256_hex(&bytes)).unwrap_or_default();
        let exe = match exe.to_str().and_then(|p| p.strip_suffix(" (deleted)")) {
            Some(path) => PathBuf::from(path),
            None => exe,
        };
        let launcher = std::env::var_os(LAUNCHED).filter(|l| !l.is_empty()).map(PathBuf::from);
        let trial = std::env::var("FUCF_RELEASE_TRIAL").ok().and_then(|secs| secs.trim().parse().ok()).map(Duration::from_secs);
        let mut updater = Updater::with(data_dir.join("releases"), key, own);
        updater.launched = launcher.is_some();
        updater.launcher = launcher.unwrap_or(exe);
        updater.trial = trial.unwrap_or(TRIAL);
        updater
    }

    fn read_disk(dir: &Path) -> Local {
        std::fs::read(dir.join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn with(dir: PathBuf, key: Option<String>, own: String) -> Updater {
        let key = key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
        let initial = Self::read_disk(&dir);
        Updater {
            dir,
            key,
            own,
            launcher: PathBuf::new(),
            launched: false,
            trial: TRIAL,
            before_exec: OnceLock::new(),
            local: Mutex::new(initial),
            lock: Mutex::default(),
        }
    }

    /// Digest of the running binary.
    pub fn own(&self) -> &str {
        &self.own
    }

    pub fn enabled(&self) -> bool {
        self.key.is_some()
    }

    /// The public key releases are checked against.
    pub fn key(&self) -> Option<String> {
        self.key.clone()
    }

    pub fn on_exec(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.before_exec.set(Box::new(hook));
    }

    fn load(&self) -> Local {
        self.local.lock().unwrap().clone()
    }

    fn save(&self, state: &Local) -> Result<(), String> {
        *self.local.lock().unwrap() = state.clone();
        let (path, tmp) = (self.dir.join("state.json"), self.dir.join("state.json.tmp"));
        std::fs::create_dir_all(&self.dir)
            .and_then(|_| std::fs::write(&tmp, serde_json::to_vec(state).unwrap_or_default()))
            .and_then(|_| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    fn persist_state_file(&self, state: &Local) -> Result<(), String> {
        let (path, tmp) = (self.dir.join("state.json"), self.dir.join("state.json.tmp"));
        std::fs::create_dir_all(&self.dir)
            .and_then(|_| std::fs::write(&tmp, serde_json::to_vec(state).unwrap_or_default()))
            .and_then(|_| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// Releases that failed their trial on this node (cached in memory).
    pub fn rejected(&self) -> Vec<String> {
        self.local.lock().unwrap().bad.clone()
    }

    /// What this node tells its peers: whether its binary is trusted (not
    /// on trial), the last submission it heard of, and what failed here.
    pub fn standing(&self) -> (bool, String, Vec<String>) {
        let state = self.local.lock().unwrap();
        let on_trial = self.key.is_some() && state.current.as_deref() == Some(self.own.as_str()) && !state.committed;
        (!on_trial, state.submission.clone().unwrap_or_default(), state.bad.clone())
    }

    /// Is the running binary a release that has yet to pass its trial?
    pub fn on_trial(&self) -> bool {
        if self.key.is_none() {
            return false;
        }
        let state = self.local.lock().unwrap();
        state.current.as_deref() == Some(self.own.as_str()) && !state.committed
    }

    /// Is this release on disk, intact and signed with our key?
    fn usable(&self, sha256: &str) -> bool {
        let Some(key) = &self.key else { return false };
        let signed = std::fs::read_to_string(self.dir.join(format!("{sha256}.sig"))).is_ok_and(|sig| verify(key, sha256, &sig).is_ok());
        signed && std::fs::read(self.dir.join(sha256)).is_ok_and(|bytes| sha256_hex(&bytes) == sha256)
    }

    /// The signature of a release on disk here, if it holds (a binary
    /// rolled out to this node has one; one installed by hand has none).
    pub fn signature_of(&self, sha256: &str) -> Option<String> {
        let key = self.key.as_ref()?;
        if !is_digest(sha256) {
            return None;
        }
        let sig = std::fs::read_to_string(self.dir.join(format!("{sha256}.sig"))).ok()?;
        verify(key, sha256, &sig).is_ok().then(|| sig.trim().to_string())
    }

    /// How long a release on trial has to stay up (tunnel clients take longer to prove themselves).
    pub fn set_trial(&mut self, trial: Duration) {
        if std::env::var_os("FUCF_RELEASE_TRIAL").is_none() {
            self.trial = trial;
        }
    }

    /// The binary the service manager starts (what is turned into to start over).
    pub fn launcher(&self) -> &Path {
        &self.launcher
    }

    /// Check a release and put it on disk (running it is another matter).
    pub fn install(&self, sha256: &str, signature: &str, bytes: &[u8]) -> Result<(), String> {
        let key = self.key.as_ref().ok_or("no release key is configured on this node (--release-key): updates are off")?;
        if !is_digest(sha256) || sha256_hex(bytes) != sha256 {
            return Err("the release is not the one announced: its digest differs".into());
        }
        verify(key, sha256, signature)?;
        let floor = self.local.lock().unwrap().floor;
        if floor > 0 {
            match signed_at(signature) {
                None => return Err("the release has the old kind of signature, and this node already runs a release signed with a time: sign it again with fucf release-sign".into()),
                Some(at) if at < floor => {
                    return Err("the release was signed before the one this node trusts already: fleets do not go back to older releases this way (withdraw the newer one to go back)".into())
                }
                Some(_) => {}
            }
        }
        let path = self.dir.join(sha256);
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(&self.dir)?;
            let tmp = self.dir.join(format!("{sha256}.part"));
            std::fs::write(&tmp, bytes)?;
            #[cfg(unix)]
            std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            std::fs::rename(&tmp, &path)?;
            std::fs::write(self.dir.join(format!("{sha256}.sig")), signature.trim())
        };
        write().map_err(|e| format!("cannot store the release in {}: {e}", self.dir.display()))
    }

    pub fn read(&self, sha256: &str) -> std::io::Result<Vec<u8>> {
        if !is_digest(sha256) {
            return Err(std::io::Error::other("not a release digest"));
        }
        std::fs::read(self.dir.join(sha256))
    }

    /// Make an installed release the one to run (on trial).
    pub fn activate(&self, sha256: &str) -> Result<(), String> {
        let snapshot = {
            let _guard = self.lock.lock().unwrap();
            let mut state = self.local.lock().unwrap().clone();
            if state.bad.iter().any(|b| b == sha256) {
                return Err("this release failed on this node before".into());
            }
            if state.current.as_deref() != Some(sha256) {
                // go back to what is proven: the current release if it got that far, else the one before it
                if state.committed && state.current.is_some() {
                    state.previous = state.current.take();
                }
                (state.current, state.committed, state.starts) = (Some(sha256.to_string()), false, 0);
            }
            *self.local.lock().unwrap() = state.clone();
            state
        };
        self.persist_state_file(&snapshot)
    }

    /// Never run this release (again): if it is the current one, what ran
    /// before it is current again.
    pub fn reject(&self, sha256: &str) -> Result<(), String> {
        let snapshot = {
            let _guard = self.lock.lock().unwrap();
            let mut state = self.local.lock().unwrap().clone();
            state.reject(sha256);
            *self.local.lock().unwrap() = state.clone();
            state
        };
        self.persist_state_file(&snapshot)
    }

    /// A release was submitted (again): whatever happened to it on this
    /// node before no longer counts. Once per submission.
    pub fn forgive(&self, submission: &str, sha256: &str) {
        let snapshot = {
            let _guard = self.lock.lock().unwrap();
            let mut state = self.local.lock().unwrap().clone();
            if state.submission.as_deref() == Some(submission) {
                return;
            }
            state.submission = Some(submission.to_string());
            state.bad.retain(|b| b != sha256);
            *self.local.lock().unwrap() = state.clone();
            state
        };
        if let Err(e) = self.persist_state_file(&snapshot) {
            tracing::warn!("{e}");
        }
    }

    /// At start: turn into the release that should be running, if that is
    /// not this binary. Returns (with the reason, if there is something to
    /// say) when this binary is to go on.
    pub fn launch(&self) -> Option<String> {
        self.key.as_ref()?;
        let (target, to_persist) = {
            let _guard = self.lock.lock().unwrap();
            let mut state = self.local.lock().unwrap().clone();
            let before = state.clone();
            if !self.launched && state.base.as_deref() != Some(self.own.as_str()) {
                // a binary installed by hand: what was rolled out on top of the one before is history
                if state.current.is_some() {
                    tracing::info!("this binary is new here: forgetting the releases rolled out on top of the one before");
                }
                // (but not the newest signing time trusted: a binary put in
                // by hand must not open the way back to older signed releases)
                state = Local { base: Some(self.own.clone()), floor: state.floor, ..Default::default() };
            }
            if !self.launched {
                note_start(&mut state, &self.own, unix_secs());
            }
            let target = pick(&mut state, &self.own, |sha| self.usable(sha));
            let changed = state != before;
            if changed {
                *self.local.lock().unwrap() = state.clone();
            }
            (target, changed.then_some(state))
        };
        if let Some(state) = to_persist {
            if let Err(e) = self.persist_state_file(&state) {
                return Some(e);
            }
        }
        let target = target.filter(|sha| *sha != self.own)?;
        if self.launched {
            return Some(format!("started as a release, but release {target} is current: staying"));
        }
        Some(format!("cannot start release {target}: {}", exec(&self.dir.join(&target), Some(&self.launcher))))
    }

    /// Start over as whatever should be running now (decided by the
    /// launcher, which this process turns into). Only returns, with the
    /// reason, if that did not work.
    pub fn relaunch(&self) -> String {
        if let Some(hook) = self.before_exec.get() {
            hook();
        }
        format!("cannot start {}: {}", self.launcher.display(), exec(&self.launcher, None))
    }

    /// The trial of the running release is over: it has passed, or it goes.
    /// Returns whether this process is to start over (as what ran before).
    fn conclude(&self, verdict: Result<(), String>) -> bool {
        let (snapshot, restart) = {
            let _guard = self.lock.lock().unwrap();
            let mut state = self.local.lock().unwrap().clone();
            if state.current.as_deref() != Some(self.own.as_str()) || state.committed {
                return false;
            }
            match verdict {
                Ok(()) => {
                    (state.committed, state.starts) = (true, 0);
                    let sig = std::fs::read_to_string(self.dir.join(format!("{}.sig", self.own))).unwrap_or_default();
                    state.floor = state.floor.max(signed_at(&sig).unwrap_or(0));
                    tracing::info!("release {} has passed its trial", self.own);
                }
                Err(reason) => {
                    tracing::error!("release {} does not work on this node ({reason}): going back to what ran before", self.own);
                    state.reject(&self.own);
                }
            }
            *self.local.lock().unwrap() = state.clone();
            let restart = !state.committed || state.current.as_deref() != Some(self.own.as_str());
            (state, restart)
        };
        if let Err(e) = self.persist_state_file(&snapshot) {
            tracing::warn!("{e}");
        }
        restart
    }

    /// Start over, or stop for the service manager to do it.
    fn start_over(&self) -> ! {
        tracing::error!("{}", self.relaunch());
        std::process::exit(1)
    }

    /// Once this binary has run long enough: if it is a release on trial,
    /// `check` decides whether it stays. Releases no longer needed are deleted.
    pub async fn settle<F, Fut>(self: Arc<Self>, check: F)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        if self.key.is_none() {
            return;
        }
        tokio::time::sleep(self.trial).await;
        if self.on_trial() {
            let verdict = check().await;
            let this = self.clone();
            let should_restart = tokio::task::spawn_blocking(move || this.conclude(verdict))
                .await
                .unwrap_or(false);
            if should_restart {
                let this = self.clone();
                let _ = tokio::task::spawn_blocking(move || this.start_over()).await;
            }
        }
        let this = self.clone();
        let _ = tokio::task::spawn_blocking(move || this.tidy()).await;
        // up long enough: the starts counted so far were not a crash loop
        let wait = STABLE.saturating_sub(self.trial);
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let _ = tokio::task::spawn_blocking(move || self.forget_starts()).await;
        });
    }

    /// The running release stayed up: forget how often it was started.
    fn forget_starts(&self) {
        let snapshot = {
            let _guard = self.lock.lock().unwrap();
            let mut state = self.local.lock().unwrap().clone();
            if state.crash_starts.is_empty() || state.crash_of.as_deref() != Some(self.own.as_str()) {
                return;
            }
            state.crash_starts.clear();
            *self.local.lock().unwrap() = state.clone();
            state
        };
        if let Err(e) = self.persist_state_file(&snapshot) {
            tracing::warn!("{e}");
        }
    }

    /// Delete the releases nobody needs any more: all but the current one,
    /// the one to go back to, the one the fleet is rolling out (on the
    /// primary, which hands it to the replicas), and whatever arrived in
    /// the last minutes (it may be about to become one of those).
    fn tidy(&self) {
        let state = {
            let _guard = self.lock.lock().unwrap();
            self.local.lock().unwrap().clone()
        };
        let rolling: Option<String> = std::fs::read(self.dir.join("target.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|target| target["sha256"].as_str().map(String::from));
        let keep: Vec<&String> = state.current.iter().chain(&state.previous).chain(&rolling).collect();
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let digest = name.split('.').next().unwrap_or_default();
            let fresh = entry.metadata().and_then(|m| m.modified()).is_ok_and(|at| at.elapsed().is_ok_and(|age| age < Duration::from_secs(600)));
            if is_digest(digest) && !fresh && !keep.iter().any(|k| *k == digest) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// A release on trial that never gets to its self-test (it hangs) is
    /// taken off the node by a thread of its own.
    pub fn watchdog(self: &Arc<Self>) {
        self.watchdog_after(self.trial + WATCHDOG);
    }

    /// The same, with a deadline of its own: started right after
    /// [`Updater::launch`], it also catches a release that hangs before it
    /// even gets to setting up its self-test (opening the store, binding).
    pub fn watchdog_after(self: &Arc<Self>, deadline: Duration) {
        if !self.on_trial() {
            return;
        }
        let this = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(deadline);
            if this.on_trial() && this.conclude(Err("it never finished its self-test".into())) {
                this.start_over();
            }
        });
    }
}

/// Replace this process by `path`, with the same arguments and environment.
/// A release is told which launcher it came from. Only returns if that did
/// not work.
#[cfg(unix)]
fn exec(path: &Path, launcher: Option<&Path>) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    let mut args = std::env::args_os();
    let mut command = std::process::Command::new(path);
    if let Some(name) = args.next() {
        command.arg0(name);
    }
    match launcher {
        Some(launcher) => command.env(LAUNCHED, launcher),
        None => command.env_remove(LAUNCHED),
    };
    // the listeners stay open for the next binary: visitors wait instead of being refused
    crate::handoff::prepare_exec(&mut command);
    let error = command.args(args).exec();
    crate::handoff::exec_failed();
    error
}

#[cfg(not(unix))]
fn exec(_: &Path, _: Option<&Path>) -> std::io::Error {
    std::io::Error::other("a process cannot be replaced in place on this platform")
}

// ------------------------------------------------------ on the primary ----

/// A replica as the roll-out sees it.
#[derive(Debug, Clone, Serialize)]
pub struct PeerView {
    pub name: String,
    pub online: bool,
    /// Runs the current configuration.
    pub in_sync: bool,
    /// Digest of the binary it runs (empty: it did not say).
    pub exe: String,
    /// That binary is not on trial (any more).
    pub trusted: bool,
    /// It tried the release and went back.
    pub rejected: bool,
    /// An accelerate (edge) node: these take a release after the full nodes.
    #[serde(default)]
    pub accelerate: bool,
}

/// The primary itself, as the roll-out sees it.
#[derive(Debug, Clone, Copy)]
pub struct Own<'a> {
    pub exe: &'a str,
    pub trusted: bool,
    pub rejected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    /// No release to roll out.
    Idle,
    /// The primary just started and waits for the replicas to get in touch
    /// (or to hear of those that get in touch with other peers only).
    Starting,
    /// `node` has leave to update: it is `updating`, or back and `settling`.
    Rolling { node: String, step: &'static str },
    /// Every full replica runs the release: now the primary itself.
    UpdatingPrimary,
    /// The roll-out is paused by the operator: `next` waits for leave
    /// (the node that had it when the pause came finishes first).
    Paused { next: String },
    Done,
    /// The roll-out failed: `node` goes back to what it ran before.
    RollingBack { node: String, reason: String },
    /// ... and so does the primary, last.
    RevertingPrimary { reason: String },
    /// The roll-out failed, and nobody runs the release (any more).
    Failed { reason: String },
}

/// What a node may do about the release right now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Leave {
    None,
    Update,
    Revert,
}

/// What became of a release (kept by the primary across restarts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    Rolling,
    Done,
    Failed { reason: String },
}

struct Grant {
    node: String,
    sha256: String,
    /// Leave to go back, not to update.
    revert: bool,
    at: Instant,
    /// Since when the node is back on the release and in sync.
    back: Option<Instant>,
    /// It was back at some point, but not for the whole soak.
    was_back: bool,
    /// When it was last seen on the release and in sync: a node that is
    /// heard of a little late now and then does not start its soak over.
    synced: Option<Instant>,
}

/// The primary's side of a roll-out: who may update (or go back) now.
pub struct Rollout {
    /// How long a node has to stay up on the release, after its trial,
    /// before the next one goes.
    pub soak: Duration,
    /// How long a node gets to come back on the release.
    pub patience: Duration,
    /// How long after its own start the primary waits before deciding anything.
    pub grace: Duration,
    /// How long after its own start the primary waits before it takes it that
    /// nobody is left to update: a node that gets in touch with other peers only
    /// (an accelerate node that pulls from another one) is heard of here by way
    /// of their reports, which takes up to [`crate::fleet::HEARD_FRESH`].
    pub hear: Duration,
    /// How long after its own start the primary waits for a node that is there
    /// to say what it runs, before it takes it that nobody is left to update.
    /// That a node it does not sync with is there, it hears with every report
    /// of the peer that node syncs with (crate::fleet::Vouch); what the node
    /// runs, only from a report of the node's own that says so and comes
    /// through while it is still fresh (crate::reports), which may take a few
    /// of them. A node that never says what it runs (an older build, or
    /// releases turned off there) is not waited for longer than this.
    pub hear_what: Duration,
    started: Instant,
    granted: Option<Grant>,
    /// The release that failed, and why: all that is left to do is going back.
    failed: Option<(String, String)>,
    /// The release that made it onto the whole fleet.
    accepted: Option<String>,
    /// Nodes that did not go back when told to: not waited for again.
    stuck: Vec<String>,
    /// The order the nodes take a release in (names; those not listed come
    /// after, by name). Full nodes always go before accelerate nodes, the
    /// primary after the full nodes.
    pub order: Vec<String>,
    /// No node gets leave to update while this is set (going back still goes on).
    pub paused: bool,
    pub phase: Phase,
}

impl Default for Rollout {
    fn default() -> Self {
        Rollout {
            soak: Duration::from_secs(15),
            patience: Duration::from_secs(300),
            grace: Duration::from_secs(20),
            hear: crate::fleet::HEARD_FRESH,
            hear_what: Duration::from_secs(600),
            started: Instant::now(),
            granted: None,
            failed: None,
            accepted: None,
            stuck: Vec::new(),
            order: Vec::new(),
            paused: false,
            phase: Phase::Idle,
        }
    }
}

impl Rollout {
    /// Timings that go with a trial of this length.
    fn timed(trial: Duration) -> Rollout {
        Rollout { soak: trial / 3, grace: Duration::from_secs(20).min(trial * 4), ..Default::default() }
    }

    /// May `node`, which runs something else, replace its binary by release
    /// `sha256` now -- or, running it, must it go back?
    pub fn leave(&self, node: &str, sha256: &str) -> Leave {
        match &self.granted {
            Some(g) if g.node == node && g.sha256 == sha256 => {
                if g.revert {
                    Leave::Revert
                } else {
                    Leave::Update
                }
            }
            _ => Leave::None,
        }
    }

    /// A release was (re)submitted: whatever happened to an earlier one is history.
    pub fn restart(&mut self) {
        (self.granted, self.failed, self.accepted) = (None, None, None);
        self.stuck.clear();
    }

    /// The release does not work out (or is withdrawn): everyone goes back.
    pub fn fail(&mut self, sha256: &str, reason: String) {
        tracing::warn!("roll-out of release {sha256} failed ({reason}): the fleet goes back to what it ran before");
        self.restart();
        self.failed = Some((sha256.to_string(), reason));
    }

    /// Pick up where a primary left off before its restart.
    pub fn resume(&mut self, sha256: &str, outcome: &Outcome) {
        self.restart();
        match outcome {
            Outcome::Rolling => {}
            Outcome::Done => self.accepted = Some(sha256.to_string()),
            Outcome::Failed { reason } => self.failed = Some((sha256.to_string(), reason.clone())),
        }
    }

    pub fn outcome(&self, sha256: &str) -> Outcome {
        if let Some((_, reason)) = self.failed.as_ref().filter(|(sha, _)| sha == sha256) {
            return Outcome::Failed { reason: reason.clone() };
        }
        if self.accepted.as_deref() == Some(sha256) {
            return Outcome::Done;
        }
        Outcome::Rolling
    }

    /// Look at the fleet and decide what happens next.
    pub fn step(&mut self, target: Option<&str>, own: Own, peers: &[PeerView], now: Instant) -> Phase {
        self.phase = self.decide(target, own, peers, now);
        self.phase.clone()
    }

    fn decide(&mut self, target: Option<&str>, own: Own, peers: &[PeerView], now: Instant) -> Phase {
        let Some(target) = target else {
            self.restart();
            return Phase::Idle;
        };
        if self.accepted.as_deref() == Some(target) {
            return Phase::Done;
        }
        if now.duration_since(self.started) < self.grace {
            return Phase::Starting;
        }
        if let Some((_, reason)) = self.failed.clone().filter(|(sha, _)| sha == target) {
            return self.roll_back(target, reason, own, peers, now);
        }
        if let Some(peer) = peers.iter().find(|p| p.online && p.rejected) {
            let reason = format!("{} could not run the release and went back to what it ran before", peer.name);
            return self.fail_now(target, reason, own, peers, now);
        }
        self.granted = self.granted.take().filter(|g| g.sha256 == target && !g.revert);
        if let Some(grant) = &mut self.granted {
            let node = grant.node.clone();
            let view = peers.iter().find(|p| p.name == node);
            let on_release = view.is_some_and(|p| p.online && p.exe == target && p.trusted);
            if on_release && view.is_some_and(|p| p.in_sync) {
                grant.synced = Some(now);
            }
            // in sync, or it was a moment ago (SYNC_LAG): only a node that stays behind starts over
            let lately_in_sync = grant.synced.is_some_and(|at| now.saturating_duration_since(at) < crate::fleet::SYNC_LAG);
            let back = on_release && lately_in_sync;
            if !back {
                grant.back = None;
                if now.duration_since(grant.at) > self.patience {
                    let why = not_back(view, target, grant.was_back, self.soak);
                    let reason = format!("{node} did not come back on the release within {} s: {why}", self.patience.as_secs());
                    return self.fail_now(target, reason, own, peers, now);
                }
                return Phase::Rolling { node, step: "updating" };
            }
            grant.was_back = true;
            if now.duration_since(*grant.back.get_or_insert(now)) < self.soak {
                return Phase::Rolling { node, step: "settling" };
            }
            self.granted = None;
        }
        // replicas that do not say what they run do not take releases
        let mut waiting: Vec<&PeerView> = peers.iter().filter(|p| p.online && !p.exe.is_empty() && p.exe != target).collect();
        waiting.sort_by_key(|p| self.rank(p));
        // the full replicas first, then the primary itself, then the accelerate nodes
        if let Some(next) = waiting.iter().find(|p| !p.accelerate) {
            return self.grant(next, target, now);
        }
        if own.exe == target && !own.trusted {
            return Phase::UpdatingPrimary; // on trial
        }
        if own.exe != target {
            if own.rejected {
                let reason = "the primary could not run the release and went back to what it ran before".to_string();
                return self.fail_now(target, reason, own, peers, now);
            }
            if self.paused {
                return Phase::Paused { next: String::new() };
            }
            return Phase::UpdatingPrimary;
        }
        if let Some(next) = waiting.first() {
            return self.grant(next, target, now);
        }
        // the primary itself may just have started on the release: a node it hears of
        // only through other peers is not in the list yet, and would be left out for good
        let up = now.duration_since(self.started);
        if up < self.hear {
            return Phase::Starting;
        }
        // ... or is in the list as there, without what it runs: left out just the same
        // (once the release counts as done, nobody is given leave to take it)
        if up < self.hear_what {
            if let Some(unsaid) = peers.iter().find(|p| p.online && p.exe.is_empty()) {
                tracing::debug!("roll-out of release {target}: waiting to hear what {} runs", unsaid.name);
                return Phase::Starting;
            }
        }
        tracing::info!("release {target} runs on the whole fleet");
        self.accepted = Some(target.to_string());
        Phase::Done
    }

    /// Where a node comes in the roll-out: accelerate nodes last, then the
    /// configured order, then the name.
    fn rank(&self, p: &PeerView) -> (bool, usize, String) {
        let at = self.order.iter().position(|n| n.eq_ignore_ascii_case(&p.name)).unwrap_or(usize::MAX);
        (p.accelerate, at, p.name.clone())
    }

    /// Give `next` leave to update -- unless the roll-out is paused.
    fn grant(&mut self, next: &PeerView, target: &str, now: Instant) -> Phase {
        if self.paused {
            return Phase::Paused { next: next.name.clone() };
        }
        tracing::info!("roll-out of release {target}: {} goes now", next.name);
        self.granted = Some(Grant { node: next.name.clone(), sha256: target.to_string(), revert: false, at: now, back: None, was_back: false, synced: None });
        Phase::Rolling { node: next.name.clone(), step: "updating" }
    }

    fn fail_now(&mut self, target: &str, reason: String, own: Own, peers: &[PeerView], now: Instant) -> Phase {
        self.fail(target, reason.clone());
        self.roll_back(target, reason, own, peers, now)
    }

    /// After a failure: the nodes that run the release go back, one at a
    /// time, the primary last.
    fn roll_back(&mut self, target: &str, reason: String, own: Own, peers: &[PeerView], now: Instant) -> Phase {
        if let Some(grant) = self.granted.take().filter(|g| g.sha256 == target && g.revert) {
            let off = peers.iter().any(|p| p.name == grant.node && p.online && p.in_sync && p.exe != target);
            if !off && now.duration_since(grant.at) <= self.patience / 5 {
                let node = grant.node.clone();
                self.granted = Some(grant);
                return Phase::RollingBack { node, reason };
            }
            if !off {
                tracing::warn!("{} does not go back from release {target}: not waiting for it", grant.node);
                self.stuck.push(grant.node);
            }
        }
        let mut on_it: Vec<&PeerView> = peers.iter().filter(|p| p.online && p.exe == target && !self.stuck.contains(&p.name)).collect();
        on_it.sort_by_key(|p| self.rank(p));
        if let Some(next) = on_it.first() {
            tracing::warn!("release {target} failed: {} goes back now", next.name);
            self.granted = Some(Grant { node: next.name.clone(), sha256: target.to_string(), revert: true, at: now, back: None, was_back: false, synced: None });
            return Phase::RollingBack { node: next.name.clone(), reason };
        }
        if own.exe == target {
            return Phase::RevertingPrimary { reason };
        }
        Phase::Failed { reason }
    }
}

/// Why a node given leave to update is not back on the release (for the
/// reason a failed roll-out gives): what is missing right now.
fn not_back(view: Option<&PeerView>, target: &str, was_back: bool, soak: Duration) -> String {
    let now = match view {
        None => "it has not been heard from since".to_string(),
        Some(p) if !p.online => "it has not been heard from for a minute or more".to_string(),
        Some(p) if p.exe != target => "it still runs another build (it did not switch, or went back by itself)".to_string(),
        Some(p) if !p.trusted => "it runs the release but is still on trial (its self-test has not passed)".to_string(),
        Some(_) => "it runs the release but its configuration stays behind this node's".to_string(),
    };
    if was_back {
        format!("{now}; it was back now and then, never for the whole {} s watch", soak.as_secs())
    } else {
        now
    }
}

/// The release the fleet is to run (`releases/target.json` on the primary).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    /// One per submission: the same binary submitted again is a new attempt.
    pub id: String,
    pub sha256: String,
    pub signature: String,
    pub size: u64,
    pub submitted_at: String,
    /// The GitHub release it came from (`build-<commit>`), if it did.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    /// `auto` (taken from GitHub by crate::autoupdate) or `manual` (uploaded).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trigger: String,
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// How long a roll-out plan passed on by a peer counts (see [`Releases::relay`]).
const RELAY_FRESH_MS: u64 = 30_000;
/// Roll-outs kept in the history, and what happened to the nodes in each.
const HISTORY_ROUNDS: usize = 30;
const HISTORY_EVENTS: usize = 64;

/// What the operator set for roll-outs (crate::autoupdate): the order the
/// nodes go in, whether to go on at all, how long each node is watched.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    pub order: Vec<String>,
    pub paused: bool,
    /// How long a node has to stay up and in sync on the release, after its
    /// trial, before the next one goes (`None`: a third of the trial).
    pub soak: Option<Duration>,
}

/// One roll-out, as the history keeps it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Round {
    pub id: String,
    pub sha256: String,
    pub tag: String,
    pub trigger: String,
    pub started_at: String,
    pub finished_at: String,
    /// `rolling`, `done`, `failed` or `forgotten`.
    pub state: String,
    pub reason: String,
    /// What each node ran when the roll-out began.
    pub before: std::collections::BTreeMap<String, String>,
    pub events: Vec<RoundEvent>,
}

/// A node took the release (`updated`) or left it again (`went_back`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoundEvent {
    pub at: String,
    pub node: String,
    pub what: String,
    /// What it runs from then on.
    pub exe: String,
}

#[derive(Default)]
struct History {
    rounds: Vec<Round>,
    /// What each node was last seen running, to tell when that changes.
    seen: std::collections::HashMap<String, String>,
    dirty: bool,
}

impl History {
    fn round(&mut self, id: &str) -> Option<&mut Round> {
        self.rounds.iter_mut().rev().find(|r| r.id == id)
    }

    fn begin(&mut self, target: &Target) {
        self.rounds.push(Round {
            id: target.id.clone(),
            sha256: target.sha256.clone(),
            tag: target.tag.clone(),
            trigger: target.trigger.clone(),
            started_at: target.submitted_at.clone(),
            state: "rolling".into(),
            ..Default::default()
        });
        let excess = self.rounds.len().saturating_sub(HISTORY_ROUNDS);
        self.rounds.drain(..excess);
        self.dirty = true;
    }

    /// Take note of what the nodes run now (`nodes`: name and digest).
    fn observe(&mut self, target: &Target, nodes: &[(String, String)]) {
        let Some(round) = self.rounds.iter_mut().rev().find(|r| r.id == target.id) else { return };
        let mut dirty = false;
        if round.before.is_empty() && !nodes.is_empty() {
            round.before = nodes.iter().cloned().collect();
            dirty = true;
        }
        for (node, exe) in nodes {
            let before = self.seen.insert(node.clone(), exe.clone());
            let Some(before) = before.filter(|b| b != exe) else { continue };
            let what = if *exe == target.sha256 {
                "updated"
            } else if before == target.sha256 {
                "went_back"
            } else {
                continue;
            };
            if round.events.len() < HISTORY_EVENTS {
                round.events.push(RoundEvent { at: crate::store::now(), node: node.clone(), what: what.into(), exe: exe.clone() });
                dirty = true;
            }
        }
        let (state, reason) = match &target.outcome {
            Outcome::Rolling => ("rolling", String::new()),
            Outcome::Done => ("done", String::new()),
            Outcome::Failed { reason } => ("failed", reason.clone()),
        };
        if round.state != state && round.state != "forgotten" {
            (round.state, round.reason) = (state.to_string(), reason);
            round.finished_at = if state == "rolling" { String::new() } else { crate::store::now() };
            dirty = true;
        }
        self.dirty |= dirty;
    }
}

/// Everything about releases on one node: its own binaries and, on the
/// primary, the roll-out.
pub struct Releases {
    pub updater: Arc<Updater>,
    target: Mutex<Option<Target>>,
    rollout: Mutex<Rollout>,
    history: Mutex<History>,
    /// The roll-out plan of the coordinator, as a peer passed it on (with
    /// when the coordinator made it): handed to the nodes that do not get in
    /// touch with the coordinator themselves.
    relayed: Mutex<Option<Value>>,
    /// The coordinator's account of rolling updates (crate::autoupdate),
    /// with when it last changed (unix ms): made on the coordinator, passed
    /// round the fleet with the plan, so that any full node's panel shows it.
    progress: Mutex<Option<(u64, Value)>>,
    /// This node's name in the fleet.
    name: OnceLock<Box<dyn Fn() -> String + Send + Sync>>,
    /// The binary handed out, compressed (see [`Releases::binary_packed`]):
    /// made once per release. The lock also keeps two nodes that ask at
    /// once from compressing it twice.
    packed: Mutex<Option<(String, bytes::Bytes)>>,
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Releases {
    pub fn new(updater: Arc<Updater>, primary: bool) -> Releases {
        let target: Option<Target> = Some(updater.dir.join("target.json"))
            .filter(|_| primary && updater.enabled())
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let mut rollout = Rollout::timed(updater.trial);
        if let Some(target) = &target {
            rollout.resume(&target.sha256, &target.outcome);
        }
        let rounds: Vec<Round> = Some(updater.dir.join("history.json"))
            .filter(|_| primary && updater.enabled())
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Releases {
            updater,
            target: Mutex::new(target),
            rollout: Mutex::new(rollout),
            history: Mutex::new(History { rounds, ..Default::default() }),
            relayed: Mutex::new(None),
            progress: Mutex::new(None),
            name: OnceLock::new(),
            packed: Mutex::new(None),
        }
    }

    /// How to tell this node's name (it may change with the configuration).
    pub fn named(&self, name: impl Fn() -> String + Send + Sync + 'static) {
        let _ = self.name.set(Box::new(name));
    }

    pub fn me(&self) -> String {
        self.name.get().map(|name| name()).unwrap_or_default()
    }

    /// The roll-outs this node ran, newest last.
    pub fn history(&self) -> Vec<Round> {
        self.history.lock().unwrap().rounds.clone()
    }

    fn persist_history(&self) {
        let rounds = {
            let mut history = self.history.lock().unwrap();
            if !std::mem::take(&mut history.dirty) {
                return;
            }
            history.rounds.clone()
        };
        let path = self.updater.dir.join("history.json");
        let tmp = self.updater.dir.join("history.json.tmp");
        let written = std::fs::create_dir_all(&self.updater.dir)
            .and_then(|_| std::fs::write(&tmp, serde_json::to_vec(&rounds).unwrap_or_default()))
            .and_then(|_| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            tracing::warn!("cannot write {}: {e}", path.display());
        }
    }

    /// The whole of the fleet's release, with what became of it.
    pub fn current(&self) -> Option<Target> {
        self.target.lock().unwrap().clone()
    }

    /// The phase of this node's roll-out right now.
    pub fn phase(&self) -> Phase {
        self.rollout.lock().unwrap().phase.clone()
    }

    /// Apply what the operator set (order, pause, soak).
    pub fn configure(&self, plan: &Plan) {
        let mut rollout = self.rollout.lock().unwrap();
        rollout.order = plan.order.clone();
        rollout.paused = plan.paused;
        if let Some(soak) = plan.soak {
            rollout.soak = soak;
        }
    }

    /// A peer passed on the coordinator's roll-out plan: kept if it is
    /// fresh and newer than the one kept (so that plans passed round in a
    /// circle die out).
    pub fn relay(&self, plan: &Value) {
        let Some(issued) = plan["issued_ms"].as_u64() else { return };
        if issued + RELAY_FRESH_MS < unix_ms() || plan["sha256"].as_str().is_none_or(|sha| !is_digest(sha)) {
            return;
        }
        let mut relayed = self.relayed.lock().unwrap();
        if relayed.as_ref().and_then(|r| r["issued_ms"].as_u64()).is_none_or(|kept| kept < issued) {
            let mut plan = plan.clone();
            // (the account goes on by itself, only to the nodes that lack it: see Self::directive)
            if let Some(plan) = plan.as_object_mut() {
                plan.remove("progress");
                plan.remove("progress_at");
            }
            *relayed = Some(plan);
        }
    }

    /// Coordinator: what it has to tell of rolling updates now. Marked as
    /// new (and so sent round again) only when it changed.
    pub fn publish_progress(&self, value: Value) {
        let mut progress = self.progress.lock().unwrap();
        if progress.as_ref().is_some_and(|(_, held)| *held == value) {
            return;
        }
        let at = unix_ms().max(progress.as_ref().map_or(0, |(at, _)| at + 1));
        *progress = Some((at, value));
    }

    /// A peer passed on the coordinator's account (made at `at`): kept if
    /// newer than the one held.
    pub fn take_progress(&self, at: u64, value: &Value) {
        if at == 0 || !value.is_object() {
            return;
        }
        let mut progress = self.progress.lock().unwrap();
        if progress.as_ref().is_none_or(|(held, _)| *held < at) {
            *progress = Some((at, value.clone()));
        }
    }

    /// The coordinator's account held here, and when it was made.
    pub fn progress(&self) -> Option<(u64, Value)> {
        self.progress.lock().unwrap().clone()
    }

    /// What goes with a plan handed to a node that holds the account made
    /// at `have` (`None`: a node that does not ask for it): when the one
    /// held here was made, and the account itself if the node lacks it.
    fn progress_for(&self, plan: &mut Value, have: Option<u64>) {
        let progress = self.progress.lock().unwrap();
        let Some((at, value)) = progress.as_ref() else { return };
        plan["progress_at"] = json!(at);
        if have.is_some_and(|have| have < *at) {
            plan["progress"] = value.clone();
        }
    }

    /// For tests elsewhere: the roll-out of the current release ended so.
    #[cfg(test)]
    pub(crate) fn end_for_test(&self, outcome: Outcome) {
        let mut target = self.target.lock().unwrap();
        if let Some(target) = target.as_mut() {
            self.rollout.lock().unwrap().resume(&target.sha256, &outcome);
            target.outcome = outcome;
        }
    }

    /// The coordinator's plan as passed on by a peer, while it is fresh.
    fn relayed(&self) -> Option<Value> {
        let relayed = self.relayed.lock().unwrap();
        relayed.as_ref().filter(|r| r["issued_ms"].as_u64().is_some_and(|issued| issued + RELAY_FRESH_MS >= unix_ms())).cloned()
    }

    fn persist(&self, target: &Option<Target>) {
        let path = self.updater.dir.join("target.json");
        let done = match target {
            Some(target) => std::fs::create_dir_all(&self.updater.dir).and_then(|_| std::fs::write(&path, serde_json::to_vec(target).unwrap_or_default())),
            None => std::fs::remove_file(&path).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }),
        };
        if let Err(e) = done {
            tracing::warn!("cannot write {}: {e}", path.display());
        }
    }

    /// The submission and digest of the release the fleet is to run.
    pub fn target(&self) -> Option<(String, String)> {
        self.target.lock().unwrap().as_ref().map(|t| (t.id.clone(), t.sha256.clone()))
    }

    /// Primary/Peer: a release is uploaded. It is checked, kept, and rolled out.
    pub fn submit(&self, sha256: &str, signature: &str, bytes: &[u8]) -> Result<Target, String> {
        self.submit_as(sha256, signature, bytes, "", "manual")
    }

    /// [`Self::submit`], saying where the release came from (a GitHub tag)
    /// and what submitted it (`auto` or `manual`).
    pub fn submit_as(&self, sha256: &str, signature: &str, bytes: &[u8], tag: &str, trigger: &str) -> Result<Target, String> {
        {
            let rollout = self.rollout.lock().unwrap();
            if matches!(rollout.phase, Phase::RollingBack { .. } | Phase::RevertingPrimary { .. }) {
                return Err("the fleet is still going back from the release that failed: try again when it is done".into());
            }
        }
        self.updater.install(sha256, signature, bytes)?;
        let new = Target {
            id: uuid::Uuid::new_v4().simple().to_string(),
            sha256: sha256.to_string(),
            signature: signature.trim().to_string(),
            size: bytes.len() as u64,
            submitted_at: crate::store::now(),
            tag: tag.to_string(),
            trigger: trigger.to_string(),
            outcome: Outcome::Rolling,
        };
        self.updater.forgive(&new.id, sha256);
        let to_persist = {
            let mut target = self.target.lock().unwrap();
            let mut rollout = self.rollout.lock().unwrap();
            if matches!(rollout.phase, Phase::RollingBack { .. } | Phase::RevertingPrimary { .. }) {
                return Err("the fleet is still going back from the release that failed: try again when it is done".into());
            }
            rollout.restart();
            tracing::info!("release {sha256} submitted ({} bytes): rolling it out", bytes.len());
            *target = Some(new.clone());
            self.history.lock().unwrap().begin(&new);
            target.clone()
        };
        self.persist(&to_persist);
        self.persist_history();
        Ok(new)
    }

    /// Primary/Peer: take the release back. Every node that runs it goes back
    /// to what it ran before -- unless it is only to be forgotten (`forget`:
    /// the nodes stay as they are, and nothing more is rolled out).
    pub fn withdraw(&self, sha256: &str, forget: bool) -> Result<(), String> {
        let to_persist = {
            let mut target = self.target.lock().unwrap();
            let mut rollout = self.rollout.lock().unwrap();
            let Some(current) = target.as_mut().filter(|t| t.sha256 == sha256) else {
                return Err("that is not the release of this fleet".into());
            };
            if forget {
                tracing::info!("release {sha256} is forgotten: the nodes stay on what they run");
                let mut history = self.history.lock().unwrap();
                if let Some(round) = history.round(&current.id).filter(|r| r.state == "rolling") {
                    (round.state, round.finished_at) = ("forgotten".into(), crate::store::now());
                    history.dirty = true;
                }
                drop(history);
                rollout.restart();
                *target = None;
            } else if !matches!(current.outcome, Outcome::Failed { .. }) {
                rollout.fail(sha256, "withdrawn by the operator".into());
                current.outcome = rollout.outcome(sha256);
            }
            target.clone()
        };
        self.persist(&to_persist);
        self.persist_history();
        Ok(())
    }

    /// The binary of the fleet's release, for the replicas to fetch.
    pub fn binary(&self, sha256: &str) -> Option<Vec<u8>> {
        let ours = self.target().is_some_and(|(_, sha)| sha == sha256);
        // a node that passes on the coordinator's plan hands out the release too, if it has it
        let passed_on = || self.relayed().is_some_and(|plan| plan["sha256"] == sha256);
        if !ours && !passed_on() {
            return None;
        }
        self.updater.read(sha256).ok()
    }

    /// [`Releases::binary`] compressed with zstd (crate::sync::wire), for a
    /// node that takes that: the same bytes once it decompresses them, and
    /// it checks them against the release's digest and signature as before.
    /// Compressed when first asked for and kept for the other nodes; `None`
    /// where [`Releases::binary`] gives none. With whether it is compressed
    /// (it is not, should that not make it smaller).
    pub fn binary_packed(&self, sha256: &str) -> Option<(bytes::Bytes, bool)> {
        let mut packed = self.packed.lock().unwrap();
        let Some(raw) = self.binary(sha256) else {
            // a release no longer handed out: what was kept for it goes too
            packed.take_if(|(sha, _)| sha == sha256);
            return None;
        };
        if let Some((_, bytes)) = packed.as_ref().filter(|(sha, _)| sha == sha256) {
            return Some((bytes.clone(), true));
        }
        let started = std::time::Instant::now();
        let Some(small) = crate::sync::wire::pack(&raw, crate::sync::wire::BINARY_LEVEL) else {
            return Some((bytes::Bytes::from(raw), false));
        };
        let bytes = bytes::Bytes::from(small);
        tracing::info!("release {sha256}: compressed for the nodes, {} bytes to {} in {} ms", raw.len(), bytes.len(), started.elapsed().as_millis());
        *packed = Some((sha256.to_string(), bytes.clone()));
        Some((bytes, true))
    }

    /// Once no roll-out goes on (its own, or one this node passes on), the
    /// compressed binary is not kept: it is as large as the release. A node
    /// that asks for it later still gets it, compressed again.
    fn forget_packed(&self) {
        let rolling = match self.target.lock().unwrap().as_ref() {
            Some(target) => target.outcome == Outcome::Rolling,
            None => self.relayed().is_some_and(|plan| !matches!(plan["phase"]["phase"].as_str(), Some("done" | "failed" | "idle"))),
        };
        if !rolling {
            self.packed.lock().unwrap().take();
        }
    }

    /// What a replica is told about the release with every poll: the
    /// release, whether it is that node's turn, and (for the peers to pass
    /// on) the whole plan: who coordinates, which node has leave, the phase.
    ///
    /// `have`: when the coordinator's account of rolling updates that the
    /// node holds was made (`None`: it does not ask for one, as accelerate
    /// nodes and older builds): the account goes only to a node that lacks
    /// the one held here, not with every poll.
    pub fn directive(&self, node: &str, have: Option<u64>) -> Value {
        let mut plan = self.plan_for(node);
        if plan.is_object() {
            self.progress_for(&mut plan, have);
        }
        plan
    }

    fn plan_for(&self, node: &str) -> Value {
        let target = self.target.lock().unwrap();
        let Some(target) = target.as_ref() else {
            // not ours: the coordinator's, passed on
            let Some(mut plan) = self.relayed() else { return Value::Null };
            let turn = plan["grant"]["node"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(node));
            let revert = plan["grant"]["revert"] == true;
            (plan["go"], plan["revert"]) = (json!(turn && !revert), json!(turn && revert));
            return plan;
        };
        let rollout = self.rollout.lock().unwrap();
        let leave = rollout.leave(node, &target.sha256);
        let grant = rollout.granted.as_ref().filter(|g| g.sha256 == target.sha256).map(|g| json!({ "node": g.node, "revert": g.revert }));
        json!({
            "id": target.id, "sha256": target.sha256, "signature": target.signature, "size": target.size,
            "go": leave == Leave::Update, "revert": leave == Leave::Revert,
            "tag": target.tag, "coordinator": self.me(), "issued_ms": unix_ms(),
            "grant": grant, "phase": rollout.phase,
        })
    }

    /// Where this node and, on the primary, the roll-out stand.
    pub fn status(&self, node: &str, peers: &[PeerView]) -> Value {
        let target = self.target.lock().unwrap().clone();
        let sha = target.as_ref().map(|t| t.sha256.clone()).unwrap_or_default();
        let on = |exe: &str| !sha.is_empty() && exe == sha;
        let mut nodes = vec![json!({
            "name": node, "self": true, "online": true, "exe": self.updater.own(), "trusted": !self.updater.on_trial(),
            "rejected": self.updater.rejected().contains(&sha), "on_release": on(self.updater.own()),
        })];
        nodes.extend(peers.iter().map(|p| {
            let mut v = serde_json::to_value(p).unwrap_or_default();
            v["on_release"] = json!(on(&p.exe));
            v
        }));
        json!({
            "enabled": self.updater.enabled(),
            "exe": self.updater.own(),
            "on_trial": self.updater.on_trial(),
            "trial_seconds": self.updater.trial.as_secs(),
            "target": target,
            "rollout": if target.is_some() { serde_json::to_value(&self.rollout.lock().unwrap().phase).unwrap_or_default() } else { Value::Null },
            "nodes": nodes,
            // another node's roll-out, as passed on to this one
            "relayed": if target.is_none() { self.relayed().map(|p| json!({ "coordinator": p["coordinator"], "sha256": p["sha256"], "tag": p["tag"], "phase": p["phase"] })) } else { None },
        })
    }

    /// Primary/Peer: one look at the fleet. Returns what this node itself has to
    /// do now, if anything: take the release (`Update`) or go back (`Revert`).
    fn turn(&self, peers: &[PeerView], now: Instant) -> Option<(Leave, String)> {
        let (action, to_persist) = self.turn_inner(peers, now);
        self.forget_packed();
        if let Some(target_snap) = to_persist {
            self.persist(&target_snap);
        }
        self.persist_history();
        action
    }

    fn turn_inner(&self, peers: &[PeerView], now: Instant) -> (Option<(Leave, String)>, Option<Option<Target>>) {
        let mut target = self.target.lock().unwrap();
        let mut rollout = self.rollout.lock().unwrap();
        let Some(current) = target.as_mut() else {
            rollout.step(None, Own { exe: "", trusted: true, rejected: false }, &[], now);
            return (None, None);
        };
        let sha = current.sha256.clone();
        let own = Own { exe: self.updater.own(), trusted: !self.updater.on_trial(), rejected: self.updater.rejected().contains(&sha) };
        let before = rollout.phase.clone();
        let phase = rollout.step(Some(&sha), own, peers, now);
        if phase != before {
            tracing::info!("roll-out of release {sha}: {}", serde_json::to_string(&phase).unwrap_or_default());
        }
        let outcome = rollout.outcome(&sha);
        let changed = outcome != current.outcome;
        current.outcome = outcome;
        // the history: what each node runs now (those that say), the coordinator too
        let me = self.me();
        let nodes: Vec<(String, String)> = std::iter::once((if me.is_empty() { "this node".to_string() } else { me }, own.exe.to_string()))
            .chain(peers.iter().filter(|p| p.online && !p.exe.is_empty()).map(|p| (p.name.clone(), p.exe.clone())))
            .collect();
        self.history.lock().unwrap().observe(current, &nodes);
        let to_persist = changed.then(|| target.clone());
        let action = match phase {
            Phase::UpdatingPrimary if own.exe != sha => Some((Leave::Update, sha)),
            Phase::RevertingPrimary { .. } => Some((Leave::Revert, sha)),
            _ => None,
        };
        (action, to_persist)
    }

    /// Peer: drive the roll-out (non-blocking: disk writes run in `spawn_blocking`).
    pub async fn drive(self: Arc<Self>, store: Arc<crate::store::Store>, fleet: Arc<crate::fleet::Fleet>) {
        if !self.updater.enabled() {
            return;
        }
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            self.configure(&store.auto_update().plan());
            let peers = match self.target() {
                Some((id, sha)) => fleet.rollout_views(&store.version(), &id, &sha),
                None => Vec::new(),
            };
            let (action, to_persist) = self.turn_inner(&peers, Instant::now());
            self.forget_packed();
            if let Some(snap) = to_persist {
                let this = self.clone();
                let _ = tokio::task::spawn_blocking(move || this.persist(&snap)).await;
            }
            if self.history.lock().unwrap().dirty {
                let this = self.clone();
                let _ = tokio::task::spawn_blocking(move || this.persist_history()).await;
            }
            let Some((leave, sha)) = action else { continue };
            let u = self.updater.clone();
            let sha_s = sha.clone();
            let ready = tokio::task::spawn_blocking(move || match leave {
                Leave::Update => u.activate(&sha_s),
                _ => u.reject(&sha_s),
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let failure = match ready {
                Ok(()) => {
                    tracing::info!("this node {} release {sha}: starting over", if leave == Leave::Update { "takes" } else { "goes back from" });
                    let updater = self.updater.clone();
                    tokio::task::spawn_blocking(move || updater.relaunch()).await.unwrap_or_else(|e| e.to_string())
                }
                Err(e) => e,
            };
            // still here: cannot change what it runs
            tracing::error!("{failure}");
            if leave == Leave::Update {
                let u = self.updater.clone();
                let sha_s = sha.clone();
                let _ = tokio::task::spawn_blocking(move || u.reject(&sha_s)).await;
                self.rollout.lock().unwrap().fail(&sha, format!("this node cannot take the release: {failure}"));
            } else {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures() {
        let (private, public) = keygen().unwrap();
        let sha = sha256_hex(b"a binary");
        assert_eq!((sha.len(), unb64(&public).unwrap().len()), (64, 32));
        assert_eq!(public_key(&private).unwrap(), public);
        let signature = sign(&private, &sha).unwrap();
        assert_eq!(verify(&public, &sha, &signature), Ok(()));
        assert!(verify(&public, &sha256_hex(b"another binary"), &signature).is_err());
        let (_, other) = keygen().unwrap();
        assert!(verify(&other, &sha, &signature).is_err(), "signed with a different key");
        assert!(verify("not a key", &sha, &signature).is_err() && verify(&public, &sha, "not a signature").is_err());
        assert!(sign("not a key", &sha).is_err() && public_key("not a key").is_err());
    }

    #[tokio::test]
    async fn a_node_does_not_go_back_to_a_release_signed_before_the_one_it_trusts() {
        let dir = temp_dir();
        let (private, public) = keygen().unwrap();
        let (r1, r2, r3) = (b"#!/bin/sh\nexit 1\n".to_vec(), b"#!/bin/sh\nexit 2\n".to_vec(), b"#!/bin/sh\nexit 3\n".to_vec());
        let (s1, s2, s3) = (sha256_hex(&r1), sha256_hex(&r2), sha256_hex(&r3));
        assert_eq!(signed_at(&sign_at(&private, &s1, 1000).unwrap()), Some(1000));
        assert_eq!(signed_at(&sign_legacy(&private, &s1).unwrap()), None);
        assert!(verify(&public, &s1, &sign_legacy(&private, &s1).unwrap()).is_ok());
        // the time is part of what is signed
        let forged = sign_at(&private, &s1, 1000).unwrap().replacen("2.1000.", "2.9000.", 1);
        assert!(verify(&public, &s1, &forged).is_err());
        // before any timed release has passed its trial, both kinds are taken
        let mut running = Updater::with(dir.clone(), Some(public.clone()), s2.clone());
        (running.launched, running.trial) = (true, Duration::from_millis(20));
        let running = Arc::new(running);
        running.install(&s1, &sign_legacy(&private, &s1).unwrap(), &r1).unwrap();
        running.install(&s2, &sign_at(&private, &s2, 2000).unwrap(), &r2).unwrap();
        running.activate(&s2).unwrap();
        running.clone().settle(|| async { Ok(()) }).await;
        assert_eq!(running.load().floor, 2000);
        // now neither the old kind nor anything signed earlier
        assert!(running.install(&s1, &sign_legacy(&private, &s1).unwrap(), &r1).unwrap_err().contains("old kind"));
        assert!(running.install(&s1, &sign_at(&private, &s1, 1999).unwrap(), &r1).unwrap_err().contains("signed before"));
        running.install(&s3, &sign_at(&private, &s3, 2000).unwrap(), &r3).unwrap();
        running.install(&s3, &sign_at(&private, &s3, 3000).unwrap(), &r3).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_release_that_passed_its_trial_but_keeps_crashing_is_given_up() {
        let all = |_: &str| true;
        let mut state = Local { current: Some("r2".into()), previous: Some("r1".into()), committed: true, ..Default::default() };
        // restarted now and then: fine
        for at in [0, 3600, 7200] {
            note_start(&mut state, "base", at);
            assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r2"));
        }
        // a crash loop: given up after the sixth start within half an hour
        for i in 0..5u64 {
            note_start(&mut state, "base", 10_000 + i * 120);
            assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r2"), "start {i}");
        }
        note_start(&mut state, "base", 10_000 + 5 * 120);
        assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r1"));
        assert!(state.bad.contains(&"r2".to_string()) && state.committed);
        // the release process itself never counts (it runs what is current)
        let mut own = Local { current: Some("r2".into()), committed: true, ..Default::default() };
        for at in 0..10 {
            note_start(&mut own, "r2", at);
        }
        assert!(own.crash_starts.is_empty());
    }

    #[test]
    fn a_release_gets_two_starts_to_prove_itself() {
        let all = |_: &str| true;
        // nothing installed: run what the service manager started
        assert_eq!(pick(&mut Local::default(), "base", all), None);

        // r1 has proven itself, r2 is new
        let mut state = Local { current: Some("r2".into()), previous: Some("r1".into()), ..Default::default() };
        assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r2"));
        assert_eq!(state.starts, 1);
        // the release itself, once started, finds itself current and does not count again
        assert_eq!(pick(&mut state, "r2", all).as_deref(), Some("r2"));
        assert_eq!(state.starts, 1);
        // it died before its trial was over: one more attempt
        assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r2"));
        // died again: back to the one before, for good
        assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r1"));
        assert_eq!(state, Local { current: Some("r1".into()), committed: true, bad: vec!["r2".into()], ..Default::default() });
        assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r1"), "a proven release is started as often as it takes");

        // a release that passed its trial is never counted
        let mut state = Local { current: Some("r2".into()), committed: true, ..Default::default() };
        for _ in 0..5 {
            assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r2"));
        }
        // a release that is not on disk (or not signed) is not run: back to the base binary
        let mut state = Local { current: Some("r2".into()), ..Default::default() };
        assert_eq!(pick(&mut state, "base", |_| false), None);
        assert_eq!(state.bad, ["r2"]);
        // ... nor one that failed here before
        let mut state = Local { current: Some("r2".into()), previous: Some("r1".into()), bad: vec!["r2".into()], ..Default::default() };
        assert_eq!(pick(&mut state, "base", all).as_deref(), Some("r1"));
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("fucf-releases-{}", uuid::Uuid::new_v4().simple()))
    }

    #[tokio::test]
    async fn installs_only_signed_releases_and_tracks_them() {
        let dir = temp_dir();
        let (private, public) = keygen().unwrap();
        let release = b"#!/bin/sh\nexit 0\n".to_vec();
        let sha = sha256_hex(&release);
        let signature = sign(&private, &sha).unwrap();

        let off = Updater::with(dir.clone(), None, "base".into());
        assert!(!off.enabled() && off.install(&sha, &signature, &release).unwrap_err().contains("no release key"));
        assert_eq!(off.launch(), None);
        assert!(!dir.exists(), "without a key nothing is ever written");
        let node = Updater::with(dir.clone(), Some(format!(" {public}\n")), "base".into());
        assert!(node.enabled() && node.own() == "base");
        assert!(node.install(&sha, &signature, b"something else").unwrap_err().contains("digest differs"));
        assert!(node.install("../../etc/passwd", &signature, &release).unwrap_err().contains("digest differs"));
        let (other_private, _) = keygen().unwrap();
        assert!(node.install(&sha, &sign(&other_private, &sha).unwrap(), &release).unwrap_err().contains("does not match"));
        assert!(!node.usable(&sha));
        node.install(&sha, &signature, &release).unwrap();
        assert!(node.usable(&sha) && node.read(&sha).unwrap() == release && node.read("state.json").is_err());
        // tampering with the file on disk is noticed
        std::fs::write(dir.join(&sha), b"#!/bin/sh\nrm -rf /\n").unwrap();
        assert!(!node.usable(&sha));
        node.install(&sha, &signature, &release).unwrap();

        // the release running this very process: activated, then trusted once it stayed up
        let mut running = Updater::with(dir.clone(), Some(public.clone()), sha.clone());
        (running.launched, running.trial) = (true, Duration::from_millis(20));
        let running = Arc::new(running);
        running.activate(&sha).unwrap();
        assert_eq!(running.load(), Local { current: Some(sha.clone()), ..Default::default() });
        assert!(running.on_trial() && !node.on_trial());
        assert_eq!(running.launch(), None, "nothing to turn into: it is what runs");
        // left over from long ago, left over from a moment ago, and what the fleet is rolling out
        let age = |name: &str, secs: u64| {
            std::fs::write(dir.join(name), b"left over").unwrap();
            let file = std::fs::File::options().write(true).open(dir.join(name)).unwrap();
            file.set_modified(std::time::SystemTime::now() - Duration::from_secs(secs)).unwrap();
        };
        let (old, young, rolling) = ("0".repeat(64), "1".repeat(64), "2".repeat(64));
        (age(&old, 3600), age(&young, 5), age(&rolling, 3600));
        std::fs::write(dir.join("target.json"), json!({ "sha256": rolling }).to_string()).unwrap();
        running.clone().settle(|| async { Ok(()) }).await;
        assert!(running.load().committed && !running.on_trial() && dir.join(&sha).exists());
        assert!(!dir.join(&old).exists() && dir.join(&young).exists() && dir.join(&rolling).exists());
        std::fs::remove_file(dir.join("target.json")).unwrap();
        // a newer one on top: the proven one is where to go back to
        let newer = sha256_hex(b"newer");
        running.activate(&newer).unwrap();
        assert_eq!(running.load(), Local { current: Some(newer.clone()), previous: Some(sha.clone()), floor: running.load().floor, ..Default::default() });
        // ... which happens at once here, since that newer release is not even on disk
        assert_eq!(running.launch(), None);
        assert_eq!((running.rejected(), running.load().current), (vec![newer.clone()], Some(sha.clone())));
        assert!(running.activate(&newer).unwrap_err().contains("failed on this node before"));
        // submitted again, it gets another chance -- once
        running.forgive("second submission", &newer);
        assert!(running.rejected().is_empty() && running.load().submission.as_deref() == Some("second submission"));
        running.reject(&newer).unwrap();
        running.forgive("second submission", &newer);
        assert_eq!(running.rejected(), [newer.clone()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_release_that_fails_its_trial_goes() {
        let dir = temp_dir();
        let (_, public) = keygen().unwrap();
        let (old, new) = (sha256_hex(b"old"), sha256_hex(b"new"));
        let state = |updater: &Updater| updater.load();
        let on = |own: &str| {
            let mut updater = Updater::with(dir.clone(), Some(public.clone()), own.to_string());
            updater.launched = true;
            updater
        };

        // the self-test fails: back to the release before, and never again
        let node = on(&new);
        node.save(&Local { current: Some(new.clone()), previous: Some(old.clone()), starts: 1, ..Default::default() }).unwrap();
        assert!(node.on_trial());
        assert!(node.conclude(Err("DNS does not answer".into())), "it has to start over");
        assert_eq!(state(&node), Local { current: Some(old.clone()), committed: true, bad: vec![new.clone()], ..Default::default() });
        assert!(!node.on_trial() && !node.conclude(Err("again".into())), "a verdict is only for a release on trial");
        // nothing before it: the launcher's own binary runs again
        node.save(&Local { current: Some(new.clone()), ..Default::default() }).unwrap();
        assert!(node.conclude(Err("the API does not answer".into())));
        assert_eq!((state(&node).current, state(&node).bad), (None, vec![new.clone()]));
        // it passes: it stays, and a later verdict changes nothing
        node.save(&Local { current: Some(new.clone()), previous: Some(old.clone()), starts: 2, ..Default::default() }).unwrap();
        assert!(!node.conclude(Ok(())));
        assert_eq!(state(&node), Local { current: Some(new.clone()), previous: Some(old.clone()), committed: true, ..Default::default() });
        assert!(!node.conclude(Err("too late".into())) && state(&node).committed);

        // taken back by the primary while it runs: the one before is current again
        node.reject(&new).unwrap();
        assert_eq!(state(&node), Local { current: Some(old.clone()), committed: true, bad: vec![new.clone()], ..Default::default() });
        // rejecting something that is not current only remembers it
        node.reject(&sha256_hex(b"other")).unwrap();
        assert_eq!((state(&node).current, state(&node).bad.len()), (Some(old.clone()), 2));

        // a binary installed by hand is a new start: the launcher drops what was rolled out before
        let launcher = Updater::with(dir.clone(), Some(public.clone()), "base-2".into());
        assert_eq!(launcher.launch(), None);
        assert_eq!(state(&launcher), Local { base: Some("base-2".into()), ..Default::default() });
        // ... once: what is rolled out on top of it from then on stays (here it is not on disk, so it is dropped as unusable)
        launcher.save(&Local { current: Some(old.clone()), committed: true, base: Some("base-2".into()), ..Default::default() }).unwrap();
        assert_eq!(launcher.launch(), None);
        assert_eq!((state(&launcher).base, state(&launcher).bad), (Some("base-2".into()), vec![old.clone()]));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn peer(name: &str, exe: &str) -> PeerView {
        PeerView { name: name.into(), online: true, in_sync: true, exe: exe.into(), trusted: true, rejected: false, accelerate: false }
    }

    fn own(exe: &str) -> Own<'_> {
        Own { exe, trusted: true, rejected: false }
    }

    #[test]
    fn a_node_heard_of_a_little_late_now_and_then_does_not_start_its_watch_over() {
        let mut rollout = Rollout { soak: Duration::from_secs(30), patience: Duration::from_secs(300), grace: Duration::from_secs(20), ..Default::default() };
        let t0 = rollout.started;
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let rolling = |node: &str, step: &'static str| Phase::Rolling { node: node.into(), step };
        let mut fleet = vec![peer("us", "old"), peer("eu", "old")];
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(30)), rolling("eu", "updating"));
        fleet[1] = peer("eu", "new");
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(40)), rolling("eu", "settling"));
        // behind for a few seconds, then in sync again: the watch goes on
        fleet[1].in_sync = false;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(50)), rolling("eu", "settling"));
        fleet[1].in_sync = true;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(55)), rolling("eu", "settling"));
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(71)), rolling("us", "updating"));
        // us stays behind: its watch starts over once it has been for SYNC_LAG
        fleet[0] = peer("us", "new");
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(80)), rolling("us", "settling"));
        fleet[0].in_sync = false;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(105)), rolling("us", "settling"));
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(111)), rolling("us", "updating"));
        fleet[0].in_sync = true;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(115)), rolling("us", "settling"));
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(144)), rolling("us", "settling"), "watched again from 115");
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(146)), Phase::UpdatingPrimary);
    }

    #[test]
    fn rolls_one_node_at_a_time_and_the_primary_last() {
        let mut rollout = Rollout { soak: Duration::from_secs(30), patience: Duration::from_secs(300), grace: Duration::from_secs(20), ..Default::default() };
        let t0 = rollout.started;
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let rolling = |node: &str, step: &'static str| Phase::Rolling { node: node.into(), step };

        assert_eq!(rollout.step(None, own("old"), &[], at(0)), Phase::Idle);
        // right after its start the primary does not know its replicas yet
        assert_eq!(rollout.step(Some("new"), own("old"), &[], at(5)), Phase::Starting);
        let mut fleet = vec![peer("us", "old"), peer("eu", "old")];
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(30)), rolling("eu", "updating"));
        assert_eq!((rollout.leave("eu", "new"), rollout.leave("us", "new"), rollout.leave("eu", "other")), (Leave::Update, Leave::None, Leave::None));
        // eu restarts: offline for a moment, then back but not in sync yet, then on trial
        fleet[1].online = false;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(40)), rolling("eu", "updating"));
        fleet[1] = PeerView { in_sync: false, trusted: false, ..peer("eu", "new") };
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(45)), rolling("eu", "updating"));
        fleet[1].in_sync = true;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(48)), rolling("eu", "updating"), "still on trial");
        fleet[1].trusted = true;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(50)), rolling("eu", "settling"));
        assert_eq!(rollout.leave("us", "new"), Leave::None, "one at a time");
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(79)), rolling("eu", "settling"));
        // eu held: us goes
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(81)), rolling("us", "updating"));
        fleet[0] = peer("us", "new");
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(90)), rolling("us", "settling"));
        // then the primary itself: on trial first, and that is it
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(121)), Phase::UpdatingPrimary);
        assert_eq!(rollout.outcome("new"), Outcome::Rolling);
        assert_eq!(rollout.step(Some("new"), Own { exe: "new", trusted: false, rejected: false }, &fleet, at(125)), Phase::UpdatingPrimary);
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(170)), Phase::Done);
        assert_eq!(rollout.outcome("new"), Outcome::Done);
        // from then on nobody is touched: a node that was away, or got a binary by hand, stays as it is
        fleet.push(peer("ap", "old"));
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(180)), Phase::Done);
        assert_eq!(rollout.leave("ap", "new"), Leave::None);
        // ... until the release is submitted again
        rollout.restart();
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(190)), rolling("ap", "updating"));
        // replicas that do not say what they run do not take releases: waited for a while, in
        // case they are about to say it (a node heard of through a peer), then left as they are
        fleet[2].exe = String::new();
        rollout.restart();
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(200)), Phase::Starting);
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(600)), Phase::Done);
        assert_eq!(rollout.leave("ap", "new"), Leave::None);
        // the release is forgotten
        assert_eq!(rollout.step(None, own("new"), &fleet, at(210)), Phase::Idle);
        assert_eq!(rollout.outcome("new"), Outcome::Rolling);
        // a primary that restarts picks up where it left off
        let mut resumed = Rollout { grace: Duration::ZERO, ..Default::default() };
        resumed.resume("new", &Outcome::Done);
        assert_eq!(resumed.step(Some("new"), own("new"), &[peer("ap", "old")], at(0)), Phase::Done);
        resumed.resume("new", &Outcome::Failed { reason: "because".into() });
        assert_eq!(resumed.step(Some("new"), own("old"), &[peer("ap", "old")], at(0)), Phase::Failed { reason: "because".into() });
        assert_eq!(serde_json::to_value(Phase::Rolling { node: "eu".into(), step: "settling" }).unwrap(), json!({ "phase": "rolling", "node": "eu", "step": "settling" }));
        assert_eq!(serde_json::to_value(Outcome::Failed { reason: "x".into() }).unwrap(), json!({ "state": "failed", "reason": "x" }));
    }

    #[test]
    fn stops_at_the_first_node_that_does_not_make_it() {
        let fresh = || Rollout { grace: Duration::ZERO, ..Default::default() };
        let failed = |phase: &Phase, what: &str| matches!(phase, Phase::Failed { reason } if reason.contains(what));

        // a node that never comes back
        let mut rollout = fresh();
        let t0 = rollout.started;
        let fleet = [peer("us", "old"), peer("eu", "old")];
        rollout.step(Some("new"), own("old"), &fleet, t0);
        assert!(matches!(rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(299)), Phase::Rolling { .. }));
        let phase = rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(301));
        assert!(failed(&phase, "eu did not come back"), "{phase:?}");
        assert!(matches!(rollout.outcome("new"), Outcome::Failed { .. }));
        // nobody else is touched, however long it takes
        assert_eq!((rollout.leave("us", "new"), rollout.leave("eu", "new")), (Leave::None, Leave::None));
        assert!(failed(&rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(9999)), "eu did not come back"));
        // a different release is a new story; so is the same one submitted again
        assert!(matches!(rollout.step(Some("newer"), own("old"), &fleet, t0 + Duration::from_secs(10000)), Phase::Rolling { .. }));
        rollout.fail("newer", "because".into());
        rollout.restart();
        assert!(matches!(rollout.step(Some("newer"), own("old"), &fleet, t0 + Duration::from_secs(10001)), Phase::Rolling { .. }));

        // a node that tried the release and went back says so
        let mut rollout = fresh();
        let mut fleet = [peer("us", "old"), peer("eu", "old")];
        rollout.step(Some("new"), own("old"), &fleet, t0);
        fleet[1].rejected = true;
        assert!(failed(&rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(60)), "eu could not run"));
        // a node that falls over during its soak is not "back"
        let mut rollout = fresh();
        let mut fleet = [peer("eu", "old")];
        rollout.step(Some("new"), own("old"), &fleet, t0);
        fleet[0].exe = "new".into();
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(10)), Phase::Rolling { node: "eu".into(), step: "settling" });
        fleet[0].online = false;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(12)), Phase::Rolling { node: "eu".into(), step: "updating" });
        // ... and the reason says what kept it from being back
        let reason = |phase: Phase| match phase {
            Phase::RollingBack { reason, .. } | Phase::Failed { reason } => reason,
            other => panic!("{other:?}"),
        };
        let mut rollout = Rollout { grace: Duration::ZERO, soak: Duration::from_secs(60), ..Default::default() };
        let mut fleet = [peer("au2", "old")];
        rollout.step(Some("new"), own("old"), &fleet, t0);
        fleet[0].exe = "new".into();
        assert!(matches!(rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(100)), Phase::Rolling { .. }));
        fleet[0].in_sync = false;
        let why = reason(rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(301)));
        assert!(why.contains("configuration stays behind") && why.contains("never for the whole 60 s watch"), "{why}");
        let mut rollout = fresh();
        let mut fleet = [peer("au2", "old")];
        rollout.step(Some("new"), own("old"), &fleet, t0);
        (fleet[0].exe, fleet[0].trusted) = ("new".into(), false);
        let why = reason(rollout.step(Some("new"), own("old"), &fleet, t0 + Duration::from_secs(301)));
        assert!(why.ends_with("still on trial (its self-test has not passed)"), "{why}");
        // the primary itself
        let mut rollout = fresh();
        assert_eq!(rollout.step(Some("new"), own("old"), &[], t0), Phase::UpdatingPrimary);
        assert!(failed(&rollout.step(Some("new"), Own { exe: "old", trusted: true, rejected: true }, &[], t0), "the primary could not run"));
    }

    #[test]
    fn a_failed_roll_out_takes_everyone_back() {
        let fresh = || Rollout { grace: Duration::ZERO, soak: Duration::ZERO, hear: Duration::ZERO, ..Default::default() };
        let back = |node: &str, phase: &Phase| matches!(phase, Phase::RollingBack { node: n, .. } if n == node);
        let secs = Duration::from_secs;

        // eu took the release, us cannot run it: eu goes back
        let mut rollout = fresh();
        let t0 = rollout.started;
        let mut fleet = [peer("eu", "old"), peer("us", "old")];
        rollout.step(Some("new"), own("old"), &fleet, t0);
        fleet[0].exe = "new".into();
        rollout.step(Some("new"), own("old"), &fleet, t0 + secs(50));
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, t0 + secs(51)), Phase::Rolling { node: "us".into(), step: "updating" });
        fleet[1].rejected = true;
        let phase = rollout.step(Some("new"), own("old"), &fleet, t0 + secs(100));
        assert!(back("eu", &phase), "{phase:?}");
        assert_eq!((rollout.leave("eu", "new"), rollout.leave("us", "new")), (Leave::Revert, Leave::None));
        assert!(matches!(rollout.outcome("new"), Outcome::Failed { reason } if reason.contains("us could not run")));
        // it restarts: away for a moment, then back on what it ran before
        fleet[0].online = false;
        assert!(back("eu", &rollout.step(Some("new"), own("old"), &fleet, t0 + secs(105))));
        fleet[0] = peer("eu", "old");
        assert!(matches!(rollout.step(Some("new"), own("old"), &fleet, t0 + secs(110)), Phase::Failed { reason } if reason.contains("us could not run")));
        assert_eq!(rollout.leave("eu", "new"), Leave::None);

        // the primary's own update fails, after both replicas took the release: one after the other goes back
        let mut rollout = fresh();
        let mut fleet = [peer("eu", "new"), peer("us", "new")];
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, t0), Phase::UpdatingPrimary);
        let failing = Own { exe: "old", trusted: true, rejected: true };
        assert!(back("eu", &rollout.step(Some("new"), failing, &fleet, t0 + secs(100))));
        assert!(back("eu", &rollout.step(Some("new"), failing, &fleet, t0 + secs(102))), "us waits for eu to be back");
        assert_eq!(rollout.leave("us", "new"), Leave::None);
        fleet[0] = PeerView { in_sync: false, ..peer("eu", "old") };
        assert!(back("eu", &rollout.step(Some("new"), failing, &fleet, t0 + secs(104))), "back means serving the configuration again");
        fleet[0].in_sync = true;
        assert!(back("us", &rollout.step(Some("new"), failing, &fleet, t0 + secs(106))));
        assert_eq!(rollout.leave("us", "new"), Leave::Revert);
        // us does not react: after a minute it is given up on (its own launcher will sort it out)
        assert!(back("us", &rollout.step(Some("new"), failing, &fleet, t0 + secs(160))));
        assert!(matches!(rollout.step(Some("new"), failing, &fleet, t0 + secs(170)), Phase::Failed { .. }));
        assert_eq!(rollout.leave("us", "new"), Leave::None);

        // withdrawn by the operator when everyone runs it: the replicas first, the primary last
        let mut rollout = fresh();
        let mut fleet = [peer("eu", "new")];
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, t0), Phase::Done);
        rollout.fail("new", "withdrawn by the operator".into());
        assert!(back("eu", &rollout.step(Some("new"), own("new"), &fleet, t0 + secs(1))));
        fleet[0] = peer("eu", "old");
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, t0 + secs(8)), Phase::RevertingPrimary { reason: "withdrawn by the operator".into() });
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, t0 + secs(12)), Phase::Failed { reason: "withdrawn by the operator".into() });
        // a node that turns up on the failed release later goes back as well
        let fleet = [peer("eu", "old"), peer("ap", "new")];
        assert!(back("ap", &rollout.step(Some("new"), own("old"), &fleet, t0 + secs(500))));
    }

    #[test]
    fn the_binary_goes_to_the_nodes_compressed_once_and_comes_back_the_same() {
        let dir = temp_dir();
        let (private, public) = keygen().unwrap();
        // a binary of some size, with the repeats a real one has
        let release: Vec<u8> = (0..200_000u32).flat_map(|i| [(i % 251) as u8, b'f', b'u', (i / 7 % 13) as u8]).collect();
        let sha = sha256_hex(&release);
        let signature = sign(&private, &sha).unwrap();
        let releases = Releases::new(Arc::new(Updater::with(dir.clone(), Some(public), "old".into())), true);
        assert!(releases.binary_packed(&sha).is_none(), "nothing handed out before a release");
        releases.submit(&sha, &signature, &release).unwrap();
        let (packed, compressed) = releases.binary_packed(&sha).unwrap();
        assert!(compressed && packed.len() * 3 < release.len(), "{} of {}", packed.len(), release.len());
        assert_eq!(crate::sync::wire::unpack(&packed, crate::sync::wire::MAX_UNPACKED).unwrap(), release);
        assert_eq!(sha256_hex(&crate::sync::wire::unpack(&packed, crate::sync::wire::MAX_UNPACKED).unwrap()), sha);
        // kept: the next node gets the same bytes, not a second compression
        let (again, _) = releases.binary_packed(&sha).unwrap();
        assert_eq!(again.as_ptr(), packed.as_ptr());
        assert!(releases.binary_packed(&sha256_hex(b"something else")).is_none());
        // kept while the release rolls out; gone once it is done, and made again when asked for
        releases.forget_packed();
        assert!(releases.packed.lock().unwrap().is_some());
        releases.end_for_test(Outcome::Done);
        releases.forget_packed();
        assert!(releases.packed.lock().unwrap().is_none());
        let (later, _) = releases.binary_packed(&sha).unwrap();
        assert_eq!(later, packed);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_primary_keeps_the_release_and_what_became_of_it() {
        let dir = temp_dir();
        let (private, public) = keygen().unwrap();
        let release = b"a release".to_vec();
        let sha = sha256_hex(&release);
        let signature = sign(&private, &sha).unwrap();
        let updater = |dir: &Path| Arc::new(Updater::with(dir.to_path_buf(), Some(public.clone()), "old".into()));
        let now = Instant::now() + Duration::from_secs(3600); // past any grace

        let releases = Releases::new(updater(&dir), true);
        assert_eq!((releases.target(), releases.directive("eu", None)), (None, Value::Null));
        assert!(releases.turn(&[], now).is_none());
        assert!(releases.submit(&sha, "bm90IGEgc2lnbmF0dXJl", &release).is_err() && releases.target().is_none());
        let target = releases.submit(&sha, &signature, &release).unwrap();
        assert_eq!((target.size, target.outcome.clone(), releases.target()), (9, Outcome::Rolling, Some((target.id.clone(), sha.clone()))));
        assert_eq!(releases.binary(&sha).as_deref(), Some(&release[..]));
        assert!(releases.binary(&sha256_hex(b"something else")).is_none());

        // eu goes first, and is told so with its next poll
        let mut eu = peer("eu", "old");
        assert!(releases.turn(std::slice::from_ref(&eu), now).is_none());
        let directive = releases.directive("eu", None);
        assert_eq!((directive["sha256"].as_str(), directive["signature"].as_str(), &directive["go"], &directive["revert"]), (Some(sha.as_str()), Some(signature.as_str()), &json!(true), &json!(false)));
        assert_eq!(releases.directive("us", None)["go"], false);
        let status = releases.status("au", std::slice::from_ref(&eu));
        assert_eq!((&status["rollout"]["phase"], &status["rollout"]["node"], &status["target"]["state"]), (&json!("rolling"), &json!("eu"), &json!("rolling")));
        assert_eq!((&status["nodes"][0]["name"], &status["nodes"][0]["on_release"], &status["nodes"][1]["name"]), (&json!("au"), &json!(false), &json!("eu")));
        // it cannot run it: the roll-out has failed, which a restarted primary still knows
        eu.rejected = true;
        assert!(releases.turn(std::slice::from_ref(&eu), now).is_none());
        let restarted = Releases::new(updater(&dir), true);
        assert!(matches!(restarted.target.lock().unwrap().as_ref().unwrap().outcome, Outcome::Failed { .. }));
        assert_eq!(restarted.status("au", &[])["target"]["state"], "failed");
        assert!(matches!(restarted.rollout.lock().unwrap().outcome(&sha), Outcome::Failed { .. }));
        // a replica (or a node without a key) has no roll-out of its own
        assert!(Releases::new(updater(&dir), false).target().is_none());

        // submitted again, then the primary's turn comes
        let again = restarted.submit(&sha, &signature, &release).unwrap();
        assert_ne!(again.id, target.id);
        assert_eq!(restarted.turn(&[peer("eu", &sha)], now), Some((Leave::Update, sha.clone())));
        // withdrawn: eu is to go back, and that is remembered too
        assert!(restarted.withdraw("0000", false).is_err());
        restarted.withdraw(&sha, false).unwrap();
        assert!(restarted.turn(&[peer("eu", &sha)], now).is_none());
        assert_eq!(restarted.directive("eu", None)["revert"], true);
        assert!(restarted.submit(&sha, &signature, &release).unwrap_err().contains("still going back"));
        assert_eq!(Releases::new(updater(&dir), true).status("au", &[])["target"]["reason"], "withdrawn by the operator");
        // forgotten: nothing is left
        restarted.withdraw(&sha, true).unwrap();
        assert!(restarted.target().is_none() && Releases::new(updater(&dir), true).target().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn full_nodes_first_then_the_coordinator_then_accelerate_nodes_and_a_pause_holds_the_next() {
        let mut rollout = Rollout { soak: Duration::ZERO, grace: Duration::ZERO, hear: Duration::ZERO, order: vec!["us".into()], ..Default::default() };
        let t0 = rollout.started;
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let rolling = |node: &str| Phase::Rolling { node: node.into(), step: "updating" };
        let accel = |name: &str| PeerView { accelerate: true, ..peer(name, "old") };
        let mut fleet = vec![accel("au"), peer("eu", "old"), accel("jp"), peer("us", "old")];
        // the order first (us), then by name (eu)
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(0)), rolling("us"));
        fleet[3].exe = "new".into();
        rollout.step(Some("new"), own("old"), &fleet, at(1));
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(2)), rolling("eu"));
        // paused: eu finishes, nothing else goes
        rollout.paused = true;
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(3)), rolling("eu"));
        fleet[1].exe = "new".into();
        rollout.step(Some("new"), own("old"), &fleet, at(4));
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(5)), Phase::Paused { next: String::new() }, "the coordinator is next");
        assert_eq!(rollout.leave("au", "new"), Leave::None);
        rollout.paused = false;
        // the coordinator itself before any accelerate node
        assert_eq!(rollout.step(Some("new"), own("old"), &fleet, at(6)), Phase::UpdatingPrimary);
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(7)), rolling("au"));
        rollout.paused = true;
        fleet[0].exe = "new".into();
        rollout.step(Some("new"), own("new"), &fleet, at(8));
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(9)), Phase::Paused { next: "jp".into() });
        assert_eq!(rollout.leave("jp", "new"), Leave::None);
        rollout.paused = false;
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(10)), rolling("jp"));
        fleet[2].exe = "new".into();
        rollout.step(Some("new"), own("new"), &fleet, at(11));
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(12)), Phase::Done);
        assert_eq!(serde_json::to_value(Phase::Paused { next: "jp".into() }).unwrap(), json!({ "phase": "paused", "next": "jp" }));
    }

    #[test]
    fn a_primary_just_started_on_the_release_waits_to_hear_of_the_nodes_that_sync_elsewhere() {
        // the primary turned into the release in place: a new process, which knows
        // the full nodes that poll it, but hears of an accelerate node that pulls from
        // another peer only by way of that peer's reports, a minute or two later
        let mut rollout = Rollout { soak: Duration::ZERO, grace: Duration::from_secs(20), ..Default::default() };
        rollout.resume("new", &Outcome::Rolling);
        let t0 = rollout.started;
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut fleet = vec![peer("eu", "new"), peer("us", "new")];
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(25)), Phase::Starting, "jp is not heard of yet");
        assert_eq!(rollout.outcome("new"), Outcome::Rolling);
        fleet.push(PeerView { accelerate: true, ..peer("jp", "old") });
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(90)), Phase::Rolling { node: "jp".into(), step: "updating" });
        fleet[2].exe = "new".into();
        rollout.step(Some("new"), own("new"), &fleet, at(100));
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(101)), Phase::Starting, "jp is back, but someone else may still be heard of");
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(121)), Phase::Done);

        // a fleet that has nobody else is done once the primary would have heard of them
        let mut rollout = Rollout { soak: Duration::ZERO, grace: Duration::from_secs(20), ..Default::default() };
        let t0 = rollout.started;
        let fleet = [peer("eu", "new")];
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, t0 + Duration::from_secs(119)), Phase::Starting);
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, t0 + crate::fleet::HEARD_FRESH), Phase::Done);

        // the primary hears that jp is there (its peer vouches for it) before it hears what jp
        // runs (a report of jp's own, passed on in time): not done while that is not known ...
        let mut rollout = Rollout { soak: Duration::ZERO, grace: Duration::from_secs(20), ..Default::default() };
        rollout.resume("new", &Outcome::Rolling);
        let t0 = rollout.started;
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut fleet = vec![peer("eu", "new"), PeerView { accelerate: true, ..peer("jp", "") }];
        for secs in [25, 121, 240] {
            assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(secs)), Phase::Starting, "{secs} s: what jp runs is not known yet");
            assert_eq!((rollout.outcome("new"), rollout.leave("jp", "new")), (Outcome::Rolling, Leave::None));
        }
        // ... and jp takes the release once it is
        fleet[1].exe = "old".into();
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(250)), Phase::Rolling { node: "jp".into(), step: "updating" });
        assert_eq!(rollout.leave("jp", "new"), Leave::Update);
        fleet[1].exe = "new".into();
        rollout.step(Some("new"), own("new"), &fleet, at(260));
        assert_eq!(rollout.step(Some("new"), own("new"), &fleet, at(261)), Phase::Done);

        // a node that never says what it runs (an older build, releases turned off there) holds
        // the end up for ten minutes at most; one that is not there holds nothing up
        let mut rollout = Rollout { soak: Duration::ZERO, grace: Duration::from_secs(20), ..Default::default() };
        let t0 = rollout.started;
        let silent = [peer("eu", "new"), peer("old-build", "")];
        assert_eq!(rollout.step(Some("new"), own("new"), &silent, t0 + Duration::from_secs(599)), Phase::Starting);
        assert_eq!(rollout.step(Some("new"), own("new"), &silent, t0 + Duration::from_secs(600)), Phase::Done);
        let mut rollout = Rollout { soak: Duration::ZERO, grace: Duration::from_secs(20), ..Default::default() };
        let t0 = rollout.started;
        let gone = [peer("eu", "new"), PeerView { online: false, ..peer("away", "") }];
        assert_eq!(rollout.step(Some("new"), own("new"), &gone, t0 + crate::fleet::HEARD_FRESH), Phase::Done);
    }

    #[test]
    fn a_peer_passes_the_coordinators_plan_on_and_the_history_says_who_ran_what() {
        let dir = temp_dir();
        let (private, public) = keygen().unwrap();
        let release = b"a release".to_vec();
        let sha = sha256_hex(&release);
        let signature = sign(&private, &sha).unwrap();
        let coordinator = Releases::new(Arc::new(Updater::with(dir.join("c"), Some(public.clone()), "old".into())), true);
        coordinator.named(|| "sgp".into());
        coordinator.submit_as(&sha, &signature, &release, "build-1", "auto").unwrap();
        let now = Instant::now() + Duration::from_secs(3600);
        coordinator.turn(&[peer("eu", "old"), PeerView { accelerate: true, ..peer("jp", "old") }], now);
        let plan = coordinator.directive("eu", None);
        assert_eq!((&plan["coordinator"], &plan["tag"], &plan["grant"]["node"], &plan["go"]), (&json!("sgp"), &json!("build-1"), &json!("eu"), &json!(true)));

        // eu passes it on to the nodes that poll it: jp is not told to go yet
        let eu = Releases::new(Arc::new(Updater::with(dir.join("eu"), Some(public.clone()), "old".into())), true);
        eu.relay(&plan);
        let passed = eu.directive("jp", None);
        assert_eq!((&passed["sha256"], &passed["coordinator"], &passed["go"]), (&json!(sha), &json!("sgp"), &json!(false)));
        assert_eq!(eu.directive("eu", None)["go"], true);
        assert_eq!(eu.status("eu", &[])["relayed"]["coordinator"], "sgp");
        // it hands the binary out once it has it itself
        assert!(eu.binary(&sha).is_none());
        eu.updater.install(&sha, &signature, &release).unwrap();
        assert_eq!(eu.binary(&sha).as_deref(), Some(&release[..]));
        // an older plan does not replace a newer one, and a stale one is dropped
        let mut old = plan.clone();
        old["issued_ms"] = json!(plan["issued_ms"].as_u64().unwrap() - 1);
        old["tag"] = json!("older");
        eu.relay(&old);
        assert_eq!(eu.directive("jp", None)["tag"], "build-1");
        let mut stale = plan.clone();
        stale["issued_ms"] = json!(1);
        let other = Releases::new(Arc::new(Updater::with(dir.join("x"), Some(public.clone()), "old".into())), true);
        other.relay(&stale);
        assert_eq!(other.directive("jp", None), Value::Null);

        // the history: eu took it, then the coordinator itself
        coordinator.turn(&[peer("eu", &sha), PeerView { accelerate: true, ..peer("jp", "old") }], now + Duration::from_secs(1));
        let rounds = coordinator.history();
        let round = rounds.last().unwrap();
        assert_eq!((round.tag.as_str(), round.trigger.as_str(), round.state.as_str()), ("build-1", "auto", "rolling"));
        assert_eq!((round.before.get("eu").map(String::as_str), round.before.get("jp").map(String::as_str)), (Some("old"), Some("old")));
        assert_eq!(round.events.iter().map(|e| (e.node.as_str(), e.what.as_str())).collect::<Vec<_>>(), vec![("eu", "updated")]);
        // kept across a restart
        let restarted = Releases::new(Arc::new(Updater::with(dir.join("c"), Some(public.clone()), "old".into())), true);
        assert_eq!(restarted.history().last().map(|r| r.events.len()), Some(1));
        // forgotten: the round says so
        coordinator.withdraw(&sha, true).unwrap();
        assert_eq!(coordinator.history().last().unwrap().state, "forgotten");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_coordinators_account_goes_round_the_full_nodes_only_to_those_that_lack_it() {
        let dir = temp_dir();
        let (private, public) = keygen().unwrap();
        let release = b"a release".to_vec();
        let sha = sha256_hex(&release);
        let coordinator = Releases::new(Arc::new(Updater::with(dir.join("c"), Some(public.clone()), "old".into())), true);
        coordinator.named(|| "au".into());
        coordinator.submit_as(&sha, &sign(&private, &sha).unwrap(), &release, "build-1", "auto").unwrap();
        // nothing to tell yet: the plan as before
        assert!(coordinator.directive("eu", Some(0)).get("progress_at").is_none());
        coordinator.publish_progress(json!({ "coordinator": "au", "state": { "status": "rolling" } }));
        let (at, _) = coordinator.progress().unwrap();
        // the same account again is not news
        coordinator.publish_progress(json!({ "coordinator": "au", "state": { "status": "rolling" } }));
        assert_eq!(coordinator.progress().unwrap().0, at);

        // a full node that lacks it gets it; one that holds it, an accelerate node or an older build only hear when it was made
        let plan = coordinator.directive("eu", Some(0));
        assert_eq!((plan["progress_at"].as_u64(), &plan["progress"]["state"]["status"]), (Some(at), &json!("rolling")));
        assert!(coordinator.directive("eu", Some(at)).get("progress").is_none());
        assert!(coordinator.directive("jp", None).get("progress").is_none());
        assert_eq!(coordinator.directive("jp", None)["progress_at"].as_u64(), Some(at));

        // eu keeps it and passes it on to the nodes that poll it, the plan without it
        let eu = Releases::new(Arc::new(Updater::with(dir.join("eu"), Some(public.clone()), "old".into())), true);
        eu.relay(&plan);
        eu.take_progress(plan["progress_at"].as_u64().unwrap(), &plan["progress"]);
        assert_eq!(eu.progress().map(|(a, v)| (a, v["coordinator"].clone())), Some((at, json!("au"))));
        assert!(eu.relayed().unwrap().get("progress").is_none());
        let passed = eu.directive("us", Some(0));
        assert_eq!((passed["coordinator"].clone(), passed["progress"]["state"]["status"].clone()), (json!("au"), json!("rolling")));
        assert!(eu.directive("us", Some(at)).get("progress").is_none());

        // a newer account replaces it, an older one (from a peer behind) does not
        coordinator.publish_progress(json!({ "coordinator": "au", "state": { "status": "up_to_date" } }));
        let (newer, value) = coordinator.progress().unwrap();
        assert!(newer > at);
        eu.take_progress(newer, &value);
        eu.take_progress(at, &json!({ "coordinator": "au", "state": { "status": "rolling" } }));
        assert_eq!(eu.progress().unwrap().1["state"]["status"], "up_to_date");
        std::fs::remove_dir_all(&dir).ok();
    }

}
