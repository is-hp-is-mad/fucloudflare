//! Rolling updates from GitHub releases: the fleet notices a new release of
//! fucf on GitHub by itself and rolls it out (crate::release does the
//! rolling: one node at a time, a trial and a soak on each, everyone back
//! to what they ran when one node does not make it).
//!
//! One node, the coordinator (named in the settings; the node whose panel
//! turned this on, unless another is chosen), looks at the repository's
//! releases every so often. It takes the newest one of the chosen channel
//! (`stable`: no pre-releases; `prerelease`; `pinned`: one tag and nothing
//! else) when it has the three assets the release workflow makes:
//!
//! - `fucf-linux-x86_64`, the binary;
//! - `fucf-linux-x86_64.sha256`, its digest;
//! - `fucf-linux-x86_64.sig`, the digest signed with the fleet's release
//!   key (`fucf release-sign`, Ed25519, with the time it was signed).
//!
//! The signature is what the nodes trust, not GitHub: they only know the
//! public half of the key (`--release-key`), so whoever can only change
//! the repository's releases (a token with write access, a workflow that
//! went wrong) cannot make them run anything. A release without a valid
//! signature waits, and says so. The binary is downloaded, its digest
//! checked, and it is submitted to the roll-out as if it had been uploaded.
//!
//! A roll-out that fails is not tried again by itself: the release is
//! skipped until the operator retries it. Nothing happens while the
//! settings say `paused` (a roll-out under way stops before the next node).

use crate::fleet::Fleet;
use crate::release::{Plan, Releases};
use crate::store::{Store, StoreError};
use crate::sync::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The binary the release workflow publishes, and what goes with it.
pub const ASSET: &str = "fucf-linux-x86_64";
const CHANNELS: [&str; 3] = ["stable", "prerelease", "pinned"];
/// How often the coordinator looks whether it is its turn to check.
const TICK: Duration = Duration::from_secs(5);
/// After how long without a word from the coordinator another node takes
/// over, unless set otherwise (the same as for the KV and D1 primaries).
const DEFAULT_FAILOVER: Duration = Duration::from_secs(600);
/// Roll-outs in the account passed round the fleet (crate::release::Releases::publish_progress).
/// (Each change goes to every full node once: kept short, and without when
/// GitHub was last looked at, which changes every few minutes.)
const PROGRESS_ROUNDS: usize = 3;
const PROGRESS_SKIPPED: usize = 5;
/// The largest binary taken.
const MAX_BINARY: usize = 200 << 20;
/// Releases whose digest is looked up per check, to name what the nodes run.
const TAG_LOOKUPS: usize = 3;
const TAGS_KEPT: usize = 50;
const SKIPPED_KEPT: usize = 20;

/// The repository the build came from (`owner/name`).
pub fn default_repo() -> String {
    env!("CARGO_PKG_REPOSITORY").trim_end_matches('/').trim_start_matches("https://github.com/").to_string()
}

fn valid_repo(repo: &str) -> bool {
    let part = |p: &str| !p.is_empty() && p.len() <= 100 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && p != "." && p != "..";
    repo.split_once('/').is_some_and(|(owner, name)| part(owner) && part(name))
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 100 && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

/// The settings, part of the configuration (newest wins as a whole).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoUpdate {
    pub enabled: bool,
    /// The node that looks at GitHub and runs the roll-outs.
    pub coordinator: String,
    /// `stable`, `prerelease` or `pinned`.
    pub channel: String,
    /// The tag to stay on with `pinned`.
    pub pin: String,
    /// No new roll-out, and no further node in one under way.
    pub paused: bool,
    /// How often GitHub is looked at.
    pub check_minutes: u32,
    /// How long a node has to stay up and in sync on a release, after its
    /// trial, before the next one goes (0: a third of the trial).
    pub soak_seconds: u32,
    /// The order the nodes go in (those not listed after them, by name);
    /// full nodes always before accelerate nodes.
    pub order: Vec<String>,
    /// `owner/name`; empty: the repository the build came from.
    pub repo: String,
    pub modified_on: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Default for AutoUpdate {
    fn default() -> Self {
        AutoUpdate {
            enabled: false,
            coordinator: String::new(),
            channel: "stable".into(),
            pin: String::new(),
            paused: false,
            check_minutes: 15,
            soak_seconds: 60,
            order: Vec::new(),
            repo: String::new(),
            modified_on: String::new(),
            sync: SyncMeta::default(),
        }
    }
}

impl AutoUpdate {
    pub fn repo(&self) -> String {
        if self.repo.is_empty() {
            default_repo()
        } else {
            self.repo.clone()
        }
    }

    pub fn is_coordinator(&self, node: &str) -> bool {
        self.enabled && !node.is_empty() && self.coordinator.eq_ignore_ascii_case(node)
    }

    /// What the roll-outs keep to (only while this is on: without it they
    /// go as they always did).
    pub fn plan(&self) -> Plan {
        if !self.enabled {
            return Plan::default();
        }
        Plan { order: self.order.clone(), paused: self.paused, soak: (self.soak_seconds > 0).then(|| Duration::from_secs(self.soak_seconds as u64)) }
    }

    /// The settings with `patch` (the fields it has) applied; `me` becomes
    /// the coordinator when it is turned on without one.
    pub fn patched(&self, patch: &Value, me: &str) -> Result<AutoUpdate, String> {
        let obj = patch.as_object().ok_or("the body must be a JSON object")?;
        let mut next = self.clone();
        let text = |key: &str, value: &Value| value.as_str().map(|s| s.trim().to_string()).ok_or(format!("{key} must be a string"));
        for (key, value) in obj {
            match key.as_str() {
                "enabled" => next.enabled = value.as_bool().ok_or("enabled must be true or false")?,
                "paused" => next.paused = value.as_bool().ok_or("paused must be true or false")?,
                "coordinator" => {
                    let name = text(key, value)?.to_ascii_lowercase();
                    if !name.is_empty() && !crate::fleetkey::valid_node_name(&name) {
                        return Err("coordinator must be a node name".into());
                    }
                    next.coordinator = name;
                }
                "channel" => {
                    let channel = text(key, value)?;
                    if !CHANNELS.contains(&channel.as_str()) {
                        return Err("channel must be stable, prerelease or pinned".into());
                    }
                    next.channel = channel;
                }
                "pin" => {
                    let tag = text(key, value)?;
                    if !tag.is_empty() && !valid_tag(&tag) {
                        return Err("pin must be a release tag".into());
                    }
                    next.pin = tag;
                }
                "check_minutes" => {
                    next.check_minutes = value.as_u64().filter(|m| (5..=1440).contains(m)).ok_or("check_minutes must be 5 to 1440")? as u32;
                }
                "soak_seconds" => {
                    next.soak_seconds = value.as_u64().filter(|s| *s <= 3600).ok_or("soak_seconds must be 0 to 3600")? as u32;
                }
                "order" => {
                    let names = value.as_array().ok_or("order must be a list of node names")?;
                    let mut order: Vec<String> = Vec::new();
                    for n in names.iter().take(64) {
                        let n = n.as_str().map(|s| s.trim().to_ascii_lowercase()).filter(|s| crate::fleetkey::valid_node_name(s)).ok_or("order must be a list of node names")?;
                        if !order.contains(&n) {
                            order.push(n);
                        }
                    }
                    next.order = order;
                }
                "repo" => {
                    let repo = text(key, value)?;
                    let repo = repo.trim_start_matches("https://github.com/").trim_end_matches('/').to_string();
                    if !repo.is_empty() && !valid_repo(&repo) {
                        return Err("repo must be owner/name".into());
                    }
                    next.repo = if repo == default_repo() { String::new() } else { repo };
                }
                "modified_on" | "repo_default" => {}
                other => return Err(format!("unknown field '{other}'")),
            }
        }
        if next.enabled && next.coordinator.is_empty() {
            next.coordinator = me.to_ascii_lowercase();
        }
        if next.channel == "pinned" && next.pin.is_empty() {
            return Err("the pinned channel needs a tag to pin (pin)".into());
        }
        Ok(next)
    }

    pub fn view(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "coordinator": self.coordinator,
            "channel": self.channel,
            "pin": self.pin,
            "paused": self.paused,
            "check_minutes": self.check_minutes,
            "soak_seconds": self.soak_seconds,
            "order": self.order,
            "repo": self.repo(),
            "repo_default": default_repo(),
            "modified_on": if self.modified_on.is_empty() { Value::Null } else { self.modified_on.clone().into() },
        })
    }
}

// ------------------------------------------------------------- GitHub ----

#[derive(Debug, Clone, Deserialize)]
pub struct GhRelease {
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub assets: Vec<GhAsset>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GhAsset {
    pub name: String,
    pub browser_download_url: String,
    /// GitHub's id of the upload (a new upload under the same name is a new id).
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl GhAsset {
    /// Which upload this is: the same name and address can hold another one later.
    fn identity(&self) -> String {
        format!("{} {} {}", self.browser_download_url, self.id, self.updated_at.as_deref().unwrap_or_default())
    }
}

/// The digest and signature of a release, as last downloaded and found to
/// hold: not downloaded again while its uploads stay the same.
struct Verified {
    tag: String,
    digest_asset: String,
    sig_asset: String,
    sha256: String,
    signature: String,
}

impl GhRelease {
    fn asset(&self, name: &str) -> Option<&GhAsset> {
        self.assets.iter().find(|a| a.name == name)
    }

    /// When it was published (GitHub's times are all UTC, `…Z`, so they sort as text).
    fn when(&self) -> &str {
        self.published_at.as_deref().or(self.created_at.as_deref()).unwrap_or_default()
    }
}

/// Newest first, by when each was published. GitHub's list is not in that
/// order: it can put an older release above a newer one.
pub fn newest_first(releases: &mut [GhRelease]) {
    releases.sort_by(|a, b| b.when().cmp(a.when()));
}

/// The release the settings call for (`releases` newest first, see [`newest_first`]).
pub fn pick<'a>(releases: &'a [GhRelease], settings: &AutoUpdate) -> Result<&'a GhRelease, String> {
    let has_binary = |r: &&GhRelease| !r.draft && r.asset(ASSET).is_some();
    match settings.channel.as_str() {
        "pinned" => releases
            .iter()
            .filter(has_binary)
            .find(|r| r.tag_name == settings.pin)
            .ok_or_else(|| format!("the pinned release {} is not among the newest releases of {}, or has no {ASSET}", settings.pin, settings.repo())),
        "prerelease" => releases.iter().find(has_binary).ok_or_else(|| format!("{} has no release with {ASSET}", settings.repo())),
        _ => releases.iter().filter(has_binary).find(|r| !r.prerelease).ok_or_else(|| format!("{} has no release with {ASSET}", settings.repo())),
    }
}

/// A release newer than `release` that some node already runs (by the
/// digests named so far), so that rolling `release` out would go back.
fn newer_running(releases: &[GhRelease], state: &State, release: &GhRelease, running: &[String]) -> Option<String> {
    releases
        .iter()
        .take_while(|r| r.tag_name != release.tag_name)
        .filter(|r| !r.draft && r.when() > release.when())
        .find(|r| running.iter().any(|sha| state.tag_of(sha) == Some(r.tag_name.as_str())))
        .map(|r| r.tag_name.clone())
}

/// The digest in a `.sha256` file (`sha256sum` output).
/// Where the fleet stands with release `tag` once its roll-out is over (or
/// when every node runs it anyway): every node that says what it runs is on
/// it, or some are not (back after the roll-out, or never asked); the nodes
/// not heard from lately are named, as they could not be counted.
fn standing(tag: &str, sha256: &str, everywhere: bool, views: &[crate::release::PeerView]) -> (&'static str, String) {
    let mut away: Vec<&str> = views.iter().filter(|p| !p.online).map(|p| p.name.as_str()).collect();
    away.sort();
    let away = if away.is_empty() { String::new() } else { format!(" (not heard from lately: {})", away.join(", ")) };
    if everywhere {
        return ("up_to_date", format!("every node runs {tag}{away}"));
    }
    let mut behind: Vec<&str> = views.iter().filter(|p| p.online && !p.exe.is_empty() && p.exe != sha256).map(|p| p.name.as_str()).collect();
    behind.sort();
    if behind.is_empty() {
        // only this node itself is not on it (it went back by itself)
        return ("behind", format!("the roll-out of {tag} is over, but this node runs another build{away}"));
    }
    ("behind", format!("the roll-out of {tag} is over, but {} still run another build{away}", behind.join(", ")))
}

pub fn parse_digest(text: &str) -> Option<String> {
    let digest = text.split_whitespace().next()?.to_ascii_lowercase();
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some(digest)
}

/// The signature in a `.sig` file: the signature alone, or what `fucf
/// release-sign` prints (its `signature=` line).
pub fn parse_signature(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let line = lines.iter().find_map(|l| l.strip_prefix("signature=")).or_else(|| lines.first().copied().filter(|l| !l.contains('=') || l.starts_with("2.")))?;
    let sig = line.trim();
    (!sig.is_empty() && sig.len() <= 200 && sig.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-=".contains(&b))).then(|| sig.to_string())
}

/// An answer to one GET, redirects not followed.
pub struct Reply {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// One GET to GitHub. Behind a trait so that the tests can answer instead of GitHub.
pub trait Http: Send + Sync {
    fn get<'a>(&'a self, url: &'a str, max: usize, accept: &'a str) -> Pin<Box<dyn Future<Output = Result<Reply, String>> + Send + 'a>>;
}

/// Where a download may go: GitHub's API, its pages and where it keeps
/// release assets, over https.
fn allowed(url: &str) -> Result<(), String> {
    let uri: hyper::Uri = url.parse().map_err(|_| format!("not a URL: {url}"))?;
    let host = uri.host().unwrap_or_default().to_ascii_lowercase();
    let github = host == "api.github.com" || host == "github.com" || host.ends_with(".githubusercontent.com");
    if uri.scheme_str() != Some("https") || !github || uri.port().is_some() {
        return Err(format!("will not download from {host}: only GitHub, over https"));
    }
    Ok(())
}

/// GET `url`, following GitHub's redirects (to where it keeps the assets).
pub async fn fetch(http: &dyn Http, url: &str, max: usize, accept: &str) -> Result<Vec<u8>, String> {
    let mut url = url.to_string();
    for _ in 0..5 {
        allowed(&url)?;
        let reply = http.get(&url, max, accept).await?;
        match reply.status {
            200 => return Ok(reply.body),
            301 | 302 | 303 | 307 | 308 => {
                let to = reply.location.ok_or("a redirect without a location")?;
                url = if to.starts_with('/') {
                    let uri: hyper::Uri = url.parse().map_err(|_| "not a URL")?;
                    format!("https://{}{to}", uri.host().unwrap_or_default())
                } else {
                    to
                };
            }
            403 | 429 => return Err(format!("GitHub refused the request (HTTP {}): most likely its rate limit for this address, it is tried again later", reply.status)),
            404 => return Err(format!("not found on GitHub: {url}")),
            status => return Err(format!("HTTP {status} from {url}")),
        }
    }
    Err("too many redirects".into())
}

/// The release of `repo` whose binary has the digest `sha256`, among the
/// newest ones: its tag and signature (`None`: no such release, or it is
/// not signed). For nodes whose binary was installed by hand, which keep
/// no signature of it, to tell tunnel clients.
pub async fn find_release(http: &dyn Http, repo: &str, sha256: &str) -> Result<Option<(String, String)>, String> {
    let list = fetch(http, &format!("https://api.github.com/repos/{repo}/releases?per_page=20"), 4 << 20, "application/vnd.github+json").await?;
    let mut releases: Vec<GhRelease> = serde_json::from_slice(&list).map_err(|e| format!("GitHub's list of releases of {repo} is not what was expected: {e}"))?;
    newest_first(&mut releases);
    for r in releases.iter().filter(|r| !r.draft) {
        let (Some(digest), Some(sig)) = (r.asset(&format!("{ASSET}.sha256")), r.asset(&format!("{ASSET}.sig"))) else { continue };
        let text = fetch(http, &digest.browser_download_url, 4096, "application/octet-stream").await?;
        if parse_digest(&String::from_utf8_lossy(&text)).as_deref() != Some(sha256) {
            continue;
        }
        let text = fetch(http, &sig.browser_download_url, 4096, "application/octet-stream").await?;
        return Ok(parse_signature(&String::from_utf8_lossy(&text)).map(|s| (r.tag_name.clone(), s)));
    }
    Ok(None)
}

/// GitHub through the edge's own upstream client (no private addresses).
pub struct EdgeHttp {
    pub edge: Arc<crate::edge::Edge>,
}

impl Http for EdgeHttp {
    fn get<'a>(&'a self, url: &'a str, max: usize, accept: &'a str) -> Pin<Box<dyn Future<Output = Result<Reply, String>> + Send + 'a>> {
        Box::pin(async move {
            use http_body_util::BodyExt;
            let mut target = crate::edge::upstream::Target::from_url(url)?;
            target.block_private_ips = true;
            let uri: hyper::Uri = url.parse().map_err(|_| "invalid URL".to_string())?;
            let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let req = hyper::Request::builder()
                .method(hyper::Method::GET)
                .uri(path)
                .header("user-agent", concat!("fucf/", env!("CARGO_PKG_VERSION"), " (rolling updates)"))
                .header("accept", accept)
                .header("x-github-api-version", "2022-11-28")
                .body(crate::edge::full(bytes::Bytes::new()))
                .map_err(|e| e.to_string())?;
            let timeout = if max > (1 << 20) { Duration::from_secs(600) } else { Duration::from_secs(30) };
            let exchange = async {
                let resp = self.edge.upstream.send(&target, req).await.map_err(|e| format!("{e:?}"))?;
                let status = resp.status().as_u16();
                let location = resp.headers().get(hyper::header::LOCATION).and_then(|v| v.to_str().ok()).map(String::from);
                if status != 200 {
                    return Ok(Reply { status, location, body: Vec::new() });
                }
                let declared = resp.headers().get(hyper::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
                if declared.is_some_and(|n| n > max as u64) {
                    return Err(format!("larger than {max} bytes"));
                }
                let body = http_body_util::Limited::new(resp.into_body(), max).collect().await.map_err(|_| format!("larger than {max} bytes, or cut off"))?;
                Ok(Reply { status, location, body: body.to_bytes().to_vec() })
            };
            tokio::time::timeout(timeout, exchange).await.map_err(|_| "timed out".to_string())?
        })
    }
}

// ----------------------------------------------------- the coordinator ----

/// A release the coordinator saw on GitHub.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub tag: String,
    pub sha256: String,
    pub published_at: String,
    pub prerelease: bool,
    pub signed: bool,
}

/// A release whose roll-out failed: not tried again until the operator says so.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Skipped {
    pub sha256: String,
    pub tag: String,
    pub reason: String,
    pub at: String,
}

/// What the coordinator found out last (`releases/auto.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub last_check: String,
    /// `up_to_date`, `rolling` (submitted, or under way), `waiting_rollout`
    /// (another roll-out first), `waiting_signature`, `paused`, `skipped`
    /// (failed before), `newer_running` (it would go back) or `error`.
    pub status: String,
    pub message: String,
    pub latest: Option<Seen>,
    pub skipped: Vec<Skipped>,
    /// Release tags by the digest of their binary, newest first: what the nodes run, by name.
    pub tags: Vec<(String, String)>,
    /// The roll-outs whose failure was noted (one skip each, however often looked at).
    pub noted: Vec<String>,
    #[serde(skip)]
    checked_at: Option<Instant>,
}

impl State {
    fn tag_of(&self, sha256: &str) -> Option<&str> {
        self.tags.iter().find(|(sha, _)| sha == sha256).map(|(_, tag)| tag.as_str())
    }

    fn name(&mut self, sha256: &str, tag: &str) {
        if self.tag_of(sha256).is_none() {
            self.tags.insert(0, (sha256.to_string(), tag.to_string()));
            self.tags.truncate(TAGS_KEPT);
        }
    }
}

pub struct AutoUpdater {
    store: Arc<Store>,
    fleet: Arc<Fleet>,
    releases: Arc<Releases>,
    http: Arc<dyn Http>,
    path: PathBuf,
    state: Mutex<State>,
    /// One check at a time.
    checking: tokio::sync::Mutex<()>,
    /// The release last verified (see [`Verified`]).
    verified: Mutex<Option<Verified>>,
    /// After how long without a word from the coordinator another node
    /// takes over (seconds; 0: never; `--failover-after-mins`).
    failover_secs: std::sync::atomic::AtomicU64,
}

impl AutoUpdater {
    pub fn new(store: Arc<Store>, fleet: Arc<Fleet>, releases: Arc<Releases>, http: Arc<dyn Http>, data_dir: &std::path::Path) -> Arc<AutoUpdater> {
        let path = data_dir.join("releases").join("auto.json");
        let state = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Arc::new(AutoUpdater {
            store,
            fleet,
            releases,
            http,
            path,
            state: Mutex::new(state),
            checking: tokio::sync::Mutex::new(()),
            verified: Mutex::new(None),
            failover_secs: std::sync::atomic::AtomicU64::new(DEFAULT_FAILOVER.as_secs()),
        })
    }

    /// After how long without a word from the coordinator the fleet's leader
    /// takes its place (zero: never).
    pub fn set_failover_after(&self, after: Duration) {
        self.failover_secs.store(after.as_secs(), std::sync::atomic::Ordering::Relaxed);
    }

    fn failover_after(&self) -> Duration {
        Duration::from_secs(self.failover_secs.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Whether this node is to take the place of the coordinator: rolling
    /// updates are on, the coordinator named in the settings has not been
    /// heard of for the failover time (or ever, by a node running that
    /// long: a node gone for good, renamed or taken out of the fleet), and
    /// this node is the fleet's leader and sees most of the fleet (a node
    /// cut off from the rest does not take over from them).
    fn takes_over(&self, settings: &AutoUpdate, me: &str, running: Duration) -> bool {
        let window = self.failover_after();
        if !settings.enabled || me.is_empty() || settings.is_coordinator(me) || window.is_zero() || running < window {
            return false;
        }
        let silent = settings.coordinator.is_empty() || self.fleet.silence(&settings.coordinator).is_none_or(|s| s >= window);
        silent && self.fleet.leads(me, &self.store) && self.fleet.quorum(me, &self.store)
    }

    /// Become the coordinator (see [`Self::takes_over`]): written into the
    /// settings, which every node follows, unless they named another
    /// coordinator meanwhile. What the old coordinator passed round of the
    /// releases it skipped is kept, so that a release that failed is not
    /// rolled out again by itself.
    async fn take_over(&self, settings: &AutoUpdate, me: &str) {
        let (gone, me_owned) = (settings.coordinator.clone(), me.to_ascii_lowercase());
        let silent = self.fleet.silence(&gone).map_or("never heard of since this node started".to_string(), |s| format!("silent for {} min", s.as_secs() / 60));
        let written = self
            .store
            .set_auto_update_async(move |cur| {
                if !cur.enabled || !cur.coordinator.eq_ignore_ascii_case(&gone) {
                    return Err(StoreError::Invalid("the settings changed meanwhile".into()));
                }
                let mut next = cur.clone();
                next.coordinator = me_owned;
                Ok(next)
            })
            .await;
        match written {
            Ok(_) => {
                tracing::warn!("rolling updates from GitHub: the coordinator {} is {silent}; this node ({me}) coordinates them from now on", settings.coordinator);
                if let Some((_, progress)) = self.releases.progress() {
                    let skipped: Vec<Skipped> = serde_json::from_value(progress["state"]["skipped"].clone()).unwrap_or_default();
                    let mut state = self.state.lock().unwrap();
                    for s in skipped.into_iter().rev() {
                        if !s.sha256.is_empty() && !state.skipped.iter().any(|k| k.sha256 == s.sha256) {
                            state.skipped.insert(0, s);
                        }
                    }
                    state.skipped.truncate(SKIPPED_KEPT);
                }
                self.persist().await;
            }
            Err(e) => tracing::debug!("rolling updates from GitHub: not taking over from {}: {e:?}", settings.coordinator),
        }
    }

    pub fn state(&self) -> State {
        self.state.lock().unwrap().clone()
    }

    async fn persist(&self) {
        let (state, path) = (self.state(), self.path.clone());
        let _ = tokio::task::spawn_blocking(move || {
            let tmp = path.with_extension("json.tmp");
            let written = std::fs::create_dir_all(path.parent().unwrap_or(&path))
                .and_then(|_| std::fs::write(&tmp, serde_json::to_vec(&state).unwrap_or_default()))
                .and_then(|_| std::fs::rename(&tmp, &path));
            if let Err(e) = written {
                tracing::warn!("cannot write {}: {e}", path.display());
            }
        })
        .await;
    }

    fn set(&self, status: &str, message: impl Into<String>) {
        let message = message.into();
        let mut state = self.state.lock().unwrap();
        if status == "error" && (state.status != "error" || state.message != message) {
            tracing::error!("rolling updates from GitHub: {message}");
        } else if state.status != status || state.message != message {
            tracing::info!("rolling updates from GitHub: {status}: {message}");
        }
        (state.status, state.message, state.last_check, state.checked_at) = (status.into(), message, crate::store::now(), Some(Instant::now()));
    }

    /// A roll-out this node started from GitHub failed: its release is skipped from now on.
    fn note_failure(&self) -> bool {
        let Some(target) = self.releases.current() else { return false };
        let crate::release::Outcome::Failed { reason } = &target.outcome else { return false };
        if target.trigger != "auto" {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        if state.noted.contains(&target.id) {
            return false;
        }
        state.noted.insert(0, target.id.clone());
        state.noted.truncate(SKIPPED_KEPT);
        if state.skipped.iter().any(|s| s.sha256 == target.sha256) {
            return true;
        }
        tracing::error!("rolling updates from GitHub: the roll-out of {} failed ({reason}): it is not tried again until retried by hand", target.tag);
        state.skipped.insert(0, Skipped { sha256: target.sha256.clone(), tag: target.tag.clone(), reason: reason.clone(), at: crate::store::now() });
        state.skipped.truncate(SKIPPED_KEPT);
        true
    }

    /// Look at GitHub every so often, on the coordinator only.
    pub async fn run(self: Arc<Self>) {
        if !self.releases.updater.enabled() {
            return;
        }
        loop {
            tokio::time::sleep(TICK).await;
            let mut settings = self.store.auto_update();
            let me = self.releases.me();
            if self.takes_over(&settings, &me, crate::fleet::running_for()) {
                self.take_over(&settings, &me).await;
                settings = self.store.auto_update();
            }
            if !settings.is_coordinator(&me) {
                continue;
            }
            if self.note_failure() {
                self.persist().await;
            }
            let every = Duration::from_secs(settings.check_minutes.max(5) as u64 * 60);
            let due = self.state.lock().unwrap().checked_at.is_none_or(|at| at.elapsed() >= every);
            // a roll-out said to be under way that is over: say where it ended now, not at the next check
            let ended = self.state.lock().unwrap().status == "rolling"
                && self.releases.current().is_some_and(|t| !matches!(t.outcome, crate::release::Outcome::Rolling));
            if due || ended {
                self.check().await;
            }
            if settings.enabled {
                self.releases.publish_progress(self.progress(&self.releases.me()));
            }
        }
    }

    /// What the coordinator tells the other full nodes of rolling updates,
    /// for their panels: where it stands, the last roll-outs, the names of
    /// the builds in them.
    pub fn progress(&self, me: &str) -> Value {
        let state = self.state();
        let history = self.releases.history();
        let rounds = &history[history.len().saturating_sub(PROGRESS_ROUNDS)..];
        let named = |sha: &str| rounds.iter().any(|r| r.sha256 == sha || r.before.values().any(|b| b == sha) || r.events.iter().any(|e| e.exe == sha));
        let tags: serde_json::Map<String, Value> = state.tags.iter().filter(|(sha, _)| named(sha)).map(|(sha, tag)| (sha.clone(), Value::from(tag.clone()))).collect();
        json!({
            "coordinator": me,
            "state": { "status": state.status, "message": state.message, "latest": state.latest, "skipped": &state.skipped[..state.skipped.len().min(PROGRESS_SKIPPED)] },
            "phase": if self.releases.current().is_some() { serde_json::to_value(self.releases.phase()).unwrap_or_default() } else { Value::Null },
            "history": rounds,
            "tags": tags,
        })
    }

    /// Check now (from the API): only the coordinator does.
    pub async fn check_now(&self) -> Result<State, String> {
        let settings = self.store.auto_update();
        let me = self.releases.me();
        if !settings.enabled {
            return Err("rolling updates from GitHub are off".into());
        }
        if !settings.is_coordinator(&me) {
            return Err(format!("{} is the coordinator of rolling updates, not {me}: check there", settings.coordinator));
        }
        if !self.releases.updater.enabled() {
            return Err("this node has no release key (--release-key)".into());
        }
        self.note_failure();
        self.check().await;
        Ok(self.state())
    }

    /// Take a skipped release off the list, so that it is rolled out again.
    pub async fn retry(&self, sha256: &str) -> Result<State, String> {
        let removed = {
            let mut state = self.state.lock().unwrap();
            let before = state.skipped.len();
            state.skipped.retain(|s| s.sha256 != sha256);
            before != state.skipped.len()
        };
        if !removed {
            return Err("that release is not skipped".into());
        }
        self.persist().await;
        self.check_now().await
    }

    async fn check(&self) {
        let _one = self.checking.lock().await;
        let settings = self.store.auto_update();
        match self.look(&settings).await {
            Ok((status, message)) => self.set(status, message),
            Err(e) => self.set("error", e),
        }
        self.persist().await;
    }

    /// One look at GitHub, and a roll-out if one is due.
    async fn look(&self, settings: &AutoUpdate) -> Result<(&'static str, String), String> {
        let key = self.releases.updater.key().ok_or("this node has no release key (--release-key)")?;
        let repo = settings.repo();
        let list = fetch(&*self.http, &format!("https://api.github.com/repos/{repo}/releases?per_page=20"), 4 << 20, "application/vnd.github+json").await?;
        let mut releases: Vec<GhRelease> = serde_json::from_slice(&list).map_err(|e| format!("GitHub's list of releases of {repo} is not what was expected: {e}"))?;
        newest_first(&mut releases);
        self.learn_tags(&releases).await;
        let release = pick(&releases, settings)?;
        let tag = release.tag_name.clone();
        let digest_asset = release.asset(&format!("{ASSET}.sha256")).ok_or(format!("release {tag} has no {ASSET}.sha256"))?;
        let sig_asset = release.asset(&format!("{ASSET}.sig"));
        // the same uploads as last time: their digest and signature as downloaded then
        // (the signature is still checked below, and the binary against the digest)
        let cached = sig_asset.and_then(|sig| {
            let verified = self.verified.lock().unwrap();
            let v = verified.as_ref().filter(|v| v.tag == tag && v.digest_asset == digest_asset.identity() && v.sig_asset == sig.identity())?;
            Some((v.sha256.clone(), v.signature.clone()))
        });
        let sha256 = match &cached {
            Some((sha256, _)) => sha256.clone(),
            None => {
                let text = fetch(&*self.http, &digest_asset.browser_download_url, 4096, "application/octet-stream").await?;
                parse_digest(&String::from_utf8_lossy(&text)).ok_or(format!("{ASSET}.sha256 of {tag} holds no digest"))?
            }
        };
        let mut seen = Seen { tag: tag.clone(), sha256: sha256.clone(), published_at: release.published_at.clone().unwrap_or_default(), prerelease: release.prerelease, signed: false };
        self.state.lock().unwrap().name(&sha256, &tag);
        let signature = match sig_asset {
            None => {
                self.state.lock().unwrap().latest = Some(seen);
                return Ok(("waiting_signature", format!("{tag} has no signature ({ASSET}.sig) yet: it is rolled out once it is signed with the fleet's release key")));
            }
            Some(_) if cached.is_some() => cached.map(|(_, signature)| signature).unwrap_or_default(),
            Some(asset) => {
                let text = fetch(&*self.http, &asset.browser_download_url, 4096, "application/octet-stream").await?;
                parse_signature(&String::from_utf8_lossy(&text)).ok_or(format!("{ASSET}.sig of {tag} holds no signature"))?
            }
        };
        if let Err(e) = crate::release::verify(&key, &sha256, &signature) {
            self.verified.lock().unwrap().take();
            self.state.lock().unwrap().latest = Some(seen);
            return Err(format!("the signature of {tag} does not hold ({e}): it is not rolled out; is it signed with the key whose public half the nodes have?"));
        }
        if let Some(sig) = sig_asset {
            *self.verified.lock().unwrap() = Some(Verified { tag: tag.clone(), digest_asset: digest_asset.identity(), sig_asset: sig.identity(), sha256: sha256.clone(), signature: signature.clone() });
        }
        seen.signed = true;
        self.state.lock().unwrap().latest = Some(seen);

        if self.state.lock().unwrap().skipped.iter().any(|s| s.sha256 == sha256) {
            return Ok(("skipped", format!("{tag} failed to roll out before: it is tried again only when retried")));
        }
        let views = self.fleet.views(&self.store.version(), "", "");
        if settings.channel != "pinned" {
            // never back to an older release by itself: only a pin does that
            let running: Vec<String> = views.iter().map(|p| p.exe.clone()).chain([self.releases.updater.own().to_string()]).filter(|x| !x.is_empty()).collect();
            if let Some(newer) = newer_running(&releases, &self.state.lock().unwrap(), release, &running) {
                return Ok(("newer_running", format!("the fleet already runs {newer}, newer than {tag}: not rolled back (pin a release to go back on purpose)")));
            }
        }
        let everywhere = self.releases.updater.own() == sha256 && views.iter().filter(|p| p.online && !p.exe.is_empty()).all(|p| p.exe == sha256);
        if let Some(target) = self.releases.current() {
            if target.sha256 == sha256 {
                match &target.outcome {
                    crate::release::Outcome::Rolling => return Ok(("rolling", format!("{tag} is being rolled out"))),
                    // over: what the fleet runs now, not the roll-out that ended
                    crate::release::Outcome::Done => return Ok(standing(&tag, &sha256, everywhere, &views)),
                    crate::release::Outcome::Failed { .. } => {}
                }
            }
            if matches!(target.outcome, crate::release::Outcome::Rolling) {
                return Ok(("waiting_rollout", format!("{tag} is next, once the roll-out under way is over")));
            }
        }
        if everywhere {
            return Ok(standing(&tag, &sha256, true, &views));
        }
        if settings.paused {
            return Ok(("paused", format!("{tag} is waiting: rolling updates are paused")));
        }
        let binary_url = &release.asset(ASSET).ok_or(format!("release {tag} has no {ASSET}"))?.browser_download_url;
        tracing::info!("rolling updates from GitHub: downloading {tag} ({sha256})");
        let bytes = fetch(&*self.http, binary_url, MAX_BINARY, "application/octet-stream").await?;
        if crate::release::sha256_hex(&bytes) != sha256 {
            return Err(format!("the binary of {tag} downloaded from GitHub is not the one its .sha256 names: not rolled out"));
        }
        let releases = self.releases.clone();
        let (sha, sig, tag_s) = (sha256.clone(), signature.clone(), tag.clone());
        tokio::task::spawn_blocking(move || releases.submit_as(&sha, &sig, &bytes, &tag_s, "auto"))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{tag} cannot be rolled out: {e}"))?;
        Ok(("rolling", format!("{tag} downloaded, checked and submitted: rolling it out")))
    }

    /// Name the binaries of the newest releases (a few digests per check, newest first).
    async fn learn_tags(&self, releases: &[GhRelease]) {
        let unknown: Vec<(String, String)> = {
            let state = self.state.lock().unwrap();
            releases
                .iter()
                .filter(|r| !r.draft && !state.tags.iter().any(|(_, t)| *t == r.tag_name))
                .filter_map(|r| r.asset(&format!("{ASSET}.sha256")).map(|a| (r.tag_name.clone(), a.browser_download_url.clone())))
                .take(TAG_LOOKUPS)
                .collect()
        };
        for (tag, url) in unknown {
            if let Ok(text) = fetch(&*self.http, &url, 4096, "application/octet-stream").await {
                if let Some(sha) = parse_digest(&String::from_utf8_lossy(&text)) {
                    self.state.lock().unwrap().name(&sha, &tag);
                }
            }
        }
    }

    /// For the API: the settings, what the coordinator found out, the history.
    pub fn view(&self, me: &str) -> Value {
        let settings = self.store.auto_update();
        let coordinator = settings.is_coordinator(me);
        let state = self.state();
        json!({
            "settings": settings.view(),
            "this_node": me,
            "is_coordinator": coordinator,
            "release_key": self.releases.updater.enabled(),
            "asset": ASSET,
            "state": if coordinator || !state.last_check.is_empty() { serde_json::to_value(&state).unwrap_or_default() } else { Value::Null },
            "tags": state.tags.iter().map(|(sha, tag)| (sha.clone(), Value::from(tag.clone()))).collect::<serde_json::Map<String, Value>>(),
            "history": self.releases.history(),
            // elsewhere: the coordinator's own account, as passed round the fleet
            "relayed": if coordinator { Value::Null } else { self.releases.progress().map_or(Value::Null, |(at, mut v)| { v["at"] = json!(at); v }) },
        })
    }

    /// Change the settings (an admin, from this node).
    pub async fn configure(&self, patch: Value) -> Result<AutoUpdate, StoreError> {
        let me = self.releases.me();
        let has_key = self.releases.updater.enabled();
        self.store
            .set_auto_update_async(move |cur| {
                let next = cur.patched(&patch, &me).map_err(StoreError::Invalid)?;
                if next.enabled && !cur.is_coordinator(&next.coordinator) && next.coordinator.eq_ignore_ascii_case(&me) && !has_key {
                    return Err(StoreError::Invalid("this node has no release key (--release-key): it cannot coordinate rolling updates".into()));
                }
                Ok(next)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, prerelease: bool, assets: &[&str]) -> GhRelease {
        GhRelease {
            tag_name: tag.into(),
            draft: false,
            prerelease,
            published_at: None,
            created_at: None,
            assets: assets.iter().map(|a| GhAsset { name: a.to_string(), browser_download_url: format!("https://github.com/o/r/releases/download/{tag}/{a}"), id: 0, updated_at: None }).collect(),
        }
    }

    #[test]
    fn settings_are_checked_and_the_node_that_turns_them_on_coordinates() {
        let s = AutoUpdate::default();
        assert!(!s.enabled && s.channel == "stable" && s.plan() == Plan::default());
        let on = s.patched(&json!({ "enabled": true }), "SGP").unwrap();
        assert_eq!((on.enabled, on.coordinator.as_str()), (true, "sgp"));
        assert!(on.is_coordinator("sgp") && on.is_coordinator("SGP") && !on.is_coordinator("eu"));
        // another coordinator stays
        let moved = on.patched(&json!({ "coordinator": "eu" }), "sgp").unwrap();
        assert!(moved.is_coordinator("eu"));
        let plan = on.patched(&json!({ "order": ["My", "sgp", "my"], "paused": true, "soak_seconds": 0 }), "x").unwrap().plan();
        assert_eq!(plan, Plan { order: vec!["my".into(), "sgp".into()], paused: true, soak: None });
        assert_eq!(on.plan().soak, Some(Duration::from_secs(60)));
        for bad in [
            json!({ "channel": "nightly" }),
            json!({ "channel": "pinned" }),
            json!({ "pin": "../x" }),
            json!({ "check_minutes": 1 }),
            json!({ "order": ["a b"] }),
            json!({ "repo": "x" }),
            json!({ "repo": "a/b/c" }),
            json!({ "enabled": "yes" }),
            json!({ "whatever": 1 }),
        ] {
            assert!(s.patched(&bad, "sgp").is_err(), "{bad}");
        }
        let pinned = s.patched(&json!({ "channel": "pinned", "pin": "build-44a278207f07" }), "x").unwrap();
        assert_eq!(pinned.pin, "build-44a278207f07");
        assert_eq!(s.patched(&json!({ "repo": "https://github.com/someone/fork/" }), "x").unwrap().repo(), "someone/fork");
        assert_eq!(s.patched(&json!({ "repo": default_repo() }), "x").unwrap().repo, "", "the default is not written down");
        assert!(valid_repo(&default_repo()), "{}", default_repo());
        // off, the roll-outs go as they always did
        assert_eq!(s.patched(&json!({ "paused": true }), "x").unwrap().plan(), Plan::default());
    }

    #[test]
    fn picks_the_newest_release_of_the_channel() {
        let all = [ASSET, "fucf-linux-x86_64.sha256", "fucf-linux-x86_64.sig"];
        let releases = vec![release("build-3", true, &all), release("build-2", false, &all), release("build-1", false, &all), release("build-0", false, &["other"])];
        let mut s = AutoUpdate::default();
        assert_eq!(pick(&releases, &s).unwrap().tag_name, "build-2");
        s.channel = "prerelease".into();
        assert_eq!(pick(&releases, &s).unwrap().tag_name, "build-3");
        (s.channel, s.pin) = ("pinned".into(), "build-1".into());
        assert_eq!(pick(&releases, &s).unwrap().tag_name, "build-1");
        s.pin = "build-0".into();
        assert!(pick(&releases, &s).unwrap_err().contains("build-0"), "no binary");
        let mut draft = release("build-9", false, &all);
        draft.draft = true;
        assert_eq!(pick(&[draft], &AutoUpdate::default()).map(|r| r.tag_name.clone()).ok(), None);
    }

    /// GitHub listed build-abdb (04:28) above build-1460 (07:43): the newest is the one published last.
    #[test]
    fn the_newest_is_the_one_published_last_and_nothing_goes_back() {
        let all = [ASSET, "fucf-linux-x86_64.sha256"];
        let at = |tag: &str, when: &str| GhRelease { published_at: Some(when.into()), ..release(tag, false, &all) };
        let mut releases = vec![at("build-abdb", "2026-12-05T04:28:07Z"), at("build-44a2", "2026-12-05T05:07:02Z"), at("build-1460", "2026-12-05T07:43:37Z"), at("build-5e4f", "2026-12-04T13:41:01Z")];
        let mut unpublished = release("build-new", false, &all);
        unpublished.created_at = Some("2026-12-05T09:00:00Z".into());
        releases.push(unpublished);
        newest_first(&mut releases);
        let tags: Vec<&str> = releases.iter().map(|r| r.tag_name.as_str()).collect();
        assert_eq!(tags, ["build-new", "build-1460", "build-44a2", "build-abdb", "build-5e4f"]);
        releases.remove(0);
        assert_eq!(pick(&releases, &AutoUpdate::default()).unwrap().tag_name, "build-1460");

        let mut state = State::default();
        state.name("sha-1460", "build-1460");
        state.name("sha-abdb", "build-abdb");
        let old = releases.iter().find(|r| r.tag_name == "build-abdb").unwrap();
        let newest = &releases[0];
        let fleet = ["sha-abdb".to_string(), "sha-1460".to_string(), "unknown".to_string()];
        assert_eq!(newer_running(&releases, &state, old, &fleet).as_deref(), Some("build-1460"));
        assert_eq!(newer_running(&releases, &state, newest, &fleet), None);
        assert_eq!(newer_running(&releases, &state, old, &fleet[..1]), None);
    }

    #[test]
    fn digests_and_signatures_are_read_strictly() {
        let sha = "a".repeat(64);
        assert_eq!(parse_digest(&format!("{sha}  fucf-linux-x86_64\n")), Some(sha.clone()));
        assert_eq!(parse_digest(&format!("{}  x", "A".repeat(64))), Some(sha.clone()));
        assert_eq!(parse_digest("abc fucf"), None);
        assert_eq!(parse_signature("2.1700000000.abc_DEF-123\n").as_deref(), Some("2.1700000000.abc_DEF-123"));
        assert_eq!(parse_signature(&format!("sha256={sha}\nsignature=2.1.xyz\nlegacy_signature=old\n")).as_deref(), Some("2.1.xyz"));
        assert_eq!(parse_signature("<html>not found</html>"), None);
        assert_eq!(parse_signature(""), None);
    }

    /// Answers like GitHub: the API, then a redirect to where the assets are.
    struct FakeGitHub {
        answers: Vec<(String, Reply)>,
        asked: Mutex<Vec<String>>,
    }

    impl Http for FakeGitHub {
        fn get<'a>(&'a self, url: &'a str, max: usize, _: &'a str) -> Pin<Box<dyn Future<Output = Result<Reply, String>> + Send + 'a>> {
            self.asked.lock().unwrap().push(url.to_string());
            let found = self.answers.iter().find(|(u, _)| u == url).map(|(_, r)| Reply { status: r.status, location: r.location.clone(), body: r.body.clone() });
            Box::pin(async move {
                let reply = found.unwrap_or(Reply { status: 404, location: None, body: Vec::new() });
                if reply.body.len() > max {
                    return Err("too large".into());
                }
                Ok(reply)
            })
        }
    }

    fn ok(body: &[u8]) -> Reply {
        Reply { status: 200, location: None, body: body.to_vec() }
    }

    fn redirect(to: &str) -> Reply {
        Reply { status: 302, location: Some(to.into()), body: Vec::new() }
    }

    #[tokio::test]
    async fn downloads_follow_redirects_only_within_github() {
        let fake = FakeGitHub {
            answers: vec![
                ("https://github.com/o/r/releases/download/t/a".into(), redirect("https://release-assets.githubusercontent.com/x?sig=1")),
                ("https://release-assets.githubusercontent.com/x?sig=1".into(), ok(b"the asset")),
                ("https://github.com/o/r/releases/download/t/b".into(), redirect("https://evil.example/x")),
                ("https://github.com/o/r/releases/download/t/c".into(), redirect("/o/r/releases/download/t/a")),
                ("https://api.github.com/limited".into(), Reply { status: 403, location: None, body: Vec::new() }),
            ],
            asked: Mutex::new(Vec::new()),
        };
        assert_eq!(fetch(&fake, "https://github.com/o/r/releases/download/t/a", 100, "*/*").await.unwrap(), b"the asset");
        assert!(fetch(&fake, "https://github.com/o/r/releases/download/t/b", 100, "*/*").await.unwrap_err().contains("evil.example"));
        assert_eq!(fetch(&fake, "https://github.com/o/r/releases/download/t/c", 100, "*/*").await.unwrap(), b"the asset");
        assert!(fetch(&fake, "https://api.github.com/limited", 100, "*/*").await.unwrap_err().contains("rate limit"));
        assert!(fetch(&fake, "http://github.com/x", 100, "*/*").await.is_err(), "https only");
        assert!(fetch(&fake, "https://github.com:8443/x", 100, "*/*").await.is_err());
        assert!(fetch(&fake, "https://github.com/o/r/releases/download/t/a", 3, "*/*").await.is_err(), "too large");
        assert!(!fake.asked.lock().unwrap().iter().any(|u| u.contains("evil")), "never asked");
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("fucf-auto-{}", uuid::Uuid::new_v4().simple()))
    }

    /// GitHub with one release, signed with `private` (or not signed at all).
    fn github(tag: &str, binary: &[u8], signature: Option<String>) -> FakeGitHub {
        let sha = crate::release::sha256_hex(binary);
        let base = format!("https://github.com/o/r/releases/download/{tag}");
        let mut assets = vec![ASSET, "fucf-linux-x86_64.sha256"];
        if signature.is_some() {
            assets.push("fucf-linux-x86_64.sig");
        }
        let list = json!([{
            "tag_name": tag, "draft": false, "prerelease": false, "published_at": "2026-12-05T00:00:00Z",
            "assets": assets.iter().map(|a| json!({ "name": a, "browser_download_url": format!("{base}/{a}"), "size": 1 })).collect::<Vec<_>>(),
        }]);
        let mut answers = vec![
            ("https://api.github.com/repos/o/r/releases?per_page=20".to_string(), ok(list.to_string().as_bytes())),
            (format!("{base}/{ASSET}"), redirect("https://objects.githubusercontent.com/bin")),
            ("https://objects.githubusercontent.com/bin".to_string(), ok(binary)),
            (format!("{base}/fucf-linux-x86_64.sha256"), ok(format!("{sha}  {ASSET}\n").as_bytes())),
        ];
        if let Some(sig) = signature {
            answers.push((format!("{base}/fucf-linux-x86_64.sig"), ok(format!("{sig}\n").as_bytes())));
        }
        FakeGitHub { answers, asked: Mutex::new(Vec::new()) }
    }

    #[tokio::test]
    async fn a_node_finds_the_signed_release_its_binary_is() {
        let (private, _) = crate::release::keygen().unwrap();
        let binary = b"a build".to_vec();
        let sha = crate::release::sha256_hex(&binary);
        let sig = crate::release::sign(&private, &sha).unwrap();
        let fake = github("build-abc", &binary, Some(sig.clone()));
        assert_eq!(find_release(&fake, "o/r", &sha).await.unwrap(), Some(("build-abc".to_string(), sig)));
        // another binary, or an unsigned release: nothing
        assert_eq!(find_release(&fake, "o/r", &crate::release::sha256_hex(b"other")).await.unwrap(), None);
        assert_eq!(find_release(&github("build-abc", &binary, None), "o/r", &sha).await.unwrap(), None);
        // the binary itself is never downloaded for this
        assert!(!fake.asked.lock().unwrap().iter().any(|u| u.contains("objects.githubusercontent.com")));
    }

    async fn coordinator(dir: &std::path::Path, public: &str, http: FakeGitHub, settings: Value) -> (Arc<AutoUpdater>, Arc<Releases>) {
        coordinator_with(dir, public, Arc::new(http), settings).await
    }

    async fn coordinator_with(dir: &std::path::Path, public: &str, http: Arc<FakeGitHub>, settings: Value) -> (Arc<AutoUpdater>, Arc<Releases>) {
        let dir = &dir.join(uuid::Uuid::new_v4().simple().to_string());
        std::fs::create_dir_all(dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("state.json"), vec![]).unwrap());
        let updater = Arc::new(crate::release::Updater::new(dir, Some(public.to_string())));
        let releases = Arc::new(Releases::new(updater, true));
        releases.named(|| "sgp".to_string());
        let auto = AutoUpdater::new(store.clone(), Arc::new(Fleet::default()), releases.clone(), http, dir);
        auto.configure(settings).await.unwrap();
        (auto, releases)
    }

    #[tokio::test]
    async fn the_leader_takes_over_from_a_coordinator_gone_for_good() {
        let dir = temp_dir().join(uuid::Uuid::new_v4().simple().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let (_, public) = crate::release::keygen().unwrap();
        let store = Arc::new(Store::open(&dir.join("state.json"), vec![]).unwrap());
        let releases = Arc::new(Releases::new(Arc::new(crate::release::Updater::new(&dir, Some(public))), true));
        releases.named(|| "sgp".to_string());
        let fleet = Arc::new(Fleet::default());
        let auto = AutoUpdater::new(store.clone(), fleet.clone(), releases.clone(), Arc::new(github("build-1", b"x", None)), &dir);
        auto.configure(json!({ "enabled": true, "coordinator": "au", "repo": "o/r" })).await.unwrap();
        auto.set_failover_after(Duration::from_secs(600));
        let long = Duration::from_secs(3600);
        fleet.seen("us", "v", "b");
        fleet.seen("vn", "v", "b");
        let settings = store.auto_update();
        assert!(auto.takes_over(&settings, "sgp", long), "au never heard of in an hour, sgp leads and sees most of the fleet");
        assert!(!auto.takes_over(&settings, "sgp", Duration::from_secs(60)), "not running that long: it may not have heard of au yet");
        assert!(!auto.takes_over(&settings, "vn", long), "not the leader (us is lower)");
        auto.set_failover_after(Duration::ZERO);
        assert!(!auto.takes_over(&settings, "sgp", long), "never with a failover time of 0");
        auto.set_failover_after(Duration::from_secs(600));
        fleet.seen("au", "v", "b");
        assert!(!auto.takes_over(&settings, "sgp", long), "au is there");
        assert!(!auto.takes_over(&settings, "au", long), "the coordinator itself");

        // gone again (silent past the failover time): sgp takes over, keeping what au skipped
        let fleet = Arc::new(Fleet::default());
        let auto = AutoUpdater::new(store.clone(), fleet.clone(), releases.clone(), Arc::new(github("build-1", b"x", None)), &dir);
        auto.set_failover_after(Duration::from_secs(600));
        fleet.seen("us", "v", "b");
        let bad = "ab".repeat(32);
        releases.take_progress(1, &json!({ "coordinator": "au", "state": { "skipped": [{ "sha256": bad, "tag": "build-0", "reason": "jp did not come back", "at": "" }] } }));
        auto.take_over(&store.auto_update(), "sgp").await;
        assert_eq!(store.auto_update().coordinator, "sgp");
        assert!(store.auto_update().is_coordinator("sgp"));
        assert_eq!(auto.state().skipped.iter().map(|s| s.sha256.as_str()).collect::<Vec<_>>(), vec![bad.as_str()]);
        // the settings changed meanwhile (an admin named another node): left as they are
        auto.configure(json!({ "coordinator": "eu" })).await.unwrap();
        auto.take_over(&settings, "sgp").await;
        assert_eq!(store.auto_update().coordinator, "eu");
    }

    #[tokio::test]
    async fn the_coordinator_takes_a_signed_release_from_github_and_rolls_it_out() {
        let dir = temp_dir();
        let (private, public) = crate::release::keygen().unwrap();
        let binary = b"#!/bin/sh\necho new build\n".to_vec();
        let sha = crate::release::sha256_hex(&binary);
        let settings = json!({ "enabled": true, "repo": "o/r" });

        // not signed: it waits, and says why
        let (auto, releases) = coordinator(&dir, &public, github("build-1", &binary, None), settings.clone()).await;
        let state = auto.check_now().await.unwrap();
        assert_eq!((state.status.as_str(), state.latest.as_ref().map(|l| l.signed)), ("waiting_signature", Some(false)), "{}", state.message);
        assert!(releases.current().is_none());
        // signed with another key: refused, loudly
        let (other, _) = crate::release::keygen().unwrap();
        let (auto, releases) = coordinator(&dir, &public, github("build-1", &binary, Some(crate::release::sign(&other, &sha).unwrap())), settings.clone()).await;
        let state = auto.check_now().await.unwrap();
        assert!(state.status == "error" && state.message.contains("signature"), "{}", state.message);
        assert!(releases.current().is_none());
        // signed with the fleet's key: downloaded, checked, rolled out
        let gh = Arc::new(github("build-1", &binary, Some(crate::release::sign(&private, &sha).unwrap())));
        let (auto, releases) = coordinator_with(&dir, &public, gh.clone(), settings.clone()).await;
        let state = auto.check_now().await.unwrap();
        assert_eq!(state.status, "rolling", "{}", state.message);
        let target = releases.current().unwrap();
        assert_eq!((target.sha256.as_str(), target.tag.as_str(), target.trigger.as_str()), (sha.as_str(), "build-1", "auto"));
        assert_eq!(state.tags, vec![(sha.clone(), "build-1".to_string())]);
        assert_eq!(releases.history().last().map(|r| (r.tag.clone(), r.state.clone())), Some(("build-1".into(), "rolling".into())));
        // what the other full nodes are told: where it stands, the round, the build's name
        let progress = auto.progress("sgp");
        assert_eq!((&progress["state"]["status"], &progress["history"][0]["tag"], &progress["tags"][&sha]), (&json!("rolling"), &json!("build-1"), &json!("build-1")));
        assert!(progress["state"].get("last_check").is_none());
        // looked at again: nothing new, and the digest and signature are not downloaded again
        let asked = || gh.asked.lock().unwrap().iter().filter(|u| u.ends_with(".sha256") || u.ends_with(".sig")).count();
        let before = asked();
        assert!(before >= 2);
        assert_eq!(auto.check_now().await.unwrap().status, "rolling");
        assert_eq!(asked(), before);
        // the roll-out is over: the status says so (with every node on it, here none other)
        releases.end_for_test(crate::release::Outcome::Done);
        let state = auto.check_now().await.unwrap();
        assert_eq!(state.status, "behind", "{}", state.message);
        assert!(state.message.contains("over, but this node runs another build"), "{}", state.message);
        // the roll-out fails: the release is skipped from then on, until retried
        releases.withdraw(&sha, false).unwrap();
        assert!(auto.note_failure() && !auto.note_failure());
        assert_eq!(auto.check_now().await.unwrap().status, "skipped");
        assert!(auto.retry(&"0".repeat(64)).await.is_err());
        // retried: rolled out again
        let state = auto.retry(&sha).await.unwrap();
        assert_eq!(state.status, "rolling", "{}", state.message);
        assert!(matches!(releases.current().unwrap().outcome, crate::release::Outcome::Rolling));
        // only the coordinator looks
        auto.configure(json!({ "coordinator": "eu" })).await.unwrap();
        assert!(auto.check_now().await.unwrap_err().contains("eu is the coordinator"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn once_a_roll_out_is_over_the_status_says_where_the_fleet_stands() {
        let node = |name: &str, online: bool, exe: &str| crate::release::PeerView {
            name: name.into(),
            online,
            in_sync: true,
            exe: exe.into(),
            trusted: true,
            rejected: false,
            accelerate: name == "jp",
        };
        let sha = "a".repeat(64);
        // all on it, one not heard from: up to date, and that one named
        let views = [node("eu", true, &sha), node("jp", false, "old")];
        let (status, message) = standing("build-2", &sha, true, &views);
        assert_eq!((status, message.as_str()), ("up_to_date", "every node runs build-2 (not heard from lately: jp)"));
        let (status, message) = standing("build-2", &sha, true, &views[..1]);
        assert_eq!((status, message.as_str()), ("up_to_date", "every node runs build-2"));
        // a node back after the roll-out on another build: said, not "being rolled out"
        let views = [node("eu", true, &sha), node("jp", true, "old"), node("us", true, "")];
        let (status, message) = standing("build-2", &sha, false, &views);
        assert_eq!(status, "behind");
        assert!(message.contains("jp still run another build") && !message.contains("us"), "{message}");
    }

    #[tokio::test]
    async fn a_digest_that_does_not_match_the_binary_stops_it() {
        let dir = temp_dir();
        let (private, public) = crate::release::keygen().unwrap();
        let binary = b"the real build".to_vec();
        let sha = crate::release::sha256_hex(&binary);
        let mut gh = github("build-2", &binary, Some(crate::release::sign(&private, &sha).unwrap()));
        // the asset was swapped for another binary
        gh.answers.retain(|(u, _)| u != "https://objects.githubusercontent.com/bin");
        gh.answers.push(("https://objects.githubusercontent.com/bin".into(), ok(b"something else")));
        let (auto, releases) = coordinator(&dir, &public, gh, json!({ "enabled": true, "repo": "o/r" })).await;
        let state = auto.check_now().await.unwrap();
        assert!(state.status == "error" && state.message.contains("not the one"), "{}", state.message);
        assert!(releases.current().is_none());
        // paused: it is seen, but not rolled out
        let (auto, releases) = coordinator(&dir, &public, github("build-2", &binary, Some(crate::release::sign(&private, &sha).unwrap())), json!({ "enabled": true, "repo": "o/r", "paused": true })).await;
        assert_eq!(auto.check_now().await.unwrap().status, "paused");
        assert!(releases.current().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
