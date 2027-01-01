//! This node's view of the fleet: which nodes report in, and which
//! configuration version each of them has adopted; who leads the jobs only
//! one node does ([`Fleet::leads`]), and whether this node sees most of the
//! fleet ([`Fleet::quorum`]).

use crate::gfw::{GfwMonitor, GfwStatus};
use crate::limits::{Limits, State, Usage};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A replica that has not reported for this long is considered gone.
const FRESH: Duration = Duration::from_secs(60);
/// The same for a node heard of only by way of another peer (one that does
/// not poll this node itself, such as an accelerate node set up with other
/// peers): an idle node makes a report a minute, and a peer passes one on
/// some 30-45 s after it got it (crate::reports), so a minute after the
/// report was made would leave such a node "offline" every other minute.
pub(crate) const HEARD_FRESH: Duration = Duration::from_secs(120);
/// How far behind this node's configuration a replica may be and still
/// count as in sync for a roll-out: a change takes a few seconds to cross
/// the fleet, and changes come all the time (telemetry, certificates), so
/// a replica sampled at a moment's lag is not one whose configuration is stuck.
pub(crate) const SYNC_LAG: Duration = Duration::from_secs(30);
/// How long, and how many of, this node's own versions are remembered for that.
const OWN_VERSIONS_FOR: Duration = Duration::from_secs(600);
const OWN_VERSIONS_KEPT: usize = 512;
/// Of how many runs of a node's process the reports are told apart: more
/// than a day of restarts (updates roll through the fleet one node after the
/// other) within the hours the reports are kept for the peers.
pub(crate) const RUNS_KEPT: usize = 16;

/// The reports of one run of a node's process taken here: the highest, and
/// which of the 64 before it (bit `k - 1`: the one `k` before), and when the
/// node made the newest of them (unix seconds; 0 in marks kept by a build
/// before this field, see [`Fleet::restore_report_marks`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Mark {
    boot: String,
    max: u64,
    before: u64,
    #[serde(default)]
    at: u64,
}

/// How long after a full node last heard from an accelerate node itself it
/// still vouches for it to its peers (see [`Fleet::vouches`]).
const VOUCH_FOR: Duration = FRESH;
/// At most this many vouches are taken from one push.
pub const VOUCHES_MAX: usize = 32;

/// A full node's word that an accelerate node got in touch with it lately:
/// sent with its reports to its own peers, so a node the accelerate node
/// does not sync with still knows it is there (an accelerate node syncs
/// with whichever node its peer name leads it to, and its reports reach the
/// others only when they pull that node).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vouch {
    pub node: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub build: String,
    /// How long ago it got in touch (milliseconds: no clocks compared).
    #[serde(default)]
    pub ago_ms: u64,
}

#[derive(Default)]
struct Peer {
    /// Configuration version the replica runs with.
    version: String,
    /// Software version of the replica.
    build: String,
    /// Node role ("peer" or "accelerate").
    role: String,
    seen: Option<Instant>,
    seen_at: String,
    /// When the last report of it that came by way of another peer was made.
    heard: Option<Instant>,
    /// When it was last known to run `version`: when it got in touch, or
    /// when the newest report of it was made (see [`Fleet::in_sync`]).
    version_at: Option<Instant>,
    /// What the replica says about the binary it runs (see crate::release).
    exe: PeerExe,
    /// What the replica last said about itself (see crate::node).
    status: Value,
    /// When the report that carried `status` was made (unix seconds; 0: not
    /// known), see [`Fleet::set_status_made`].
    status_made: u64,
    /// A configuration version it runs that this node never had, and since
    /// when it was seen running it (see [`Fleet::rollout_views`]).
    apart: Option<(String, Instant)>,
}

/// A replica's word on its binary and on the releases it has tried.
#[derive(Default, Clone, PartialEq, Debug)]
pub struct PeerExe {
    /// Digest of the binary it runs.
    pub sha256: String,
    /// That binary is not on trial.
    pub trusted: bool,
    /// The last submission it heard of, and the releases that failed there.
    pub submission: String,
    pub rejected: Vec<String>,
}

impl Peer {
    /// Since it was last heard of, itself or through another peer.
    fn age(&self) -> Duration {
        self.seen.into_iter().chain(self.heard).map(|at| at.elapsed()).min().unwrap_or(Duration::MAX)
    }

    /// Whether it is there: it got in touch with this node lately, or made
    /// a report lately that came by way of another peer.
    fn online(&self) -> bool {
        self.direct() || self.heard.is_some_and(|at| at.elapsed() < HEARD_FRESH)
    }

    /// It got in touch with this node itself lately.
    fn direct(&self) -> bool {
        self.seen.is_some_and(|at| at.elapsed() < FRESH)
    }
}

#[derive(Default)]
pub struct Fleet {
    peers: Mutex<HashMap<String, Peer>>,
    /// Per node: which reports of its last runs were taken here.
    reports: Mutex<HashMap<String, Vec<Mark>>>,
    /// Per replica: what it last said about its traffic allowance.
    usage: Mutex<HashMap<String, Usage>>,
    /// Per replica: what it last said about mainland-China reachability.
    gfw: Mutex<HashMap<String, GfwStatus>>,
    /// Per replica: what it is to do when it next gets in touch.
    commands: Mutex<HashMap<String, Vec<String>>>,
    /// This node's own recent configuration versions, oldest first, each
    /// with when it was first seen here (see [`Fleet::rollout_views`]).
    own_versions: Mutex<Vec<(String, Instant)>>,
    /// Per full node: when it last pulled from this one (see [`Fleet::pulls_here`]).
    pulls: Mutex<HashMap<String, Instant>>,
    /// Per full node: when it last pushed to this one (see [`Fleet::pushes_here`]).
    pushes: Mutex<HashMap<String, Instant>>,
}

/// How lately a node must have pulled from this one for this one's pushes
/// to it to leave out what other nodes wrote (crate::sync::written_by):
/// a few of its slowest pulls.
const PULLS_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// How lately a full node must have pushed to this one for this one to pull
/// from it less often (see [`Fleet::pushes_here`]): an idle node reports
/// once a minute, and its push comes with that report.
const PUSHES_WITHIN: std::time::Duration = std::time::Duration::from_secs(90);

impl Fleet {
    /// Full node `node` pulled from this one.
    pub fn pulled(&self, node: &str) {
        self.pulls.lock().unwrap().insert(node.to_ascii_lowercase(), Instant::now());
    }

    /// Whether `node` pulls from this one: then what reaches this node from
    /// others reaches it too, by its own pulls, and need not be pushed to it.
    pub fn pulls_here(&self, node: &str) -> bool {
        self.pulls.lock().unwrap().get(&node.to_ascii_lowercase()).is_some_and(|at| at.elapsed() < PULLS_WITHIN)
    }

    /// Full node `node` pushed to this one.
    pub fn pushed(&self, node: &str) {
        self.pushes.lock().unwrap().insert(node.to_ascii_lowercase(), Instant::now());
    }

    /// Whether `node` pushes to this one: then what it writes reaches this
    /// node at once, and pulls from it are only there for what a push missed.
    pub fn pushes_here(&self, node: &str) -> bool {
        self.pushes.lock().unwrap().get(&node.to_ascii_lowercase()).is_some_and(|at| at.elapsed() < PUSHES_WITHIN)
    }

    /// Whether commands wait for `node` (see [`Fleet::take_commands`]).
    pub fn has_commands(&self, node: &str) -> bool {
        self.commands.lock().unwrap().iter().any(|(n, c)| n.eq_ignore_ascii_case(node) && !c.is_empty())
    }


    /// A replica got in touch, running configuration `version`.
    pub fn seen(&self, node: &str, version: &str, build: &str) {
        let mut peers = self.peers.lock().unwrap();
        let peer = peers.entry(node.to_string()).or_default();
        (peer.version, peer.build) = (version.to_string(), build.to_string());
        if peer.role.is_empty() {
            peer.role = "peer".into();
        }
        let now = Instant::now();
        (peer.seen, peer.seen_at, peer.version_at) = (Some(now), crate::store::now(), Some(now));
    }

    pub fn set_role(&self, node: &str, role: &str) {
        let mut peers = self.peers.lock().unwrap();
        let peer = peers.entry(node.to_string()).or_default();
        peer.role = role.to_string();
    }

    pub fn role(&self, node: &str) -> String {
        self.peers
            .lock()
            .unwrap()
            .get(node)
            .map(|p| if p.role.is_empty() { "peer".into() } else { p.role.clone() })
            .unwrap_or_else(|| "peer".into())
    }

    /// What `node` was heard of as since this node started, in whatever
    /// case its name was written (`None`: not heard of).
    fn heard_as(&self, node: &str) -> Option<String> {
        let peers = self.peers.lock().unwrap();
        let mut roles = peers.iter().filter(|(n, p)| n.eq_ignore_ascii_case(node) && p.age() != Duration::MAX).map(|(_, p)| p.role.clone()).peekable();
        roles.peek()?;
        Some(if roles.any(|r| r == "accelerate") { "accelerate".into() } else { "peer".into() })
    }

    /// Is `node` an accelerate node, as its record says or as it was heard of?
    pub fn is_accelerate(&self, node: &crate::items::EdgeNode) -> bool {
        node.role.eq_ignore_ascii_case("accelerate") || self.heard_as(&node.name).as_deref() == Some("accelerate")
    }

    /// What a node that holds `token` shows `node` when it speaks to it at
    /// its own address. The fleet's token goes only to a node that was heard
    /// of since this node started, which took the token then, and that is no
    /// accelerate node; an accelerate node (which may not hold the token, and
    /// whose machine may be somebody else's) is shown the credential of its
    /// own name, and none once that was revoked. `None`: say nothing to it.
    /// Roles heard of are lost in a restart, so a node that is only on record
    /// is not taken for a full one. (A caller that itself holds only a
    /// credential shows that.)
    pub fn bearer_for(&self, token: &str, node: &crate::items::EdgeNode, security: &crate::fleetkey::FleetSecurity) -> Option<String> {
        if token.starts_with(crate::fleetkey::PREFIX) {
            return Some(token.to_string());
        }
        if self.is_accelerate(node) {
            return crate::fleetkey::issue(token, &node.name).ok().filter(|_| !security.is_revoked(&node.name));
        }
        self.heard_as(&node.name).map(|_| token.to_string())
    }

    /// How long since `node` was last heard of, itself or through another
    /// peer (`None`: not heard of since this node started).
    pub fn silence(&self, node: &str) -> Option<Duration> {
        let peers = self.peers.lock().unwrap();
        peers.iter().find(|(n, _)| n.eq_ignore_ascii_case(node)).map(|(_, p)| p.age()).filter(|a| *a != Duration::MAX)
    }

    /// Every full (not accelerate) node heard of since this node started.
    pub fn known_peers(&self) -> Vec<String> {
        let peers = self.peers.lock().unwrap();
        peers.iter().filter(|(_, p)| p.role != "accelerate").map(|(n, _)| n.to_ascii_lowercase()).collect()
    }

    /// The nodes known here as accelerate nodes.
    pub fn accelerate_nodes(&self) -> Vec<String> {
        let peers = self.peers.lock().unwrap();
        peers.iter().filter(|(_, p)| p.role == "accelerate").map(|(n, _)| n.to_ascii_lowercase()).collect()
    }

    /// Names of recently seen `peer` nodes (excluding `accelerate` nodes).
    pub fn online_peers(&self) -> Vec<String> {
        let peers = self.peers.lock().unwrap();
        let mut out: Vec<String> = peers
            .iter()
            .filter(|(_, p)| p.online() && p.role != "accelerate")
            .map(|(n, _)| n.clone())
            .collect();
        out.sort();
        out
    }

    /// A replica described its state in a report it made at `at` (unix
    /// seconds): taken unless a status it made later is held already. A
    /// report leaves its status out while it says nothing new (crate::sync),
    /// so the one that says something may come in after a later report.
    pub fn set_status_made(&self, node: &str, status: Value, at: u64) {
        if self.peers.lock().unwrap().get(node).is_some_and(|p| p.status_made > at) {
            return;
        }
        self.set_status(node, status);
        if let Some(peer) = self.peers.lock().unwrap().get_mut(node) {
            peer.status_made = peer.status_made.max(at);
        }
    }

    /// A replica described its state.
    pub fn set_status(&self, node: &str, status: Value) {
        if let Some(g) = status.get("gfw").and_then(|v| serde_json::from_value::<GfwStatus>(v.clone()).ok()) {
            if !g.is_empty() {
                self.gfw.lock().unwrap().insert(node.to_string(), g);
            }
        }
        let mut peers = self.peers.lock().unwrap();
        let peer = peers.entry(node.to_string()).or_default();
        // what a node that does not get in touch with this one runs is known from its reports
        // (that is how a roll-out run from here learns of the nodes that sync with other peers)
        if !peer.direct() && status["releases"]["enabled"] == true {
            if let Some(exe) = status["exe"].as_str().filter(|e| !e.is_empty()) {
                let releases = &status["releases"];
                peer.exe = PeerExe {
                    sha256: exe.to_string(),
                    trusted: releases["on_trial"] != true,
                    submission: releases["submission"].as_str().unwrap_or_default().to_string(),
                    rejected: releases["rejected"].as_array().into_iter().flatten().filter_map(|r| r.as_str().map(String::from)).collect(),
                };
            }
        }
        peer.status = status;
    }

    /// Have a replica do something when it next gets in touch (within half a minute).
    pub fn command(&self, node: &str, action: &str) {
        let mut commands = self.commands.lock().unwrap();
        let queue = commands.entry(node.to_string()).or_default();
        if !queue.iter().any(|a| a == action) {
            queue.push(action.to_string());
        }
    }

    /// What a replica is to do now; handed out once.
    /// The node is matched in any case, as [`Fleet::has_commands`] does.
    pub fn take_commands(&self, node: &str) -> Vec<String> {
        let mut commands = self.commands.lock().unwrap();
        let keys: Vec<String> = commands.keys().filter(|n| n.eq_ignore_ascii_case(node)).cloned().collect();
        let mut out: Vec<String> = Vec::new();
        for key in keys {
            for action in commands.remove(&key).unwrap_or_default() {
                if !out.contains(&action) {
                    out.push(action);
                }
            }
        }
        out
    }

    /// A replica said what binary it runs.
    pub fn runs(&self, node: &str, exe: PeerExe) {
        self.peers.lock().unwrap().entry(node.to_string()).or_default().exe = exe;
    }

    /// The replicas as the roll-out of release sha256 (submitted as
    /// submission) sees them; version is the current configuration.
    pub fn views(&self, version: &str, submission: &str, sha256: &str) -> Vec<crate::release::PeerView> {
        let peers = self.peers.lock().unwrap();
        let mut views: Vec<crate::release::PeerView> = peers
            .iter()
            .map(|(name, p)| crate::release::PeerView {
                name: name.clone(),
                online: p.online(),
                in_sync: p.version == version,
                exe: p.exe.sha256.clone(),
                trusted: p.exe.trusted,
                // what it said before it heard of this submission does not count
                rejected: p.exe.submission == submission && p.exe.rejected.iter().any(|r| r == sha256),
                accelerate: p.role == "accelerate",
            })
            .collect();
        views.sort_by(|a, b| a.name.cmp(&b.name));
        views
    }

    /// The replicas as a roll-out sees them, as [`Fleet::views`], but in
    /// sync when they run this node's configuration or one it had at most
    /// [`SYNC_LAG`] ago, and also when they run one not known here for less
    /// than that (a change made elsewhere, not here yet). Only a replica whose
    /// configuration stays apart is out of sync: a change made anywhere in
    /// the fleet no longer resets a node's soak for the seconds it takes to
    /// reach it (meant to be called every few seconds, by the roll-out).
    pub fn rollout_views(&self, version: &str, submission: &str, sha256: &str) -> Vec<crate::release::PeerView> {
        self.rollout_views_at(version, submission, sha256, Instant::now())
    }

    fn rollout_views_at(&self, version: &str, submission: &str, sha256: &str, now: Instant) -> Vec<crate::release::PeerView> {
        let replaced = self.note_version_at(version, now);
        let mut views = self.views(version, submission, sha256);
        let mut peers = self.peers.lock().unwrap();
        for view in &mut views {
            let Some(p) = peers.get_mut(&view.name) else { continue };
            view.in_sync = Self::in_sync(p, version, &replaced, now);
        }
        views
    }

    /// Take note of this node's configuration `version` (meant to be called
    /// every second or so, so that the versions it had are known with when
    /// they were replaced; see [`Fleet::in_sync`]).
    pub fn note_version(&self, version: &str) {
        self.note_version_at(version, Instant::now());
    }

    /// This node's versions of the last minutes, each with when the next
    /// replaced it.
    fn note_version_at(&self, version: &str, now: Instant) -> HashMap<String, Instant> {
        let mut own = self.own_versions.lock().unwrap();
        if !version.is_empty() && own.last().is_none_or(|(v, _)| v != version) {
            own.push((version.to_string(), now));
        }
        let old = |at: &Instant| now.saturating_duration_since(*at) > OWN_VERSIONS_FOR;
        while own.len() > OWN_VERSIONS_KEPT || own.get(1).is_some_and(|(_, next)| old(next)) {
            own.remove(0);
        }
        own.windows(2).map(|w| (w[0].0.clone(), w[1].1)).collect()
    }

    /// Whether a replica keeps up with this node's configuration `version`:
    /// it runs it, or ran one this node had at most [`SYNC_LAG`] before, or
    /// one not known here for less than that (a change made elsewhere, not
    /// here yet). How far behind is judged as of now for a node in touch
    /// with this one, and as of when the newest word of it was made for one
    /// heard of by way of another peer only (an accelerate node that syncs
    /// with another node): that word is seconds old already, and changes
    /// come all the time, so it would never match the version this node
    /// runs by then.
    fn in_sync(p: &mut Peer, version: &str, replaced: &HashMap<String, Instant>, now: Instant) -> bool {
        if p.version == version {
            return true;
        }
        let Some(known_at) = p.version_at.filter(|_| !p.version.is_empty()) else { return false };
        let as_of = if p.direct() { now } else { known_at.min(now) };
        let behind_since = match replaced.get(&p.version) {
            Some(at) => *at,
            None => {
                // a version not known here (made elsewhere, not here yet, or apart): from when it was first seen so
                if p.apart.as_ref().is_none_or(|(v, _)| *v != p.version) {
                    p.apart = Some((p.version.clone(), as_of));
                }
                p.apart.as_ref().map_or(as_of, |(_, at)| *at)
            }
        };
        as_of.saturating_duration_since(behind_since) < SYNC_LAG
    }

    /// Take note of report `seq` of run `boot` of a node, made at `at`. None
    /// when that very report was taken before (sent again because the reply
    /// got lost, or come again by way of another peer), or when it is of a
    /// run older than all those told apart here, which are full: it was taken
    /// before, or is too old to matter. Else whether it is of the node's
    /// latest run.
    ///
    /// Runs are kept in the order the node made them. A report of a run not
    /// known here goes in at its place by its time: an old run's report that
    /// comes back by way of a peer after its run was let go here does not
    /// pass for the latest, and is not taken and passed on again and again
    /// around the fleet.
    pub fn mark_report(&self, node: &str, boot: &str, seq: u64, at: u64) -> Option<bool> {
        let mut reports = self.reports.lock().unwrap();
        let runs = reports.entry(node.to_string()).or_default();
        let Some(i) = runs.iter().position(|m| m.boot == boot) else {
            let place = runs.iter().position(|m| m.at > at).unwrap_or(runs.len());
            if place == 0 && runs.len() >= RUNS_KEPT {
                return None;
            }
            runs.insert(place, Mark { boot: boot.to_string(), max: seq, before: 0, at });
            let latest = place + 1 == runs.len();
            if runs.len() > RUNS_KEPT {
                runs.remove(0);
            }
            return Some(latest);
        };
        let last_run = i + 1 == runs.len();
        let mark = &mut runs[i];
        mark.at = mark.at.max(at);
        if seq > mark.max {
            let step = seq - mark.max;
            mark.before = if step > 64 { 0 } else { mark.before.checked_shl(step as u32).unwrap_or(0) | (1 << (step - 1)) };
            mark.max = seq;
            return Some(last_run);
        }
        // one that was overtaken on its way: new unless it is among the 64 before the highest
        let back = mark.max - seq;
        if back == 0 || back > 64 || mark.before & (1 << (back - 1)) != 0 {
            return None;
        }
        mark.before |= 1 << (back - 1);
        Some(false)
    }

    /// The reports taken here, of the latest run of each node: what a peer
    /// this node pulls from need not send it again (see crate::reports).
    pub fn reports_held(&self) -> crate::reports::Held {
        let reports = self.reports.lock().unwrap();
        reports.iter().filter_map(|(node, runs)| runs.last().map(|m| (node.clone(), (m.boot.clone(), m.max, m.before)))).collect()
    }

    /// Have a replica run what it runs for `ago` already, as a version not known here.
    #[cfg(test)]
    pub fn apart_for(&self, node: &str, ago: Duration) {
        if let Some(p) = self.peers.lock().unwrap().get_mut(node) {
            p.apart = Some((p.version.clone(), Instant::now().checked_sub(ago).unwrap_or_else(Instant::now)));
        }
    }

    /// Is report `seq` of run `boot` new here?
    #[cfg(test)]
    pub fn fresh_report(&self, node: &str, boot: &str, seq: u64) -> bool {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.mark_report(node, boot, seq, now).is_some()
    }

    /// The marks of [`Fleet::mark_report`], to outlive this process.
    pub fn report_marks(&self) -> Value {
        serde_json::to_value(&*self.reports.lock().unwrap()).unwrap_or_default()
    }

    /// Marks kept by a build that did not note when are taken as of now:
    /// reports of a run older than them all are then not taken any more.
    pub fn restore_report_marks(&self, marks: Value) {
        if let Ok(mut marks) = serde_json::from_value::<HashMap<String, Vec<Mark>>>(marks) {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            for mark in marks.values_mut().flatten().filter(|m| m.at == 0) {
                mark.at = now;
            }
            *self.reports.lock().unwrap() = marks;
        }
    }

    /// A report of a node came by way of another peer: the node was there
    /// when it made it (`made_ago`), running configuration `version`.
    pub fn heard(&self, node: &str, version: &str, build: &str, role: &str, made_ago: Duration) {
        let mut peers = self.peers.lock().unwrap();
        let peer = peers.entry(node.to_string()).or_default();
        let made = Instant::now().checked_sub(made_ago).unwrap_or_else(Instant::now);
        // what it runs is taken from the newest word of it only: one passed
        // on late says nothing over what it said itself since
        let newest = peer.seen.into_iter().chain(peer.heard).max();
        if newest.is_none_or(|at| at < made) {
            (peer.version, peer.build, peer.version_at) = (version.to_string(), build.to_string(), Some(made));
        }
        if !role.is_empty() || peer.role.is_empty() {
            peer.role = if role.is_empty() { "peer" } else { role }.to_string();
        }
        if peer.heard.is_none_or(|at| at < made) {
            peer.heard = Some(made);
        }
        peer.seen_at = crate::store::now();
    }

    /// The accelerate nodes that got in touch with this node itself lately,
    /// for its peers (see [`Vouch`]).
    pub fn vouches(&self) -> Vec<Vouch> {
        let peers = self.peers.lock().unwrap();
        let mut out: Vec<Vouch> = peers
            .iter()
            .filter(|(_, p)| p.role == "accelerate")
            .filter_map(|(name, p)| {
                let ago = p.seen?.elapsed();
                (ago < VOUCH_FOR).then(|| Vouch { node: name.clone(), version: p.version.clone(), build: p.build.clone(), ago_ms: ago.as_millis() as u64 })
            })
            .collect();
        out.sort_by(|a, b| a.node.cmp(&b.node));
        out.truncate(VOUCHES_MAX);
        out
    }

    /// A peer's [`Vouch`]: the accelerate node was there `ago_ms` before it
    /// was sent. Words of this node itself and of the sender are left out,
    /// and so is one too old to tell anything.
    pub fn vouched(&self, me: &str, from: &str, vouch: &Vouch) {
        let node = vouch.node.trim().to_ascii_lowercase();
        if node.is_empty() || node.len() > 64 || node.eq_ignore_ascii_case(me) || node.eq_ignore_ascii_case(from) {
            return;
        }
        let ago = Duration::from_millis(vouch.ago_ms);
        if ago >= VOUCH_FOR {
            return;
        }
        // a name known here as a full node is not taken for an accelerate one
        if self.peers.lock().unwrap().get(&node).is_some_and(|p| !p.role.is_empty() && p.role != "accelerate") {
            return;
        }
        self.heard(&node, &vouch.version, &vouch.build, "accelerate", ago);
    }

    /// Whether this node says what `node` cannot write itself (its allowance
    /// and reachability, see [`publish_limits`]): an accelerate node keeps no
    /// configuration, the peer it reports to speaks for it.
    pub fn speaks_for(&self, node: &str) -> bool {
        self.peers.lock().unwrap().get(node).is_some_and(|p| p.role == "accelerate" && p.direct())
    }

    pub fn set_usage(&self, node: &str, usage: Usage) {
        self.usage.lock().unwrap().insert(node.to_string(), usage);
    }

    pub fn usage(&self, node: &str) -> Option<Usage> {
        self.usage.lock().unwrap().get(node).cloned()
    }

    /// The nodes over a threshold of their allowance: the replicas as they
    /// last reported, and this node (`own`) itself.
    pub fn limited(&self, own: (String, State)) -> BTreeMap<String, State> {
        let usage = self.usage.lock().unwrap();
        let mut limited: BTreeMap<String, State> = usage.iter().map(|(name, u)| (name.clone(), u.state)).collect();
        limited.insert(own.0, own.1);
        limited.retain(|_, state| *state != State::Ok);
        limited
    }

    /// Per-node DNS offload probability (0-100): replicas as they last
    /// reported, and this node (`own`) itself.
    pub fn offloads(&self, own: (String, u8)) -> BTreeMap<String, u8> {
        let usage = self.usage.lock().unwrap();
        let mut offloads: BTreeMap<String, u8> = usage.iter().map(|(name, u)| (name.clone(), u.offload_pct)).collect();
        offloads.insert(own.0, own.1);
        offloads.retain(|_, pct| *pct > 0);
        offloads
    }

    /// Per-node mainland-China reachability: replicas as they last reported, and this node itself.
    pub fn gfw_statuses(&self, own: (String, GfwStatus)) -> BTreeMap<String, GfwStatus> {
        let mut map: BTreeMap<String, GfwStatus> = self.gfw.lock().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        if !own.1.is_empty() {
            map.insert(own.0, own.1);
        }
        map
    }

    /// Replicas heard from recently that have not adopted `version` yet.
    pub fn lagging(&self, version: &str) -> Vec<String> {
        let peers = self.peers.lock().unwrap();
        let mut out: Vec<String> =
            peers.iter().filter(|(_, p)| p.online() && p.version != version).map(|(n, _)| n.clone()).collect();
        out.sort();
        out
    }

    /// What is known about replica `node`, if it ever got in touch.
    pub fn status(&self, node: &str, version: &str) -> Option<Value> {
        self.status_at(node, version, Instant::now())
    }

    fn status_at(&self, node: &str, version: &str, now: Instant) -> Option<Value> {
        let replaced = self.note_version_at(version, now);
        let mut peers = self.peers.lock().unwrap();
        let p = peers.get_mut(node)?;
        let in_sync = Self::in_sync(p, version, &replaced, now);
        Some(json!({
            "version": p.version,
            "in_sync": in_sync,
            "build": p.build,
            "role": if p.role.is_empty() { "peer" } else { &p.role },
            "last_seen": p.seen_at,
            "age": p.age().as_secs(),
            "online": p.online(),
            "exe": p.exe.sha256,
            "trusted": p.exe.trusted,
            "status": p.status,
        }))
    }

    /// Every replica that ever got in touch, by name.
    pub fn all(&self, version: &str) -> Value {
        let names: Vec<String> = self.peers.lock().unwrap().keys().cloned().collect();
        Value::Object(names.into_iter().filter_map(|n| Some((n.clone(), self.status(&n, version)?))).collect())
    }
}

/// When this process started (set first thing in `main`; unset in tests,
/// which then count as long settled).
static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// How long a node runs before it trusts its view of who else is online:
/// every peer alive has pulled from it or pushed to it by then.
pub const SETTLE: Duration = FRESH;

/// Note when the process started (see [`Fleet::leads`]).
pub fn mark_start() {
    STARTED.get_or_init(Instant::now);
}

/// How long this process has been running.
pub fn running_for() -> Duration {
    STARTED.get().map_or(Duration::MAX, |at| at.elapsed())
}

/// The full (not accelerate) nodes of the configuration that are switched on.
fn configured_full(store: &Store) -> Vec<String> {
    store.snapshot().nodes.iter().filter(|n| n.enabled && n.role != "accelerate").map(|n| n.name.to_ascii_lowercase()).collect()
}

impl Fleet {
    /// Whether `me` is the fleet's leader now: the lowest-named full node
    /// online (the one choice behind the jobs only one node does: Workers
    /// cron triggers, workflows, the ACME lease, the vulnerability feed,
    /// alerts, the automatic firewall, taking over rolling updates). A node
    /// gone for good drops out of [`Fleet::online_peers`] after a minute or
    /// two and the next one leads, by itself.
    ///
    /// Right after its start a node has not heard from everyone yet and
    /// would take itself for the lowest: until [`SETTLE`] has passed it
    /// leads only if no switched-on full node of the configuration has a
    /// lower name (so the usual leader leads again at once after a restart,
    /// and no other node leads alongside it for a while).
    pub fn leads(&self, me: &str, store: &Store) -> bool {
        self.leads_with(me, &configured_full(store), running_for())
    }

    fn leads_with(&self, me: &str, configured: &[String], running: Duration) -> bool {
        let me = me.to_ascii_lowercase();
        if me.is_empty() {
            return false;
        }
        let online: Vec<String> = self.online_peers().iter().map(|n| n.to_ascii_lowercase()).collect();
        if crate::sync::acme_lease::preferred_leader(&me, &online) != me {
            return false;
        }
        running >= SETTLE || !configured.iter().any(|n| *n < me)
    }

    /// Whether `me` sees most of the fleet's full nodes (those configured
    /// and switched on, and any other heard of since this node started; not
    /// the accelerate nodes), so that what it decides about a node it no
    /// longer hears is not the view of a node cut off from the rest. A fleet
    /// of two never has it without the other: neither can tell whether the
    /// other is gone or only cut off.
    ///
    /// A node switched off in the configuration (`enabled: false`) does not
    /// count, even when it was heard of: when most of the fleet is gone for
    /// good, switching the dead nodes off lets the rest take over from them.
    pub fn quorum(&self, me: &str, store: &Store) -> bool {
        let snap = store.snapshot();
        let off: Vec<String> = snap.nodes.iter().filter(|n| !n.enabled).map(|n| n.name.to_ascii_lowercase()).collect();
        self.quorum_with(me, configured_full(store), &off)
    }

    fn quorum_with(&self, me: &str, mut members: Vec<String>, off: &[String]) -> bool {
        let me = me.to_ascii_lowercase();
        let accelerate = self.accelerate_nodes();
        let online: Vec<String> = self.online_peers().iter().map(|n| n.to_ascii_lowercase()).collect();
        members.extend(online.iter().cloned());
        members.extend(self.known_peers());
        members.push(me.clone());
        members.retain(|n| !accelerate.contains(n) && (*n == me || !off.contains(n)));
        members.sort();
        members.dedup();
        let reached = members.iter().filter(|n| **n == me || online.contains(n)).count();
        reached * 2 > members.len()
    }
}

/// Keep this node's own self-reported traffic limit and CN reachability in
/// `Store`'s CRDT `node_telemetry` map (and absorb any legacy `/replication/report`
/// data if peers pushed via compat endpoint), so every node's DNS sees them.
pub async fn publish_limits(store: Arc<Store>, fleet: Arc<Fleet>, limits: Arc<Limits>, gfw: Arc<GfwMonitor>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let known: Vec<String> = store.list_nodes().into_iter().map(|n| n.name).collect();
        let (own_name, own_state) = limits.own();
        let own_offload = limits.own_offload().1;
        let own_gfw = gfw.get();
        let gfw_opt = if own_gfw.is_empty() { None } else { Some(own_gfw) };
        if !own_name.is_empty() && known.contains(&own_name) {
            if let Err(e) = store.set_self_telemetry_async(own_name.clone(), own_state, own_offload, gfw_opt).await {
                tracing::warn!("cannot record self node telemetry: {e:?}");
            }
        }
        // An accelerate node writes nothing itself: the peer it reports to says where it stands
        // (a peer says it itself, above; several writers of one node's state would undo each other).
        let mut limited = fleet.limited(limits.own());
        limited.retain(|name, _| known.contains(name) && *name != own_name);
        let mut offload = fleet.offloads(limits.own_offload());
        offload.retain(|name, _| known.contains(name) && *name != own_name);
        let mut gfw_map = fleet.gfw_statuses((own_name.clone(), gfw.get()));
        gfw_map.retain(|name, _| known.contains(name) && *name != own_name);
        for name in known {
            if name == own_name || !fleet.speaks_for(&name) {
                continue;
            }
            let st = limited.get(&name).copied().unwrap_or(State::Ok);
            let off = offload.get(&name).copied().unwrap_or(0);
            let gf = gfw_map.get(&name).cloned();
            if st != State::Ok || off > 0 || gf.is_some() {
                let _ = store.record_peer_telemetry_async(name, st, off, gf).await;
            }
        }
    }
}

/// The name of the node this process runs on: the one given on the command
/// line, else the configured edge node that owns one of our addresses
/// (`--edge-ip`, else the public addresses this process detected, see
/// crate::detect).
pub fn self_name(store: &Store, edge_ips: &[IpAddr], explicit: Option<&str>) -> String {
    if let Some(name) = explicit.map(str::trim).filter(|n| !n.is_empty()) {
        return name.to_ascii_lowercase();
    }
    let nodes = store.list_nodes();
    let detected = if edge_ips.is_empty() { crate::detect::own_ips() } else { Vec::new() };
    match crate::detect::register::find_own(&nodes, None, edge_ips, &detected) {
        Some(node) => node.name.clone(),
        None => "local".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fleet's token opens every node: it goes to no node that is not
    /// known, since this one started, to hold it already.
    #[test]
    fn the_fleets_token_goes_only_to_a_full_node_that_was_heard_of() {
        let node = |name: &str, role: &str| -> crate::items::EdgeNode { serde_json::from_value(json!({ "id": name, "name": name, "ipv4": "192.0.2.1", "role": role })).unwrap() };
        let credential = |name: &str| crate::fleetkey::issue("token", name).ok();
        let mut security = crate::fleetkey::FleetSecurity::default();
        // just started: nobody was heard of, whatever they are on record
        let fleet = Fleet::default();
        assert_eq!(fleet.bearer_for("token", &node("sgp", ""), &security), None);
        assert_eq!(fleet.bearer_for("token", &node("sgp", "peer"), &security), None);
        assert_eq!(fleet.bearer_for("token", &node("edge1", "accelerate"), &security), credential("edge1"));
        // heard of as what they are, in whatever case
        fleet.seen("sgp", "v", "b");
        fleet.set_role("Edge1", "accelerate");
        fleet.seen("Edge1", "v", "b");
        assert_eq!(fleet.bearer_for("token", &node("SGP", ""), &security), Some("token".into()));
        assert_eq!(fleet.bearer_for("token", &node("edge1", ""), &security), credential("edge1"), "its record does not say");
        fleet.seen("edge2", "v", "b");
        assert_eq!(fleet.bearer_for("token", &node("edge2", "accelerate"), &security), credential("edge2"), "its record does");
        // one whose credential was revoked is told nothing at all
        security.revoked_accelerate = vec!["edge1".into()];
        assert_eq!(fleet.bearer_for("token", &node("edge1", ""), &security), None);
        // a node that holds only a credential shows that
        let own = credential("edge2").unwrap();
        assert_eq!(fleet.bearer_for(&own, &node("sgp", ""), &security), Some(own.clone()));
    }

    #[test]
    fn the_lowest_named_node_online_leads_and_the_next_once_it_is_gone() {
        let fleet = Fleet::default();
        let configured: Vec<String> = ["au", "au2", "eu", "us"].iter().map(|s| s.to_string()).collect();
        for n in ["au", "au2", "eu", "us"] {
            fleet.seen(n, "v", "b");
        }
        let settled = SETTLE;
        assert!(!fleet.leads_with("au2", &configured, settled), "au is online and lower");
        assert!(!fleet.leads_with("eu", &configured, settled));
        // au gone for good: out of the online peers after a minute
        fleet.peers.lock().unwrap().get_mut("au").unwrap().seen = Some(Instant::now() - FRESH - Duration::from_secs(1));
        assert!(fleet.leads_with("au2", &configured, settled), "au2 leads without au");
        assert!(fleet.leads_with("AU2", &configured, settled), "by any case");
        assert!(!fleet.leads_with("eu", &configured, settled));
        assert!(!fleet.leads_with("", &configured, settled));
    }

    #[test]
    fn right_after_its_start_only_the_lowest_configured_node_leads() {
        let fleet = Fleet::default();
        let configured: Vec<String> = ["au", "au2", "eu"].iter().map(|s| s.to_string()).collect();
        // eu has just started and heard of nobody yet: it would take itself for the lowest
        assert!(!fleet.leads_with("eu", &configured, Duration::from_secs(5)));
        assert!(fleet.leads_with("eu", &configured, SETTLE), "after a minute what it hears is all there is");
        // the usual leader leads again at once after a restart
        assert!(fleet.leads_with("au", &configured, Duration::from_secs(1)));
        // a node of its own, not configured anywhere yet
        assert!(fleet.leads_with("solo", &[], Duration::from_secs(1)));
    }

    #[test]
    fn quorum_is_most_of_the_full_nodes_and_switched_off_ones_do_not_count() {
        let fleet = Fleet::default();
        let configured: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|s| s.to_string()).collect();
        fleet.seen("b", "v", "b");
        fleet.set_role("x", "accelerate");
        fleet.seen("x", "v", "b");
        assert!(!fleet.quorum_with("a", configured.clone(), &[]), "2 of 5 (the accelerate node does not count)");
        fleet.seen("c", "v", "b");
        assert!(fleet.quorum_with("a", configured.clone(), &[]), "3 of 5");
        // d and e gone for good, then b too: the operator switches them off
        fleet.peers.lock().unwrap().get_mut("c").unwrap().seen = Some(Instant::now() - FRESH - Duration::from_secs(1));
        assert!(!fleet.quorum_with("a", configured.clone(), &[]));
        let off: Vec<String> = ["d", "e"].iter().map(|s| s.to_string()).collect();
        let on: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        assert!(fleet.quorum_with("a", on, &off), "a and b of a, b, c");
        // a node heard of since the start counts until switched off, even when no longer configured
        fleet.peers.lock().unwrap().get_mut("b").unwrap().seen = Some(Instant::now() - FRESH - Duration::from_secs(1));
        let only_a: Vec<String> = vec!["a".into()];
        assert!(!fleet.quorum_with("a", only_a.clone(), &[]), "b and c were heard of");
        let gone: Vec<String> = ["b", "c"].iter().map(|s| s.to_string()).collect();
        assert!(fleet.quorum_with("a", only_a, &gone), "a alone, the others switched off");
    }

    #[test]
    fn a_node_counts_as_pulling_only_lately_and_by_any_case() {
        let fleet = Fleet::default();
        assert!(!fleet.pulls_here("au"));
        fleet.pulled("AU");
        assert!(fleet.pulls_here("au"));
        fleet.pulls.lock().unwrap().insert("au".into(), Instant::now() - PULLS_WITHIN - std::time::Duration::from_secs(1));
        assert!(!fleet.pulls_here("au"));
        assert!(!fleet.pushes_here("au"));
        fleet.pushed("AU");
        assert!(fleet.pushes_here("au") && !fleet.pushes_here("eu"));
        fleet.pushes.lock().unwrap().insert("au".into(), Instant::now() - PUSHES_WITHIN - std::time::Duration::from_secs(1));
        assert!(!fleet.pushes_here("au"));
    }

    #[test]
    fn commands_are_handed_out_once_whatever_the_case_of_the_name() {
        let fleet = Fleet::default();
        fleet.command("B", "purge_cache");
        fleet.command("b", "restart");
        fleet.command("b", "purge_cache");
        assert!(fleet.has_commands("b") && fleet.has_commands("B"));
        assert_eq!(fleet.take_commands("b").len(), 2);
        assert!(!fleet.has_commands("B") && fleet.take_commands("B").is_empty());
    }

    #[test]
    fn a_status_made_earlier_does_not_replace_a_later_one() {
        let fleet = Fleet::default();
        let held = |f: &Fleet| f.peers.lock().unwrap().get("eu").map(|p| p.status["n"].clone());
        fleet.set_status_made("eu", serde_json::json!({ "n": 2 }), 200);
        fleet.set_status_made("eu", serde_json::json!({ "n": 1 }), 100);
        assert_eq!(held(&fleet), Some(serde_json::json!(2)));
        fleet.set_status_made("eu", serde_json::json!({ "n": 3 }), 300);
        assert_eq!(held(&fleet), Some(serde_json::json!(3)));
    }
    use serde_json::json;

    #[test]
    fn a_node_heard_of_only_by_way_of_a_peer_stays_online_between_its_reports() {
        let fleet = Fleet::default();
        let online = |f: &Fleet| f.status("jp", "v1").unwrap()["online"] == true;
        // an idle accelerate node reports once a minute, passed on some 45 s after it made it
        fleet.heard("jp", "v1", "b", "accelerate", Duration::from_secs(45));
        assert!(online(&fleet));
        assert!(fleet.views("v1", "", "").iter().any(|p| p.name == "jp" && p.online));
        // an older report coming later does not make it fresher
        fleet.heard("jp", "v1", "b", "accelerate", Duration::from_secs(110));
        let age = fleet.silence("jp").unwrap();
        assert!(age >= Duration::from_secs(45) && age < Duration::from_secs(60), "{age:?}");
        // made over two minutes ago: gone
        let gone = Fleet::default();
        gone.heard("jp", "v1", "b", "accelerate", Duration::from_secs(130));
        assert!(!online(&gone));
        // a node in touch itself still counts for a minute only
        let direct = Fleet::default();
        direct.seen("eu", "v1", "b");
        assert_eq!(direct.status("eu", "v1").unwrap()["online"], true);
    }

    #[test]
    fn an_accelerate_node_one_full_node_hears_from_is_vouched_for_to_the_others() {
        // jp syncs with jp2 only
        let jp2 = Fleet::default();
        jp2.seen("jp", "v2", "b2");
        jp2.set_role("jp", "accelerate");
        jp2.seen("sgp", "v2", "b2");
        jp2.set_role("sgp", "peer");
        let vouches = jp2.vouches();
        assert_eq!(vouches.len(), 1, "full nodes are not vouched for: {vouches:?}");
        assert_eq!((vouches[0].node.as_str(), vouches[0].version.as_str(), vouches[0].build.as_str()), ("jp", "v2", "b2"));
        assert!(vouches[0].ago_ms < 1000);
        // au takes jp2's word
        let au = Fleet::default();
        for v in &vouches {
            au.vouched("au", "jp2", v);
        }
        let jp = au.status("jp", "v2").unwrap();
        assert_eq!((jp["online"].clone(), jp["role"].clone(), jp["in_sync"].clone()), (json!(true), json!("accelerate"), json!(true)));
        assert!(au.views("v2", "", "").iter().any(|p| p.name == "jp" && p.online && p.accelerate));
        // nothing for itself, for the sender, for a name of a full node, or too old
        let other = Fleet::default();
        other.seen("eu", "v1", "b");
        other.set_role("eu", "peer");
        let vouch = |node: &str, ago_ms| Vouch { node: node.into(), version: "v9".into(), build: "b9".into(), ago_ms };
        for (v, from) in [(vouch("au", 0), "jp2"), (vouch("jp2", 0), "jp2"), (vouch("eu", 0), "jp2"), (vouch("tyo", 61_000), "jp2")] {
            other.vouched("au", from, &v);
        }
        assert!(other.status("au", "v1").is_none() && other.status("jp2", "v1").is_none() && other.status("tyo", "v1").is_none());
        assert_eq!(other.status("eu", "v1").unwrap()["version"], "v1");
        // nor once it has not been in touch for a minute
        let quiet = Fleet::default();
        quiet.seen("jp", "v1", "b");
        quiet.set_role("jp", "accelerate");
        quiet.peers.lock().unwrap().get_mut("jp").unwrap().seen = Instant::now().checked_sub(Duration::from_secs(61));
        assert!(quiet.vouches().is_empty());
    }

    #[test]
    fn word_of_a_node_passed_on_late_does_not_undo_what_it_said_since() {
        let au = Fleet::default();
        au.seen("jp", "v2", "b2");
        au.set_role("jp", "accelerate");
        // a vouch sent before it moved to v2
        au.heard("jp", "v1", "b1", "accelerate", Duration::from_secs(20));
        assert_eq!(au.status("jp", "v2").unwrap()["version"], "v2");
        // a newer one counts
        let later = Fleet::default();
        later.heard("jp", "v1", "b1", "accelerate", Duration::from_secs(20));
        later.heard("jp", "v2", "b2", "accelerate", Duration::from_secs(5));
        assert_eq!(later.status("jp", "v2").unwrap()["version"], "v2");
    }

    #[test]
    fn a_roll_out_takes_a_replica_a_moment_behind_for_in_sync() {
        let fleet = Fleet::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let in_sync = |version: &str, s: u64| fleet.rollout_views_at(version, "", "", at(s))[0].in_sync;
        fleet.seen("au2", "v1", "0.1.0");
        assert!(in_sync("v1", 0));
        // this node got a change a moment ago: the replica has not got it yet
        assert!(in_sync("v2", 2) && in_sync("v2", 20));
        assert!(!fleet.views("v2", "", "")[0].in_sync, "views stay exact");
        // ... and never gets it: out of sync once v1 is SYNC_LAG behind
        assert!(!in_sync("v2", 2 + SYNC_LAG.as_secs()));
        fleet.seen("au2", "v2", "0.1.0");
        assert!(in_sync("v2", 40));
        // changes one after the other, the replica always one behind: in sync
        for (i, s) in (50..200).step_by(5).enumerate() {
            fleet.seen("au2", &format!("w{i}"), "0.1.0");
            assert!(in_sync(&format!("w{}", i + 1), s), "at {s}");
        }
        // a replica ahead of this node (a change made elsewhere) gets SYNC_LAG to be matched
        fleet.seen("au2", "x", "0.1.0");
        assert!(in_sync("y", 300) && in_sync("y", 320));
        assert!(!in_sync("y", 300 + SYNC_LAG.as_secs()), "a configuration that stays apart is out of sync");
        assert!(in_sync("x", 340), "back in sync as soon as they match");
    }

    #[test]
    fn a_node_card_takes_a_replica_a_moment_behind_for_in_sync() {
        let fleet = Fleet::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let in_sync = |node: &str, version: &str, s: u64| fleet.status_at(node, version, at(s)).unwrap()["in_sync"] == true;
        // in touch with this node: as the roll-out sees it
        fleet.seen("au2", "v1", "b");
        assert!(in_sync("au2", "v1", 0) && in_sync("au2", "v2", 5) && in_sync("au2", "v2", 20));
        assert!(!in_sync("au2", "v2", 5 + SYNC_LAG.as_secs()));
        // heard of by way of a peer only: judged as of when its word was made
        fleet.heard("jp", "v2", "b", "accelerate", Duration::ZERO);
        let made = |s: u64| fleet.peers.lock().unwrap().get_mut("jp").unwrap().version_at = Some(at(s));
        made(40);
        assert!(in_sync("jp", "v2", 40));
        assert!(in_sync("jp", "v3", 50) && in_sync("jp", "v4", 70), "its word was made when it ran what this node did");
        made(65);
        assert!(in_sync("jp", "v4", 75), "15 s behind this node when it said so");
        made(85);
        assert!(!in_sync("jp", "v4", 90), "35 s behind");
        // a version not known here: SYNC_LAG to be matched, counted in its words
        fleet.peers.lock().unwrap().get_mut("jp").unwrap().version = "x".into();
        made(100);
        assert!(in_sync("jp", "v4", 200));
        made(125);
        assert!(in_sync("jp", "v4", 200));
        made(131);
        assert!(!in_sync("jp", "v4", 200), "a configuration that stays apart is out of sync");
        // never in touch, nothing known of what it runs
        fleet.set_role("kix", "accelerate");
        assert!(!in_sync("kix", "v4", 200));
    }

    #[test]
    fn tracks_replicas_and_ignores_resent_reports() {
        let fleet = Fleet::default();
        assert!(fleet.lagging("v2").is_empty());
        fleet.seen("eu", "v1", "0.1.0");
        fleet.seen("us", "v2", "0.1.0");
        assert_eq!(fleet.lagging("v2"), ["eu"]);
        fleet.seen("eu", "v2", "0.1.0");
        assert!(fleet.lagging("v2").is_empty());

        assert!(fleet.fresh_report("eu", "boot-a", 0));
        assert!(!fleet.fresh_report("eu", "boot-a", 0), "the same report again carries no new data");
        assert!(fleet.fresh_report("eu", "boot-a", 1));
        assert!(fleet.fresh_report("eu", "boot-c", 0), "a restarted replica starts over");
        assert_eq!(fleet.mark_report("us", "boot-a", 0, 100), Some(true), "reports are tracked per replica");
        // by another way and out of order, each still counts once
        assert_eq!((fleet.mark_report("us", "boot-a", 3, 100), fleet.mark_report("us", "boot-a", 1, 100)), (Some(true), Some(false)));
        assert_eq!((fleet.mark_report("us", "boot-a", 1, 100), fleet.mark_report("us", "boot-a", 3, 100)), (None, None));
        assert_eq!((fleet.mark_report("us", "boot-a", 4, 100), fleet.mark_report("us", "boot-a", 2, 100)), (Some(true), Some(false)));
        // far ahead: what lies more than 64 back counts as taken
        assert_eq!(fleet.mark_report("us", "boot-a", 200, 100), Some(true));
        assert_eq!((fleet.mark_report("us", "boot-a", 100, 100), fleet.mark_report("us", "boot-a", 136, 100)), (None, Some(false)));
        // the node started again: a late report of the run before is not its latest
        assert_eq!((fleet.mark_report("us", "boot-b", 0, 200), fleet.mark_report("us", "boot-a", 201, 100)), (Some(true), Some(false)));
        // the marks outlive the process
        let again = Fleet::default();
        again.restore_report_marks(fleet.report_marks());
        assert_eq!((again.mark_report("us", "boot-a", 201, 100), again.mark_report("us", "boot-b", 0, 200), again.mark_report("us", "boot-b", 1, 200)), (None, None, Some(true)));
        let status = fleet.status("eu", "v2").unwrap();
        assert_eq!((status["in_sync"].as_bool(), status["online"].as_bool()), (Some(true), Some(true)));
        assert!(fleet.status("au", "v2").is_none());
        assert_eq!(fleet.all("v3")["us"]["in_sync"], true, "a moment behind this node");
        assert!(!fleet.views("v3", "", "").iter().any(|p| p.in_sync), "views stay exact");

        // what the replicas run: a report without that does not blank it
        assert!(fleet.views("v2", "s1", "new").iter().all(|p| p.online && p.exe.is_empty() && !p.rejected));
        fleet.runs("eu", PeerExe { sha256: "old".into(), trusted: true, submission: "s0".into(), rejected: vec!["new".into()] });
        fleet.seen("eu", "v2", "0.1.0");
        let views = fleet.views("v2", "s1", "new");
        assert_eq!(views.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["eu", "us"]);
        assert!(views[0].exe == "old" && views[0].trusted && views[0].in_sync);
        assert!(!views[0].rejected, "it failed there before this submission");
        fleet.runs("eu", PeerExe { sha256: "old".into(), trusted: true, submission: "s1".into(), rejected: vec!["new".into()] });
        assert!(fleet.views("v2", "s1", "new")[0].rejected && !fleet.views("v2", "s1", "newer")[0].rejected);
        assert!(!fleet.views("v3", "s1", "new")[0].in_sync);
        assert_eq!(fleet.status("eu", "v2").unwrap()["exe"], "old");

        // what a replica says about itself, and what it is told to do: once each
        fleet.set_status("eu", json!({ "uptime_seconds": 5 }));
        fleet.seen("eu", "v2", "0.1.0");
        assert_eq!(fleet.status("eu", "v2").unwrap()["status"]["uptime_seconds"], 5);
        (fleet.command("eu", "restart"), fleet.command("eu", "purge_cache"), fleet.command("eu", "restart"));
        assert_eq!((fleet.take_commands("eu"), fleet.take_commands("eu"), fleet.take_commands("us")), (vec!["restart".to_string(), "purge_cache".to_string()], vec![], vec![]));

        // traffic allowances: the replicas' word, and the primary's own state
        assert!(fleet.limited(("au".into(), State::Ok)).is_empty());
        fleet.set_usage("eu", Usage { state: State::DnsLimited, used_bytes: 9, period_start: String::new(), offload_pct: 100, ..Default::default() });
        fleet.set_usage("us", Usage::default());
        fleet.set_usage("au", Usage { state: State::Limited, ..Default::default() });
        let limited = fleet.limited(("au".into(), State::Ok));
        assert_eq!(limited, BTreeMap::from([("eu".to_string(), State::DnsLimited)]), "a node knows its own state best");
        assert_eq!(fleet.limited(("au".into(), State::Limited)).len(), 2);
        assert_eq!(fleet.usage("eu").unwrap().used_bytes, 9);
    }

    #[test]
    fn finds_its_own_name() {
        let store = crate::store::testutil::temp_store();
        let ips: Vec<IpAddr> = vec!["203.0.113.2".parse().unwrap(), "2001:db8::2".parse().unwrap()];
        assert_eq!(self_name(&store, &ips, None), "local");
        store.save_node(None, json!({ "name": "us", "ipv4": "203.0.113.1" })).unwrap();
        store.save_node(None, json!({ "name": "eu", "ipv6": "2001:db8::2" })).unwrap();
        assert_eq!(self_name(&store, &ips, None), "eu");
        assert_eq!(self_name(&store, &ips, Some(" Edge-7 ")), "edge-7");
        assert_eq!(self_name(&store, &[], None), "local");
    }
}
