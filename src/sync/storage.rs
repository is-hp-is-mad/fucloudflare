//! One writer for each piece of Workers storage: every KV namespace and
//! every D1 database has a primary node, and a write made anywhere else is
//! sent there (`POST /client/v4/replication/storage`) instead of being made
//! locally and gossiped. Two data centres can then never write the same
//! namespace or database at the same moment, so nothing has to be resolved
//! afterwards: a KV key has one newest value, a D1 database one history,
//! which the other nodes take in the order the primary made it (see
//! crate::workers::db).
//!
//! The node that sent a write on applies what the primary did as soon as the
//! answer comes back, so a Worker reads its own writes where it runs. Reads
//! stay local (eventually consistent, as on Cloudflare), unless a D1 session
//! asks for more (`withSession`, bookmarks).
//!
//! Where the primary is: [`Placement`], replicated with the namespace or the
//! database. Moving it raises its `term`; whoever holds the highest term is
//! the primary, and a node that finds itself behind a new term takes a copy
//! of the database instead of guessing what it missed.

use super::clock::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Where the primary of a namespace or database is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Placement {
    /// The primary's sync node id (its node name, lower case).
    pub node: String,
    /// Raised by every move: the highest term wins.
    pub term: u64,
    /// (D1) The position of the database when this term began.
    pub from_seq: u64,
    /// (D1) The other nodes take a copy of the database to join this term,
    /// instead of carrying on from `from_seq` (a forced move, or a database
    /// placed after it had been written on several nodes).
    pub resync: bool,
    pub sync: SyncMeta,
}

impl Placement {
    /// `self` replaces `other`: a higher term, or the same term written later.
    pub fn wins_over(&self, other: &Placement) -> bool {
        (self.term, self.sync.version_key()) > (other.term, other.sync.version_key())
    }

    pub fn view(&self) -> Value {
        json!({ "node": self.node, "term": self.term })
    }
}

/// Why a write could not be sent to the primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fwd {
    /// The primary answered and said no (a SQL error, a missing key...):
    /// the caller gets this message, exactly as if it had run locally.
    Refused(String),
    /// The primary could not be reached (nor any node that would pass the
    /// request on).
    Unreachable(String),
    /// The node reached runs a build without primaries (an upgrade under
    /// way): the write is made the old way, locally.
    Unsupported,
}

impl std::fmt::Display for Fwd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fwd::Refused(e) => f.write_str(e),
            Fwd::Unreachable(e) => write!(f, "the primary could not be reached: {e}"),
            Fwd::Unsupported => f.write_str("the primary runs an older build"),
        }
    }
}

/// How the stores reach the other nodes. Called from blocking threads.
pub trait Forward: Send + Sync {
    /// This node's sync node id.
    fn me(&self) -> String;
    /// The node that makes namespaces and databases (so that two are never
    /// made with one name): the lowest-named peer online.
    fn leader(&self) -> String;
    /// Send a storage request to `node` and wait for its answer.
    fn call(&self, node: &str, req: Value) -> Result<Value, Fwd>;
    /// [`Forward::call`], given up after `limit` (a read that may not wait long).
    fn call_within(&self, node: &str, req: Value, _limit: Duration) -> Result<Value, Fwd> {
        self.call(node, req)
    }
    /// Wait until another node holds what this node just wrote (see
    /// crate::sync::Durability): `Err` only when that is required and did
    /// not happen in time (the write stays here and is pushed later).
    fn replicated(&self) -> Result<(), String> {
        Ok(())
    }
    /// How long `node` has not been heard from (`None`: never heard of, or
    /// heard from just now).
    fn silent_for(&self, _node: &str) -> Option<Duration> {
        None
    }
    /// Whether this node sees most of the fleet, so that what it decides
    /// about a node it no longer hears is not the view of a cut-off node.
    fn quorum(&self) -> bool {
        false
    }
    /// The other nodes heard from lately.
    fn online(&self) -> Vec<String> {
        Vec::new()
    }
    /// How long this node has been running.
    fn uptime(&self) -> Duration {
        Duration::ZERO
    }
    /// After how long without a word a primary is replaced (zero: never).
    fn failover_after(&self) -> Duration {
        Duration::ZERO
    }
}

/// Send on a request this node received for a primary that is another
/// node (its sender knew an older placement, or reached this node first):
/// at most two nodes pass a request on.
pub fn pass_on(fwd: &dyn Forward, node: &str, req: &Value) -> Result<Value, Fwd> {
    let hops = req["hops"].as_u64().unwrap_or(0);
    if hops >= 2 || node.is_empty() || node == fwd.me() {
        return Err(Fwd::Unreachable(format!("the request went from node to node (the primary is {node})")));
    }
    let mut req = req.clone();
    req["hops"] = json!(hops + 1);
    fwd.call(node, req)
}

/// Run `fut` to its end from synchronous code inside the runtime (a
/// `spawn_blocking` thread, or an async thread of the multi-threaded runtime).
pub fn block_on<F: std::future::Future>(fut: F) -> Option<F::Output> {
    let handle = tokio::runtime::Handle::try_current().ok()?;
    Some(match handle.runtime_flavor() {
        tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(|| handle.block_on(fut)),
        _ => handle.block_on(fut),
    })
}

/// The answer a node gives to a storage request: `{"ok": result}` or
/// `{"err": message, "kind": "refused" | "unreachable"}` (always status 200,
/// so that a 404 tells an older build apart).
pub fn answer(res: Result<Value, Fwd>) -> Value {
    match res {
        Ok(v) => json!({ "ok": v }),
        Err(Fwd::Refused(e)) => json!({ "err": e, "kind": "refused" }),
        Err(Fwd::Unreachable(e)) => json!({ "err": e, "kind": "unreachable" }),
        Err(Fwd::Unsupported) => json!({ "err": "an older build", "kind": "unreachable" }),
    }
}

/// Read such an answer back.
pub fn read_answer(v: &Value) -> Result<Value, Fwd> {
    if let Some(e) = v.get("err") {
        let msg = e.as_str().unwrap_or("error").to_string();
        return Err(if v["kind"] == "refused" { Fwd::Refused(msg) } else { Fwd::Unreachable(msg) });
    }
    Ok(v.get("ok").cloned().unwrap_or(Value::Null))
}

/// Serve a storage request on this node (`POST /replication/storage`).
pub fn serve(kv: &crate::workers::kv::KvStore, d1: &crate::workers::db::D1Store, req: &Value) -> Value {
    let res = match req["store"].as_str() {
        Some("kv") => kv.serve(req),
        Some("d1") => d1.serve(req),
        _ => Err(Fwd::Refused("unknown store".into())),
    };
    answer(res)
}

/// The other nodes, over HTTPS with the fleet token, or with this node's
/// accelerate credential (crate::fleetkey), which a peer lets send on only
/// its Workers' writes and take copies (see `replication_storage` in
/// crate::api).
pub struct NetForward {
    pub sync: Arc<super::PeerSync>,
    me: String,
    started: std::time::Instant,
    /// Seconds without a word after which a primary is replaced (0: never).
    failover_secs: std::sync::atomic::AtomicU64,
}

const CALL_LIMIT: Duration = Duration::from_secs(60);

impl NetForward {
    pub fn new(sync: Arc<super::PeerSync>, me: String) -> Arc<Self> {
        Arc::new(NetForward { sync, me, started: std::time::Instant::now(), failover_secs: std::sync::atomic::AtomicU64::new(0) })
    }

    /// Replace a KV or D1 primary unheard of for `after` (zero: never).
    pub fn set_failover_after(&self, after: Duration) {
        self.failover_secs.store(after.as_secs(), std::sync::atomic::Ordering::Relaxed);
    }

    /// `node` itself, at one of its addresses, spoken to as the peers named
    /// by address are (under the panel's name, answering sync itself).
    fn direct_targets(&self, node: &str) -> Vec<crate::edge::upstream::Target> {
        let Some(template) = self.sync.peers.iter().find(|t| t.host.parse::<IpAddr>().is_ok()) else {
            return Vec::new();
        };
        let snap = self.sync.store.snapshot();
        let Some(n) = snap.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(node)) else {
            return Vec::new();
        };
        [n.ipv4.map(IpAddr::V4), n.ipv6.map(IpAddr::V6)]
            .into_iter()
            .flatten()
            .map(|ip| {
                let mut t = template.clone();
                (t.host, t.alternates) = (ip.to_string(), Vec::new());
                t
            })
            .collect()
    }

    async fn post(&self, target: &crate::edge::upstream::Target, body: &[u8]) -> Result<Value, Fwd> {
        use http_body_util::BodyExt;
        let token = &self.sync.token;
        let mut req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri("/client/v4/replication/storage")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-fucf-node-role", self.sync.role.as_str());
        if target.host.parse::<IpAddr>().is_ok() {
            req = req.header(crate::edge::SYNC_DIRECT, crate::fleetkey::direct_seal(token));
        }
        let req = req.body(crate::edge::full(body.to_vec())).map_err(|e| Fwd::Unreachable(e.to_string()))?;
        let exchange = async {
            let resp = self.sync.edge.upstream.send(target, req).await.map_err(|e| Fwd::Unreachable(format!("{e:?}")))?;
            let status = resp.status();
            let bytes = resp.into_body().collect().await.map_err(|e| Fwd::Unreachable(e.to_string()))?.to_bytes();
            if status == hyper::StatusCode::NOT_FOUND {
                return Err(Fwd::Unsupported);
            }
            if !status.is_success() {
                return Err(Fwd::Unreachable(format!("{} answered {status}", target.host)));
            }
            let v: Value = serde_json::from_slice(&bytes).map_err(|e| Fwd::Unreachable(e.to_string()))?;
            read_answer(&v["result"])
        };
        tokio::time::timeout(CALL_LIMIT, exchange).await.unwrap_or_else(|_| Err(Fwd::Unreachable(format!("{} timed out", target.host))))
    }

    async fn call_async(&self, node: &str, mut req: Value) -> Result<Value, Fwd> {
        let direct = self.direct_targets(node);
        // (not "to": a KV copy names its target namespace so)
        req["for_node"] = json!(node);
        let mut failures = Vec::new();
        let body = serde_json::to_vec(&req).map_err(|e| Fwd::Refused(e.to_string()))?;
        if !direct.is_empty() {
            for t in &direct {
                match self.post(t, &body).await {
                    Err(Fwd::Unreachable(e)) => failures.push(e),
                    other => return other,
                }
            }
        }
        // through any peer, which sends it on to the primary
        for t in self.sync.peers.iter().filter(|t| !direct.iter().any(|d| d.host == t.host)) {
            match self.post(t, &body).await {
                Err(Fwd::Unreachable(e)) => failures.push(e),
                other => return other,
            }
        }
        Err(Fwd::Unreachable(if failures.is_empty() { format!("no way to reach {node}") } else { failures.join("; ") }))
    }
}

impl Forward for NetForward {
    fn me(&self) -> String {
        self.me.clone()
    }

    fn leader(&self) -> String {
        if self.sync.role.is_accelerate() {
            // an accelerate node makes nothing: the lowest-named peer online does
            return self.sync.fleet.online_peers().into_iter().next().unwrap_or_default().to_ascii_lowercase();
        }
        let online: Vec<String> = self.sync.fleet.online_peers().iter().map(|n| n.to_ascii_lowercase()).collect();
        super::acme_lease::preferred_leader(&self.me, &online)
    }

    fn call(&self, node: &str, req: Value) -> Result<Value, Fwd> {
        if node.is_empty() {
            return Err(Fwd::Unreachable("no primary known".into()));
        }
        block_on(self.call_async(node, req)).unwrap_or_else(|| Err(Fwd::Unreachable("not inside the runtime".into())))
    }

    fn call_within(&self, node: &str, req: Value, limit: Duration) -> Result<Value, Fwd> {
        if node.is_empty() {
            return Err(Fwd::Unreachable("no primary known".into()));
        }
        let within = async { tokio::time::timeout(limit, self.call_async(node, req)).await.unwrap_or_else(|_| Err(Fwd::Unreachable(format!("{node} did not answer in {limit:?}")))) };
        block_on(within).unwrap_or_else(|| Err(Fwd::Unreachable("not inside the runtime".into())))
    }

    fn replicated(&self) -> Result<(), String> {
        if !self.sync.waits_for_copies() {
            return Ok(());
        }
        match block_on(self.sync.replicated()) {
            Some(Err(n)) if self.sync.durability().strict => Err(format!("held by {n} other node(s) only")),
            _ => Ok(()),
        }
    }

    fn silent_for(&self, node: &str) -> Option<Duration> {
        if node.eq_ignore_ascii_case(&self.me) {
            return None;
        }
        // a node not heard of since this one started is silent since then
        Some(self.sync.fleet.silence(node).unwrap_or(Duration::MAX).min(self.started.elapsed()))
    }

    fn quorum(&self) -> bool {
        // the full nodes of the fleet: those configured (and enabled), and
        // any other heard of since starting, without the accelerate nodes
        // (so a fleet of two never fails over: neither can tell whether the
        // other is gone or only cut off)
        let accelerate = self.sync.fleet.accelerate_nodes();
        let snap = self.sync.store.snapshot();
        let mut members: Vec<String> = snap.nodes.iter().filter(|n| n.enabled).map(|n| n.name.to_ascii_lowercase()).collect();
        let online: Vec<String> = self.sync.fleet.online_peers().iter().map(|n| n.to_ascii_lowercase()).collect();
        members.extend(online.iter().cloned());
        members.extend(self.sync.fleet.known_peers());
        members.push(self.me.clone());
        members.retain(|n| !accelerate.contains(n));
        members.sort();
        members.dedup();
        let reached = members.iter().filter(|n| **n == self.me || online.contains(n)).count();
        reached * 2 > members.len()
    }

    fn online(&self) -> Vec<String> {
        self.sync.fleet.online_peers().iter().map(|n| n.to_ascii_lowercase()).collect()
    }

    fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    fn failover_after(&self) -> Duration {
        Duration::from_secs(self.failover_secs.load(std::sync::atomic::Ordering::Relaxed))
    }
}

/// Every few seconds, on peers: the leader gives a primary to what has none
/// (namespaces and databases made before primaries, by older builds); and
/// every node takes a copy of the D1 databases it fell behind on.
pub fn spawn(kv: Arc<crate::workers::kv::KvStore>, d1: Arc<crate::workers::db::D1Store>, fwd: Arc<dyn Forward>, place: bool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ticks: u64 = 0;
        loop {
            tick.tick().await;
            ticks += 1;
            let (kv, d1, fwd) = (kv.clone(), d1.clone(), fwd.clone());
            let _ = tokio::task::spawn_blocking(move || {
                let me = fwd.me();
                // wait a little after starting, so that the fleet is known
                if place && ticks > 6 && !me.is_empty() && fwd.leader() == me {
                    for id in kv.unplaced() {
                        kv.place(&id, &me);
                    }
                    for id in d1.unplaced() {
                        d1.place(&id, &me);
                    }
                    fail_over(&kv, &d1, &*fwd);
                }
                for (db, primary) in d1.wanted_snapshots() {
                    match fwd.call(&primary, json!({ "store": "d1", "op": "snapshot", "db_id": db })) {
                        Ok(v) => {
                            if let Err(e) = d1.install_snapshot(&db, &v) {
                                tracing::warn!(db = %db, "D1 copy from the primary {primary} not taken: {e}");
                            }
                        }
                        Err(e) => tracing::warn!(db = %db, "D1 copy from the primary {primary}: {e}"),
                    }
                }
            })
            .await;
        }
    });
}

/// On the leader: give the namespaces and databases whose primary has not
/// been heard of for `failover_after` another primary, so that a node gone
/// for good does not leave them unwritable. Only while this node sees most
/// of the fleet (a node cut off from the rest does not take over from them)
/// and has itself been running that long (it knows who is silent). A KV
/// namespace moves to this node, which already holds what the others gossip;
/// a D1 database to the copy furthest along (crate::workers::db's
/// `fail_over`). A write was answered only once another node held it
/// (crate::sync::Durability), so nothing answered is lost by the move.
pub fn fail_over(kv: &crate::workers::kv::KvStore, d1: &crate::workers::db::D1Store, fwd: &dyn Forward) {
    let window = fwd.failover_after();
    if window.is_zero() || fwd.uptime() < window || !fwd.quorum() {
        return;
    }
    let me = fwd.me();
    let gone = |node: &str| !node.is_empty() && node != me && fwd.silent_for(node).is_some_and(|s| s >= window);
    for (ns, node) in kv.primaries() {
        if gone(&node) {
            match kv.set_primary(&ns, &me) {
                Ok(p) => tracing::warn!(ns = %ns, "KV: the primary {node} has been silent for {} min; this node took over (term {})", window.as_secs() / 60, p.term),
                Err(e) => tracing::warn!(ns = %ns, "KV: taking over from the silent primary {node}: {e}"),
            }
        }
    }
    for (db, node) in d1.primaries() {
        if gone(&node) {
            match d1.fail_over(&db, &node) {
                Ok(p) => tracing::warn!(db = %db, "D1: the primary {node} has been silent for {} min; {} took over (term {})", window.as_secs() / 60, p.node, p.term),
                Err(e) => tracing::warn!(db = %db, "D1: taking over from the silent primary {node}: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_higher_term_wins_then_the_later_write() {
        let at = |ms, node: &str| SyncMeta { updated_ms: ms, node: node.into(), ..Default::default() };
        let a = Placement { node: "a".into(), term: 2, sync: at(10, "a"), ..Default::default() };
        let b = Placement { node: "b".into(), term: 1, sync: at(99, "b"), ..Default::default() };
        assert!(a.wins_over(&b), "a later write of an older term loses");
        let c = Placement { node: "c".into(), term: 2, sync: at(11, "c"), ..Default::default() };
        assert!(c.wins_over(&a));
    }

    #[test]
    fn answers_tell_a_refusal_from_a_failure() {
        assert_eq!(read_answer(&answer(Ok(json!(1)))), Ok(json!(1)));
        assert_eq!(read_answer(&answer(Err(Fwd::Refused("no".into())))), Err(Fwd::Refused("no".into())));
        assert!(matches!(read_answer(&answer(Err(Fwd::Unreachable("x".into())))), Err(Fwd::Unreachable(_))));
    }
}
