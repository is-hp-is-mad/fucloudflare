//! The edge's side of tunnels (see crate::tunnel): the connections tunnel
//! clients open to this node, visitor requests sent down them, and what the
//! nodes of a fleet tell each other so that any node can reach a tunnel.
//!
//! - `GET /cdn-cgi/tunnel/connect` with a valid token and the headers of a
//!   WebSocket upgrade is answered `101`; the connection then carries HTTP/2
//!   with this node as the client. Anything else on that path (no token, a
//!   wrong or rotated one, too many failures from the address, plain HTTP,
//!   HTTP/2) goes on as any request for an unknown `/cdn-cgi/` path would:
//!   probes learn nothing. At most [`MAX_PER_NODE`] connections per tunnel.
//! - A node with no connection for a tunnel passes the request on to a node
//!   that has one (a *relay*): over HTTPS to that node's address, under the
//!   visitor's host name, with [`RELAY2_HEADER`] signed with a key derived
//!   from the fleet's edge secret (crate::fleetkey, which every node holds).
//!   The TLS of a relay is pinned to the fleet's relay identity
//!   (crate::edge::tls::relay_identity), which only nodes of the fleet
//!   have: nobody on the path between two nodes reads or changes a relayed
//!   request, its body included, or plays it again. The node there sends it
//!   straight down its connection. A relay header that does not verify is
//!   removed and the request goes on as a visitor's.
//! - Nodes not upgraded yet know only [`RELAY_HEADER`], signed with a key of
//!   the fleet's token, over TLS that checks nothing. Until the fleet's
//!   relays are made strict (`PUT /fleet/security {"strict_relays": true}`),
//!   a node that holds the token signs both ways and falls back to that TLS
//!   for a node that does not answer with the relay identity, and takes the
//!   token's header; once strict, it does neither.
//! - Which node holds which tunnels: every node holding a connection tells
//!   the others every [`PRESENCE_EVERY`] (and at once when that changes)
//!   with a signed `POST /cdn-cgi/tunnel/presence` to their addresses; what
//!   is not repeated within [`PRESENCE_TTL`] is forgotten. Nothing of this
//!   is written to the configuration.
//! - Fallback (a record's `origin.tunnel_mode: "fallback"`): after the
//!   origin failed, the record's requests go to the tunnel for [`BREAKER`]
//!   on this node, then the origin is tried again.

pub use crate::tunnel::{CONNECT_PATH, PROBE_PATH, RELEASE_PATH};

use super::{full, streaming, strip_hop_by_hop, Body, Edge, EdgeError, Reason};
use crate::tunnel::{self, Tunnel};
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// At most this many connections per tunnel on one node.
pub const MAX_PER_NODE: usize = 4;
/// How often a node holding connections tells the others.
pub const PRESENCE_EVERY: Duration = Duration::from_secs(5);
/// What another node said is forgotten after this long without a repeat.
pub const PRESENCE_TTL: Duration = Duration::from_secs(15);
/// Most a presence message should hold: what the nodes of earlier versions
/// take. One that is larger is not taken at all, and then none of the
/// node's tunnels is known to the others (see [`trim_statuses`]).
const PRESENCE_MOST: usize = 1 << 20;
/// After the origin failed, a fallback record's requests go to the tunnel for this long.
pub const BREAKER: Duration = Duration::from_secs(30);
/// A fallback record's request body up to this size is read before it goes
/// to the origin, so that it can go through the tunnel when the origin
/// fails; a larger one goes on as it comes, and cannot.
pub const FALLBACK_BODY: usize = 1 << 20;
/// Failed connect attempts from one address within [`FAIL_WINDOW`] before
/// that address is refused whatever it sends.
/// How long a full node that a hand-over did not reach is passed over (the
/// health probes find a node down after some 20-30 s).
const UNREACHED_FOR: Duration = Duration::from_secs(60);
const MAX_FAILS: u32 = 20;
const FAIL_WINDOW: Duration = Duration::from_secs(600);
/// Addresses whose failures are counted at most.
const MAX_FAILING: usize = 10_000;
/// How long a signed relay or presence message is good for.
pub(super) const SIGNED_FOR: i64 = 60;
/// How long the answer of a client may take to start (as for origins).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(100);
/// On a request one node passes to another: `<tunnel id>.<unix>.<signature>`
/// (with the token's key: what nodes before the edge secret know).
pub const RELAY_HEADER: &str = "fucf-tunnel-relay";
/// The same, with the edge secret's key (only over pinned TLS).
pub const RELAY2_HEADER: &str = "fucf-tunnel-relay2";
/// On a presence message: `<unix>.<signature>` (the token's key).
const PRESENCE_HEADER: &str = "fucf-tunnel-presence";
/// The same, with the edge secret's key.
const PRESENCE2_HEADER: &str = "fucf-tunnel-presence2";
/// On the answer of a relayed request whose node had no connection after all.
const OFFLINE_HEADER: &str = "fucf-tunnel-offline";
/// On a request another node sends on for a `NODE` record (an origin inside
/// the fleet, see crate::store::NODE): the address, port and scheme of the
/// origin on the node it goes to, signed like a tunnel relay.
pub const NODE_RELAY_HEADER: &str = "fucf-node-relay";
/// The same, signed with the edge secret's key.
pub const NODE_RELAY2_HEADER: &str = "fucf-node-relay2";
/// A visitor's request an accelerate node hands to a full node, which serves
/// it as if the visitor had come to it: `<unix secs> <visitor address>
/// <1 over HTTPS, else 0> <signature>`, signed with the edge secret's key
/// over those, the method, the host and the path with the query (see
/// crate::withheld: what needs a secret that node was not sent).
pub const EDGE_RELAY2_HEADER: &str = "fucf-edge-relay2";
/// The path of the presence messages.
pub const PRESENCE_PATH: &str = "/cdn-cgi/tunnel/presence";

/// What a visitor sees when no node holds a connection for the tunnel.
pub const TUNNEL_OFFLINE: Reason = Reason { zh: "隧道当前没有在线的连接（客户端未运行或连不上边缘）", en: "the tunnel has no connection (its client is not running or cannot reach the edge)" };

/// Set on answers that came through a tunnel: `tunnel` (the record's way)
/// or `tunnel_fallback` (after the origin failed), for the request log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViaTunnel(pub &'static str);

/// One connection of a tunnel client to this node.
pub struct Conn {
    pub id: u64,
    sender: hyper::client::conn::http2::SendRequest<Body>,
    /// The digest of the secret it connected with: a rotation ends it.
    secret_sha256: String,
    pub info: ConnInfo,
    /// What the client said of itself last (see [`ConnInfo::client_status`]).
    status: Mutex<Option<serde_json::Value>>,
    /// Ends the connection (see [`Tunnels::close`]).
    stop: tokio::sync::Notify,
}

impl Conn {
    /// The connection as the API and the other nodes see it, with what its client said last.
    fn info(&self) -> ConnInfo {
        let mut info = self.info.clone();
        info.client_status = self.status.lock().unwrap().clone();
        info
    }
}

/// A connection as the API and the other nodes see it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnInfo {
    pub id: String,
    /// The node it is connected to.
    pub node: String,
    pub opened_at: String,
    pub client_version: String,
    /// The client's address (the tunnel owner's own network).
    pub origin_ip: String,
    /// The digest of the binary the client runs (clients before it tell none).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_exe: String,
    /// How the client is, as it last told (crate::tunnel::client::status_json):
    /// its updates, the nodes it measures and which it holds. Clients
    /// before it tell nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_status: Option<serde_json::Value>,
}

/// How long a node keeps (and keeps telling) what became of the connect
/// attempts of a tunnel's client, for the panel to say why it is offline.
pub const ATTEMPTS_KEPT: Duration = Duration::from_secs(24 * 3600);

/// One connect attempt of a tunnel's client at a node, as far as the node
/// could tell which tunnel it was for (its token named one that exists).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    /// The node it reached.
    pub node: String,
    pub at: String,
    pub client_ip: String,
    #[serde(default)]
    pub client_version: String,
    /// Connected (the connection is or was held).
    pub ok: bool,
    /// What happened, as a short code (see [`AttemptKind`]).
    pub kind: String,
    /// What happened, for people (Chinese, as the panel is).
    pub detail: String,
}

/// What became of a connect attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptKind {
    Connected,
    /// The connection was held and has ended.
    Disconnected,
    WrongSecret,
    /// Too many failures from the client's address (see `MAX_FAILS`).
    Barred,
    /// It did not reach this node over TLS (a front ended TLS and passed it on in plain HTTP).
    NotTls,
    /// Not an HTTP/1.1 WebSocket-shaped upgrade (a proxy on the way changed it).
    NotUpgrade,
    TooMany,
    NoHttp2,
    ConfigRefused,
}

impl AttemptKind {
    pub fn code(self) -> &'static str {
        match self {
            AttemptKind::Connected => "connected",
            AttemptKind::Disconnected => "disconnected",
            AttemptKind::WrongSecret => "wrong_secret",
            AttemptKind::Barred => "barred",
            AttemptKind::NotTls => "not_tls",
            AttemptKind::NotUpgrade => "not_upgrade",
            AttemptKind::TooMany => "too_many",
            AttemptKind::NoHttp2 => "no_http2",
            AttemptKind::ConfigRefused => "config_refused",
        }
    }

    fn ok(self) -> bool {
        self == AttemptKind::Connected
    }

    /// For people, with what to do about it.
    pub fn explain(self) -> String {
        match self {
            AttemptKind::Connected => "已连接".into(),
            AttemptKind::Disconnected => "连接已断开（客户端退出、网络中断，或心跳 20 秒没有回应）".into(),
            AttemptKind::WrongSecret => "令牌里的密钥不对：令牌被轮换过，或复制时缺了字符。用面板上最新的令牌".into(),
            AttemptKind::Barred => format!("这个地址 {} 分钟内失败了 {MAX_FAILS} 次以上，暂时一律拒绝；换对令牌后等 10 分钟再连", FAIL_WINDOW.as_secs() / 60),
            AttemptKind::NotTls => "请求不是经 TLS 到达 fucf 的：前面的 Caddy/nginx 终结了 TLS 再用明文转给 fucf。让前置按 SNI 原样转发 TCP，或客户端用 --edge 直连 fucf".into(),
            AttemptKind::NotUpgrade => "收到的不是 HTTP/1.1 的 WebSocket 升级请求：中间有代理改了请求（去掉了 Upgrade 头或换成了 HTTP/2）".into(),
            AttemptKind::TooMany => format!("这个节点已经有 {MAX_PER_NODE} 条这个隧道的连接"),
            AttemptKind::NoHttp2 => "升级成功后客户端没有开始 HTTP/2（客户端版本太旧，或中间有东西截断了连接）".into(),
            AttemptKind::ConfigRefused => "客户端不接受下发的路由规则（客户端版本太旧？）".into(),
        }
    }
}

/// A node's last connect attempt of a tunnel and its last failed one.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeAttempts {
    pub last: Option<Attempt>,
    pub last_failure: Option<Attempt>,
}

struct Presence {
    at: Instant,
    tunnels: HashMap<String, Vec<ConnInfo>>,
    /// What became of the connect attempts at that node, per tunnel.
    attempts: HashMap<String, NodeAttempts>,
}

/// What `/cdn-cgi/tunnel/presence` carries.
#[derive(Serialize, Deserialize)]
struct PresenceMsg {
    node: String,
    tunnels: HashMap<String, Vec<ConnInfo>>,
    /// Nodes before this was known send none.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    attempts: HashMap<String, NodeAttempts>,
}

/// The port other nodes take HTTPS on, for relays and presence: `explicit`
/// (`--fleet-https-port`) if given; else 443 when this node's own HTTPS
/// listener is on a loopback address (it sits behind a front, HAProxy or
/// the like, that holds the public 443: so do the others); else the port
/// of this node's listener (as before), 443 when it names none.
pub fn fleet_https_port(https_listen: &str, explicit: Option<u16>) -> u16 {
    if let Some(p) = explicit.filter(|p| *p != 0) {
        return p;
    }
    match https_listen.trim().parse::<SocketAddr>() {
        Ok(addr) if addr.ip().is_loopback() => 443,
        Ok(addr) => addr.port(),
        Err(_) => https_listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(443),
    }
}

/// This node's tunnel connections and what it knows of the others'.
#[derive(Default)]
pub struct Tunnels {
    conns: Mutex<HashMap<String, Vec<Arc<Conn>>>>,
    next: AtomicU64,
    turn: AtomicUsize,
    failures: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    remote: Mutex<HashMap<String, Presence>>,
    /// Per `zone id|host`: until when the tunnel is preferred.
    breaker: Mutex<HashMap<String, Instant>>,
    /// Per tunnel: requests sent through it from here, and how many of them after the origin failed.
    counts: Mutex<HashMap<String, (u64, u64)>>,
    /// Signs relays and presence messages as nodes before the edge secret
    /// do (derived from the fleet's token; not on a node with a credential).
    key: OnceLock<ring::hmac::Key>,
    /// Signs them with the edge secret (crate::fleetkey), and the key of the
    /// secret before or after it that is also taken while it is renewed.
    key2: RwLock<(Option<Arc<ring::hmac::Key>>, Option<Arc<ring::hmac::Key>>)>,
    /// The HTTPS port of the other nodes (this node's own).
    port: AtomicU16,
    /// Which nodes pass their health checks (the DNS's view).
    pub(super) health: OnceLock<Arc<crate::geo::Health>>,
    /// Wakes the presence loop when this node's connections change.
    changed: tokio::sync::Notify,
    /// Per tunnel: connections accepted and not held yet (upgrading, starting
    /// HTTP/2), so that [`MAX_PER_NODE`] holds however many arrive at once.
    pending: Mutex<HashMap<String, usize>>,
    /// Per tunnel: what became of the connect attempts its client made here
    /// (the last and the last failed one), and when the last was.
    attempts: Mutex<HashMap<String, (Instant, NodeAttempts)>>,
    /// Per node whose presence does not reach it: since when, and when this
    /// node last warned of it (see [`PresenceFailing`]).
    presence_warned: Mutex<HashMap<String, PresenceFailing>>,
    /// Full nodes that did not take a tier fetch (crate::edge::tierfetch),
    /// and until when requests that need one are handed to them whole.
    pub(super) tier_declined: Mutex<HashMap<String, Instant>>,
    /// Full nodes a hand-over or a tier fetch lately did not reach, and when:
    /// the next request goes to the next full node, without waiting for the
    /// health probes to find the node down (see [`Edge::full_node`]).
    pub(super) unreached: Mutex<HashMap<String, Instant>>,
    /// The binary this node runs, for tunnel clients that follow the fleet
    /// (see [`OwnRelease`]); none: clients are told nothing of it.
    own_release: OnceLock<Arc<OwnRelease>>,
    /// Tests: where a node is, in place of its address and the HTTPS port.
    #[cfg(test)]
    pub addrs: Mutex<HashMap<String, SocketAddr>>,
    /// Tests: this node does not know tier fetches (as before they were).
    #[cfg(test)]
    pub tier_unknown: std::sync::atomic::AtomicBool,
}

/// Another node of the fleet, as far as what it sends is taken.
pub(super) enum Sender {
    Full,
    /// A node of less trust: by name, with the hosts it may serve.
    Accelerate(String, Vec<String>),
}

/// Who sends from `ip`; `None`: no node, or one whose credential was taken back.
pub(super) fn sender(snap: &crate::store::Snapshot, ip: IpAddr) -> Option<Sender> {
    let ip = ip.to_canonical();
    let there = |n: &&crate::items::EdgeNode| n.ipv4.map(IpAddr::V4) == Some(ip) || n.ipv6.map(IpAddr::V6) == Some(ip);
    let mut nodes = snap.nodes.iter().filter(there).filter(|n| !snap.fleet_security.is_revoked(&n.name));
    let first = nodes.next()?;
    let accelerate = |n: &crate::items::EdgeNode| n.role.eq_ignore_ascii_case("accelerate");
    Some(match accelerate(first) && nodes.all(accelerate) {
        true => Sender::Accelerate(first.name.clone(), first.accel_hosts.clone()),
        false => Sender::Full,
    })
}

impl Sender {
    /// Whether it serves this address, as it decides itself (`accelerate_allows`).
    pub(super) fn serves(&self, snap: &crate::store::Snapshot, host: &str, path: &str) -> bool {
        match self {
            Sender::Full => true,
            Sender::Accelerate(name, hosts) => crate::items::accel_host_matches(hosts, host) || super::node_rule_serves(snap, name, host, path, None),
        }
    }
}

/// The answer to a node that sent on what is not its to send.
fn not_yours(ip: IpAddr, host: &str) -> Response<Body> {
    tracing::warn!(client = %ip, host, "an accelerate node sent on a request that is not its to send: refused");
    let mut resp = Response::new(full("not for this node to ask"));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    resp
}

/// A signature, hex.
pub(super) fn sign(key: &ring::hmac::Key, parts: &[&str]) -> String {
    let tag = ring::hmac::sign(key, parts.join("\n").as_bytes());
    tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn verify(key: &ring::hmac::Key, parts: &[&str], hex: &str) -> bool {
    let Some(bytes) = (0..hex.len()).step_by(2).map(|i| hex.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<Vec<u8>>>() else { return false };
    ring::hmac::verify(key, parts.join("\n").as_bytes(), &bytes).is_ok()
}

pub(super) fn unix() -> i64 {
    chrono::Utc::now().timestamp()
}

/// What the client's `Sec-WebSocket-Key` makes the accept value (RFC 6455).
pub(crate) fn websocket_accept(key: &[u8]) -> String {
    use base64::Engine;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key);
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(ctx.finish())
}

impl Tunnels {
    /// The keys for relays and presence, from the fleet's API token: the
    /// token's own and the edge secret's.
    pub fn set_secret(&self, fleet_token: &str) {
        let seed = crate::acme::sha256(format!("fucf tunnel relay\n{fleet_token}").as_bytes());
        let _ = self.key.set(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &seed));
        self.set_edge_secret(&crate::fleetkey::edge_secret(fleet_token));
    }

    /// The key for relays and presence from the edge secret alone (an
    /// accelerate node started with its credential).
    pub fn set_edge_secret(&self, edge: &str) {
        self.use_edge_secrets(edge, None);
    }

    fn use_edge_secrets(&self, edge: &str, also: Option<&str>) {
        let key = |edge: &str| Arc::new(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &crate::fleetkey::relay_key_seed(edge)));
        *self.key2.write().unwrap() = (Some(key(edge)), also.map(key));
    }

    /// The key this node signs with, from the edge secret.
    pub(super) fn key2(&self) -> Option<Arc<ring::hmac::Key>> {
        self.key2.read().unwrap().0.clone()
    }

    /// Whether another node that holds the edge secret signed this.
    pub(super) fn signed2(&self, parts: &[&str], hex: &str) -> bool {
        let keys = self.key2.read().unwrap().clone();
        [keys.0, keys.1].into_iter().flatten().any(|key| verify(&key, parts, hex))
    }

    /// The HTTPS port the nodes listen on (this node's).
    pub fn set_port(&self, port: u16) {
        self.port.store(port, Ordering::Relaxed);
    }

    /// The DNS's view of which nodes are up: only those go to clients as other edges.
    pub fn set_health(&self, health: Arc<crate::geo::Health>) {
        let _ = self.health.set(health);
    }

    fn port(&self) -> u16 {
        match self.port.load(Ordering::Relaxed) {
            0 => 443,
            p => p,
        }
    }

    /// The connections this node holds for `tunnel`.
    pub fn local(&self, tunnel: &str) -> Vec<ConnInfo> {
        self.conns.lock().unwrap().get(tunnel).map(|c| c.iter().map(|c| c.info()).collect()).unwrap_or_default()
    }

    /// Tell tunnel clients what this node runs (see [`OwnRelease`]).
    pub fn set_own_release(&self, own: Arc<OwnRelease>) {
        let _ = self.own_release.set(own);
    }

    /// Every connection known for `tunnel`: this node's and, as they last
    /// told, the other nodes'.
    pub fn connections(&self, tunnel: &str) -> Vec<ConnInfo> {
        let mut all = self.local(tunnel);
        let remote = self.remote.lock().unwrap();
        for p in remote.values().filter(|p| p.at.elapsed() < PRESENCE_TTL) {
            all.extend(p.tunnels.get(tunnel).into_iter().flatten().cloned());
        }
        all
    }

    /// Requests sent through `tunnel` from this node since it started, and how many of them fell back.
    pub fn counts(&self, tunnel: &str) -> (u64, u64) {
        self.counts.lock().unwrap().get(tunnel).copied().unwrap_or_default()
    }

    fn count(&self, tunnel: &str, fallback: bool) {
        let mut counts = self.counts.lock().unwrap();
        let c = counts.entry(tunnel.to_string()).or_default();
        c.0 += 1;
        c.1 += u64::from(fallback);
    }

    /// The other nodes that said they hold `tunnel`, freshest first.
    fn holders(&self, tunnel: &str, me: &str, snap: &crate::store::Snapshot) -> Vec<String> {
        let remote = self.remote.lock().unwrap();
        let mut found: Vec<(&String, Instant)> = remote
            .iter()
            .filter(|(node, p)| !node.eq_ignore_ascii_case(me) && p.at.elapsed() < PRESENCE_TTL && p.tunnels.get(tunnel).is_some_and(|c| !c.is_empty()))
            .map(|(node, p)| (node, p.at))
            .collect();
        // (an accelerate node's word is taken where no full node says so too)
        let lesser = |name: &str| snap.nodes.iter().any(|n| n.name.eq_ignore_ascii_case(name) && n.role.eq_ignore_ascii_case("accelerate"));
        found.sort_by_key(|(name, at)| (lesser(name), std::cmp::Reverse(*at)));
        found.into_iter().map(|(n, _)| n.clone()).collect()
    }

    /// Prefer the tunnel for this `zone id|host` from now on, for [`BREAKER`].
    pub fn trip(&self, key: &str) {
        let mut b = self.breaker.lock().unwrap();
        if b.len() > 10_000 {
            b.retain(|_, until| *until > Instant::now());
        }
        b.insert(key.to_string(), Instant::now() + BREAKER);
    }

    /// Tests: the breaker's time is over.
    #[cfg(test)]
    pub fn untrip(&self, key: &str) {
        self.breaker.lock().unwrap().remove(key);
    }

    /// Is the tunnel preferred for this `zone id|host` right now?
    pub fn tripped(&self, key: &str) -> bool {
        self.breaker.lock().unwrap().get(key).is_some_and(|until| *until > Instant::now())
    }

    /// Has this address failed too often lately?
    /// (Counted by address, an IPv6 one by its /64: a client has the whole of it.)
    fn barred(&self, ip: IpAddr) -> bool {
        let ip = super::challenge::strike_key(ip);
        self.failures.lock().unwrap().get(&ip).is_some_and(|(since, n)| since.elapsed() < FAIL_WINDOW && *n >= MAX_FAILS)
    }

    fn failed(&self, ip: IpAddr) {
        let ip = super::challenge::strike_key(ip);
        let mut f = self.failures.lock().unwrap();
        if f.len() >= MAX_FAILING && !f.contains_key(&ip) {
            f.retain(|_, (since, _)| since.elapsed() < FAIL_WINDOW);
            // all of them still counting: memory stays bounded, a new address goes uncounted
            if f.len() >= MAX_FAILING {
                return;
            }
        }
        let entry = f.entry(ip).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= FAIL_WINDOW {
            *entry = (Instant::now(), 0);
        }
        entry.1 += 1;
    }

    /// Take one of the tunnel's [`MAX_PER_NODE`] places on this node for a
    /// connection about to start, if one is free.
    fn reserve(&self, tunnel: &str) -> bool {
        let held = self.conns.lock().unwrap().get(tunnel).map_or(0, Vec::len);
        let mut pending = self.pending.lock().unwrap();
        let p = pending.entry(tunnel.to_string()).or_default();
        if held + *p >= MAX_PER_NODE {
            if *p == 0 {
                pending.remove(tunnel);
            }
            return false;
        }
        *p += 1;
        true
    }

    fn release(&self, tunnel: &str) {
        let mut pending = self.pending.lock().unwrap();
        if let Some(p) = pending.get_mut(tunnel) {
            *p = p.saturating_sub(1);
            if *p == 0 {
                pending.remove(tunnel);
            }
        }
    }

    fn add(&self, tunnel: &str, conn: Arc<Conn>) {
        self.conns.lock().unwrap().entry(tunnel.to_string()).or_default().push(conn);
        self.changed.notify_one();
    }

    fn remove(&self, tunnel: &str, id: u64) {
        let mut conns = self.conns.lock().unwrap();
        if let Some(list) = conns.get_mut(tunnel) {
            list.retain(|c| c.id != id);
            if list.is_empty() {
                conns.remove(tunnel);
            }
        }
        drop(conns);
        self.changed.notify_one();
    }

    /// End this node's connections of `tunnel` (all of them, or those with another secret).
    pub fn close(&self, tunnel: &str, keep_secret: Option<&str>) {
        for c in self.conns.lock().unwrap().get(tunnel).into_iter().flatten() {
            if keep_secret != Some(c.secret_sha256.as_str()) {
                c.stop.notify_one();
            }
        }
    }

    /// Note what became of a connect attempt of `tunnel`'s client here.
    pub fn record(&self, tunnel: &str, attempt: Attempt) {
        let mut all = self.attempts.lock().unwrap();
        if all.len() > 2 * tunnel::MAX_TUNNELS {
            all.retain(|_, (at, _)| at.elapsed() < ATTEMPTS_KEPT);
        }
        let entry = all.entry(tunnel.to_string()).or_insert_with(|| (Instant::now(), NodeAttempts::default()));
        entry.0 = Instant::now();
        if !attempt.ok {
            entry.1.last_failure = Some(attempt.clone());
        }
        entry.1.last = Some(attempt);
        drop(all);
        self.changed.notify_one();
    }

    /// This node's own attempts of the last [`ATTEMPTS_KEPT`], per tunnel.
    fn own_attempts(&self) -> HashMap<String, NodeAttempts> {
        let mut all = self.attempts.lock().unwrap();
        all.retain(|_, (at, _)| at.elapsed() < ATTEMPTS_KEPT);
        all.iter().map(|(t, (_, a))| (t.clone(), a.clone())).collect()
    }

    /// What became of the connect attempts of `tunnel`'s client at every
    /// node this node knows of (its own and as the others last told), the
    /// newest first.
    pub fn attempts(&self, tunnel: &str) -> Vec<NodeAttempts> {
        let mut out: Vec<NodeAttempts> = self.own_attempts().remove(tunnel).into_iter().collect();
        let remote = self.remote.lock().unwrap();
        for p in remote.values().filter(|p| p.at.elapsed() < ATTEMPTS_KEPT) {
            out.extend(p.attempts.get(tunnel).cloned());
        }
        let when = |a: &NodeAttempts| a.last.as_ref().map(|l| l.at.clone()).unwrap_or_default();
        out.sort_by_key(|a| std::cmp::Reverse(when(a)));
        out
    }

    /// What this node holds, as presence tells it.
    fn summary(&self) -> HashMap<String, Vec<ConnInfo>> {
        self.conns.lock().unwrap().iter().map(|(t, c)| (t.clone(), c.iter().map(|c| c.info()).collect())).collect()
    }

    /// Send `req` down one of this node's connections for `tunnel`. `Err`
    /// with the request back when there is none that takes it.
    async fn send_local(&self, tunnel: &str, mut req: Request<Body>) -> Result<Response<Incoming>, (Option<Request<Body>>, String)> {
        let conns: Vec<Arc<Conn>> = self.conns.lock().unwrap().get(tunnel).cloned().unwrap_or_default();
        if conns.is_empty() {
            return Err((Some(req), "no connection on this node".into()));
        }
        let start = self.turn.fetch_add(1, Ordering::Relaxed);
        let mut last = String::new();
        for i in 0..conns.len() {
            let conn = &conns[(start + i) % conns.len()];
            let mut sender = conn.sender.clone();
            if sender.is_closed() {
                continue;
            }
            match tokio::time::timeout(ANSWER_TIMEOUT, sender.try_send_request(req)).await {
                Err(_) => return Err((None, "the tunnel client did not answer in time".into())),
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(mut e)) => match e.take_message() {
                    Some(back) => {
                        last = e.into_error().to_string();
                        req = back;
                    }
                    None => return Err((None, format!("the tunnel connection failed: {}", e.into_error()))),
                },
            }
        }
        Err((Some(req), if last.is_empty() { "every connection on this node is closing".into() } else { last }))
    }
}

/// The tunnel a request for a proxied record goes to, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub tunnel: String,
    /// Always through the tunnel (`only`), or after the origin failed (`fallback`).
    pub only: bool,
    /// Origin answers that also make a fallback record try the tunnel.
    pub statuses: Vec<u16>,
    /// The tunnel exists and has the zone's owner (a zone that changed hands
    /// keeps no route to the former owner's network).
    pub allowed: bool,
}

/// An origin failure that makes a fallback record try the tunnel: nothing
/// was answered (DNS, refused, connect or TLS timeout, TLS; and for a request
/// that may be `repeat`ed, a connection lost before the head: another one may
/// have been carried out already), see `Edge::fetch`.
pub fn falls_back(e: &super::upstream::UpstreamError, connecting: bool, repeat: bool) -> bool {
    use super::upstream::UpstreamError as U;
    match e {
        U::Down(_) | U::Tls(_) => true,
        U::Timeout => connecting,
        U::Lost(_) => repeat,
        U::Other(m) => m.to_ascii_lowercase().contains("failed to lookup address"),
    }
}

/// A place taken with [`Tunnels::reserve`], given back when the connection
/// is held or has failed to start.
struct Place {
    edge: Arc<Edge>,
    tunnel: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.edge.tunnels.release(&self.tunnel);
    }
}

impl Edge {
    /// The tunnel of a proxied record of `zone` for this request, unless an
    /// origin rule sends it to another origin (as with the record's other
    /// origin options).
    pub fn tunnel_route(&self, snap: &crate::store::Snapshot, zone: &crate::store::ZoneSnap, info: &crate::expr::ReqInfo) -> Option<Route> {
        let redirected = zone.origin_rules.iter().any(|(rule, expr)| (rule.origin_host.is_some() || rule.origin_node.is_some()) && expr.matches(info));
        if redirected {
            return None;
        }
        zone.records_for(&info.host).iter().filter(|r| r.proxied).find_map(|r| {
            let o = r.origin.as_ref()?;
            let id = o.tunnel.clone()?;
            let allowed = snap.tunnels.get(&id).is_some_and(|t| t.owner == zone.zone.owner);
            Some(Route { tunnel: id, only: o.tunnel_mode.as_deref() == Some("only"), statuses: o.tunnel_fallback_status.clone(), allowed })
        })
    }

    pub(super) fn me(&self) -> String {
        crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.get().map(String::as_str))
    }

    /// Note what became of a connect attempt of `tunnel`'s client (see [`Tunnels::record`]).
    fn note_attempt(&self, tunnel: &str, ip: IpAddr, version: &str, kind: AttemptKind, extra: &str) {
        let mut detail = kind.explain();
        if !extra.is_empty() {
            detail = format!("{detail}（{}）", extra.chars().take(200).collect::<String>());
        }
        let attempt = Attempt {
            node: self.me(),
            at: crate::store::now(),
            client_ip: ip.to_string(),
            client_version: version.to_string(),
            ok: kind.ok(),
            kind: kind.code().to_string(),
            detail,
        };
        self.tunnels.record(tunnel, attempt);
    }

    /// A full node: relays and presence signed with keys of the fleet's
    /// token and of its edge secret, over TLS pinned to the fleet's relay
    /// identity, which this node presents too.
    pub fn use_fleet_token(&self, token: &str) {
        self.tunnels.set_secret(token);
        self.use_relay_identity(&crate::fleetkey::edge_secret(token));
    }

    /// An accelerate node started with its credential: the edge secret only.
    /// Its peers do not send it the configuration's secrets (crate::withheld):
    /// what needs one, it hands to a full node.
    pub fn use_edge_secret(&self, edge: &str) {
        self.tunnels.set_edge_secret(edge);
        self.use_relay_identity(edge);
        self.secrets_elsewhere.store(true, Ordering::Relaxed);
    }

    /// Whether this node's configuration lacks its secrets (crate::withheld).
    pub fn secrets_elsewhere(&self) -> bool {
        self.secrets_elsewhere.load(Ordering::Relaxed)
    }

    /// A full node to hand requests to: an enabled node of the fleet that is
    /// not an accelerate node, up as this node's probes see it, has an
    /// address, and is not this node; the first by name that was not missed
    /// within [`UNREACHED_FOR`] (when all were, the first all the same).
    pub(super) fn full_node(&self) -> Option<(String, SocketAddr)> {
        let candidates = self.full_nodes();
        let unreached = {
            let mut missed = self.tunnels.unreached.lock().unwrap();
            missed.retain(|_, at| at.elapsed() < UNREACHED_FOR);
            missed.keys().cloned().collect::<Vec<String>>()
        };
        candidates.iter().find(|(name, _)| !unreached.iter().any(|u| u.eq_ignore_ascii_case(name))).or(candidates.first()).cloned()
    }

    /// A hand-over or tier fetch did not reach full node `node`.
    pub(super) fn full_node_missed(&self, node: &str) {
        self.tunnels.unreached.lock().unwrap().insert(node.to_ascii_lowercase(), Instant::now());
    }

    /// The full nodes requests may be handed to, in the order they are tried.
    fn full_nodes(&self) -> Vec<(String, SocketAddr)> {
        let me = self.me();
        let snap = self.store.snapshot();
        let health = self.tunnels.health.get();
        let mut nodes: Vec<&crate::items::EdgeNode> = snap
            .nodes
            .iter()
            .filter(|n| n.enabled && !n.role.eq_ignore_ascii_case("accelerate") && !n.name.eq_ignore_ascii_case(&me))
            .filter(|n| health.is_none_or(|h| h.is_up_node(n)))
            .collect();
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        nodes.into_iter().filter_map(|n| Some((n.name.clone(), self.node_addr(&n.name)?))).collect()
    }

    /// Hand a visitor's request, as it came, to a full node, which serves it
    /// whole (its rules, its Worker, its origin). Over TLS pinned to the
    /// relay identity, signed with the edge secret's key.
    pub(super) async fn hand_to_full_node(self: Arc<Self>, ip: IpAddr, ssl: bool, mut req: Request<Body>) -> Result<Response<Body>, EdgeError> {
        let unavailable = |why: String| {
            EdgeError::origin(502, super::ORIGIN_BAD_RESPONSE, why).hint("这个请求要用加速节点没有的密钥，由完整节点处理；现在没有可用的完整节点。")
        };
        let key2 = self.tunnels.key2().ok_or_else(|| unavailable("this node holds no edge secret".into()))?;
        let (node, addr) = self.full_node().ok_or_else(|| unavailable("no full node is up to hand the request to".into()))?;
        let host = req.uri().host().map(str::to_string).or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(str::to_string)).unwrap_or_default();
        let host = super::request_host(&host);
        let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let now = unix().to_string();
        let over_tls = if ssl { "1" } else { "0" };
        let visitor = ip.to_canonical().to_string();
        let signature = sign(&key2, &["edge2", &now, &visitor, over_tls, req.method().as_str(), &host, &pq]);
        // a WebSocket over HTTP/1.1, HTTP/2 or HTTP/3 (see crate::edge::websocket)
        let visitor_side = super::websocket::client_side(&mut req);
        let mut out = Request::new(full(Bytes::new()));
        *out.method_mut() = req.method().clone();
        *out.uri_mut() = pq.parse().map_err(|_| EdgeError::new(400, "Bad request", "invalid request URI"))?;
        *out.headers_mut() = std::mem::take(req.headers_mut());
        out.headers_mut().remove(header::HOST);
        strip_hop_by_hop(out.headers_mut());
        if visitor_side.is_some() {
            out.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            out.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        } else {
            *out.body_mut() = std::mem::replace(req.body_mut(), full(Bytes::new()));
        }
        if let Ok(v) = HeaderValue::from_str(&format!("{now} {visitor} {over_tls} {signature}")) {
            out.headers_mut().insert(EDGE_RELAY2_HEADER, v);
        }
        let target = super::upstream::Target {
            host: addr.ip().to_string(),
            alternates: Vec::new(),
            twin: None,
            port: addr.port(),
            // only to a node that shows the fleet's relay identity
            tls: super::upstream::Tls::Pinned,
            sni: host.clone(),
            host_header: host,
            h2: false,
            h2_offer: false,
            block_private_ips: false,
            block_fleet: false,
            relay: Vec::new(),
            upper_tier: false,
        };
        let answer = self.upstream.send(&target, out).await.map_err(|e| {
            self.full_node_missed(&node);
            unavailable(format!("handing the request to node {node}: {e:?}"))
        })?;
        let (mut parts, body) = answer.into_parts();
        parts.headers.remove("x-cache");
        parts.headers.remove("fucf-ray");
        if let Some(visitor_side) = visitor_side.filter(|_| parts.status == StatusCode::SWITCHING_PROTOCOLS) {
            let node_side = hyper::upgrade::on(Response::from_parts(parts.clone(), body));
            // the visitor's end of the WebSocket is here: this node keeps it alive
            let mut opts = self.ws_opts(true);
            opts.node_behind = true;
            opts.meter = Some(self.limits.clone());
            tokio::spawn(super::join_upgraded(visitor_side, node_side, true, opts));
            return Ok(Response::from_parts(parts, full(Bytes::new())));
        }
        strip_hop_by_hop(&mut parts.headers);
        Ok(Response::from_parts(parts, streaming(body)))
    }

    /// A request an accelerate node handed to this node ([`EDGE_RELAY2_HEADER`]):
    /// the visitor's address and whether the visitor came over HTTPS, once the
    /// header checks out (from a node of the fleet, fresh, signed). Only a
    /// node that holds the secrets takes one. The header is gone either way.
    pub fn handed_to_me(&self, ip: IpAddr, req: &mut Request<Body>) -> Option<(IpAddr, bool)> {
        let value = req.headers_mut().remove(EDGE_RELAY2_HEADER)?;
        let value = value.to_str().ok()?;
        if self.secrets_elsewhere() {
            return None;
        }
        let f: Vec<&str> = value.split(' ').collect();
        let [at, visitor, over_tls, signature] = f.as_slice() else { return None };
        let host = req.uri().host().map(str::to_string).or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(str::to_string)).unwrap_or_default();
        let host = super::request_host(&host);
        let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let fresh = at.parse::<i64>().is_ok_and(|t| (unix() - t).abs() <= SIGNED_FOR);
        // (an accelerate node speaks for the visitors of the sites it serves: people out there, not
        // somebody on this network)
        let snap = self.store.snapshot();
        let from_node = sender(&snap, ip).is_some_and(|s| s.serves(&snap, &host, req.uri().path()));
        let signed = self.tunnels.signed2(&["edge2", at, visitor, over_tls, req.method().as_str(), &host, &pq], signature);
        let visitor: IpAddr = visitor.parse().ok()?;
        let somebody = matches!(sender(&snap, ip), Some(Sender::Full)) || !super::upstream::is_private_or_reserved_ip(visitor) || cfg!(test); // (the tests' visitors come from here)
        if !(fresh && from_node && signed && somebody && matches!(*over_tls, "0" | "1")) {
            tracing::warn!(client = %ip, "a hand-over from an accelerate node that does not verify: ignored");
            return None;
        }
        Some((visitor, *over_tls == "1"))
    }

    /// The edge secret was renewed (crate::fleetkey): `edge` from now on, and
    /// `also` taken with it, until every node knows.
    pub fn renew_edge_secret(&self, edge: &str, also: Option<&str>) {
        self.tunnels.use_edge_secrets(edge, also);
        super::tls::serve_relays(edge);
        if let Err(e) = self.upstream.pin_relays_to(&[Some(edge), also].into_iter().flatten().collect::<Vec<_>>()) {
            tracing::error!("relays: no relay identity ({e}): this node relays to no other node");
        }
    }

    /// Go by the edge secret in effect ([`crate::fleetkey::FleetSecurity`]),
    /// from the start and whenever it is renewed. Not every node hears of it
    /// at once: for a minute this node goes on with the one before, and for
    /// some more it takes both (from the nodes that are still trusted: one
    /// whose credential was taken back is no sender any more, see
    /// [`sender`]). Full nodes also see to it that every accelerate node
    /// that stays has the secret in the configuration.
    pub async fn follow_edge_secret(self: Arc<Self>, secrets: crate::fleetkey::Secrets) {
        const LATER: Duration = Duration::from_secs(60);
        const BOTH: Duration = Duration::from_secs(300);
        let mut changes = self.store.subscribe();
        let mut using = secrets.edge_in(&self.store.fleet_security());
        if using != secrets.edge {
            self.renew_edge_secret(&using, None);
        }
        // what it goes on to, and when; then until when the former is taken
        let (mut next, mut former): (Option<(String, tokio::time::Instant)>, Option<tokio::time::Instant>) = (None, None);
        loop {
            let security = self.store.fleet_security();
            if security.edge_generation > 0 && secrets.token.is_some() {
                let names: Vec<String> = self.store.snapshot().nodes.iter().filter(|n| n.role.eq_ignore_ascii_case("accelerate")).map(|n| n.name.clone()).collect();
                if secrets.handing_out(&security, &names).is_some() {
                    let secrets = secrets.clone();
                    let written = self.store.set_fleet_security_async(move |cur| secrets.handing_out(cur, &names).ok_or(crate::store::StoreError::NotFound)).await;
                    if let Err(e) = written {
                        tracing::debug!("the edge secret was handed out by another node already ({e:?})");
                    }
                }
            }
            let now = tokio::time::Instant::now();
            let wanted = secrets.edge_in(&security);
            if wanted != using && next.as_ref().is_none_or(|(n, _)| *n != wanted) {
                tracing::info!(generation = security.edge_generation, "the edge secret was renewed");
                self.waf.renew_secret(&crate::fleetkey::clearance_secret(&wanted));
                self.renew_edge_secret(&using, Some(&wanted));
                next = Some((wanted, now + LATER));
            }
            if let Some((edge, _)) = next.take_if(|(_, at)| *at <= now) {
                self.renew_edge_secret(&edge, Some(&using));
                (using, former) = (edge, Some(now + BOTH));
            }
            if former.take_if(|at| *at <= now).is_some() {
                self.renew_edge_secret(&using, None);
            }
            let wake = next.as_ref().map(|(_, at)| *at).into_iter().chain(former).min();
            tokio::select! {
                changed = changes.changed() => if changed.is_err() { return },
                _ = tokio::time::sleep_until(wake.unwrap_or(now + Duration::from_secs(3600))) => {}
            }
        }
    }

    fn use_relay_identity(&self, edge: &str) {
        super::tls::serve_relays(edge);
        if let Err(e) = self.upstream.pin_relays(edge) {
            tracing::error!("relays: no relay identity ({e}): this node relays to no other node");
        }
    }

    /// Whether relays go only the edge secret's way (the fleet's security settings).
    fn strict_relays(&self) -> bool {
        self.store.snapshot().fleet_security.strict_relays
    }

    /// How a relay or a presence message to another node goes: the
    /// headers' keys this node signs with (the edge secret's, and the
    /// token's for nodes not upgraded yet unless relays are strict), and the
    /// TLS: pinned to the relay identity, falling back for those nodes.
    fn relay_keys(&self) -> Option<(Arc<ring::hmac::Key>, Option<&ring::hmac::Key>, super::upstream::Tls)> {
        let key2 = self.tunnels.key2()?;
        match self.tunnels.key.get() {
            Some(key) if !self.strict_relays() => Some((key2, Some(key), super::upstream::Tls::PinnedFirst)),
            _ => Some((key2, None, super::upstream::Tls::Pinned)),
        }
    }

    /// The signed value of a header another node sent, and whether it is
    /// signed with the edge secret's key: [`RELAY2_HEADER`] and the like
    /// first; the token's form only while relays are not strict.
    fn signed_by_node(&self, v2: Option<HeaderValue>, v1: Option<HeaderValue>) -> Option<(String, bool)> {
        if let Some(v) = v2 {
            return Some((v.to_str().ok()?.to_string(), true));
        }
        let v = v1?;
        if self.strict_relays() {
            tracing::warn!("a relay signed with the fleet's token while relays are strict: ignored");
            return None;
        }
        Some((v.to_str().ok()?.to_string(), false))
    }

    /// Whether `hex` is another node's signature of `parts` (see [`Edge::signed_by_node`]).
    fn node_signed(&self, edge: bool, parts: &[&str], hex: &str) -> bool {
        match edge {
            true => self.tunnels.signed2(parts, hex),
            false => self.tunnels.key.get().is_some_and(|key| verify(key, parts, hex)),
        }
    }

    /// Whether a request `from` another node sent on, past its own rules,
    /// is taken: from an accelerate node only for a site it serves, and
    /// where Access guards the address, only with the token of a visitor
    /// who signed in.
    fn takes_from(&self, from: &Sender, host: &str, req: &mut Request<Body>) -> bool {
        if matches!(from, Sender::Full) {
            return true;
        }
        let snap = self.store.snapshot();
        let path = req.uri().path().to_string();
        from.serves(&snap, host, &path) && snap.edge_zone(host).is_some_and(|zone| super::access::vouched(&snap, zone, host, &path, req.headers_mut()))
    }

    /// Where the node `name` takes HTTPS.
    pub(super) fn node_addr(&self, name: &str) -> Option<SocketAddr> {
        #[cfg(test)]
        if let Some(addr) = self.tunnels.addrs.lock().unwrap().get(name) {
            return Some(*addr);
        }
        let snap = self.store.snapshot();
        let node = snap.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(name))?;
        let ip: IpAddr = node.ipv4.map(IpAddr::V4).or(node.ipv6.map(IpAddr::V6))?;
        Some(SocketAddr::new(ip, self.tunnels.port()))
    }

    /// Send a visitor's request (absolute URI, headers as for an origin)
    /// through `tunnel`: down a connection of this node, else relayed to a
    /// node that holds one, else the "tunnel offline" error.
    pub(super) async fn through_tunnel(&self, tunnel: &str, fallback: bool, req: Request<Body>) -> Result<Response<Incoming>, EdgeError> {
        self.tunnels.count(tunnel, fallback);
        let req = match self.tunnels.send_local(tunnel, req).await {
            Ok(resp) => return Ok(resp),
            Err((Some(req), _)) => req,
            Err((None, why)) => return Err(EdgeError::origin(502, super::ORIGIN_BAD_RESPONSE, why)),
        };
        let me = self.me();
        let Some((key2, key, tls)) = self.relay_keys() else {
            return Err(offline(tunnel));
        };
        let Some((node, addr)) = self.tunnels.holders(tunnel, &me, &self.store.snapshot()).into_iter().find_map(|n| Some((n.clone(), self.node_addr(&n)?))) else {
            return Err(offline(tunnel));
        };
        // to the node that holds a connection, under the visitor's name
        let (mut parts, body) = req.into_parts();
        let host = parts.uri.host().unwrap_or_default().to_string();
        let pq = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let now = unix().to_string();
        let upgrade = parts.method == Method::CONNECT;
        // a WebSocket goes on as an HTTP/1.1 upgrade
        let method = if upgrade { Method::GET } else { parts.method.clone() };
        let signature = sign(&key2, &["relay2", tunnel, &now, method.as_str(), &host, &pq]);
        if let Ok(v) = HeaderValue::from_str(&format!("{tunnel}.{now}.{signature}")) {
            parts.headers.insert(RELAY2_HEADER, v);
        }
        if let Some(key) = key {
            let signature = sign(key, &["relay", tunnel, &now, method.as_str(), &host, &pq]);
            if let Ok(v) = HeaderValue::from_str(&format!("{tunnel}.{now}.{signature}")) {
                parts.headers.insert(RELAY_HEADER, v);
            }
        }
        if upgrade {
            parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        }
        let mut relayed = Request::from_parts(parts, body);
        *relayed.method_mut() = method;
        *relayed.uri_mut() = pq.parse().map_err(|_| EdgeError::new(400, "Bad request", "invalid request URI"))?;
        relayed.extensions_mut().clear();
        let target = super::upstream::Target {
            host: addr.ip().to_string(),
            alternates: Vec::new(),
            twin: None,
            port: addr.port(),
            // the node there shows the fleet's relay identity, whatever the visitor's name
            tls,
            sni: host.clone(),
            host_header: host,
            h2: false,
            h2_offer: true,
            block_private_ips: false,
            block_fleet: false,
            relay: Vec::new(),
            upper_tier: false,
        };
        let mut resp = self.upstream.send(&target, relayed).await.map_err(|e| {
            EdgeError::origin(502, super::ORIGIN_BAD_RESPONSE, format!("relaying to node {node} for tunnel {tunnel}: {e:?}"))
        })?;
        if resp.headers().contains_key(OFFLINE_HEADER) {
            return Err(offline(tunnel));
        }
        resp.headers_mut().remove("x-cache");
        resp.headers_mut().remove("fucf-ray");
        Ok(resp)
    }

    /// Where a request for a `NODE` record that names another node goes:
    /// that node's HTTPS, under the visitor's name, with [`NODE_RELAY_HEADER`]
    /// telling it the origin it then sends the request to on itself (see
    /// [`Edge::node_relayed`]).
    pub(super) fn node_relay_target(&self, node: &str, visitor_host: &str, origin: &NodeOrigin) -> Result<super::upstream::Target, EdgeError> {
        let addr = self.node_addr(node).ok_or_else(|| {
            EdgeError::origin(530, super::ORIGIN_MISCONFIGURED, format!("the node '{node}' of a NODE record is not in the node list or has no address"))
                .hint("NODE 记录指向的节点不在节点列表里，或者没有登记 IP：在“节点”里补上它，或者把记录改到别的节点。")
        })?;
        let (key2, key, tls) = self.relay_keys().ok_or_else(|| {
            EdgeError::origin(530, super::ORIGIN_MISCONFIGURED, "this node holds no fleet secret, so it cannot hand requests to other nodes")
        })?;
        let now = unix().to_string();
        let port = origin.port.to_string();
        let fields = [now.as_str(), &origin.address, &port, &origin.scheme, or_dash(&origin.sni), &origin.host_header];
        let mut relay = vec![(NODE_RELAY2_HEADER, format!("{} {}", fields.join(" "), sign(&key2, &[&["node-origin2"], &fields[..]].concat())))];
        // and the token's for a node not upgraded yet (unless relays are strict)
        if let Some(key) = key {
            relay.push((NODE_RELAY_HEADER, format!("{} {}", fields.join(" "), sign(key, &[&["node-origin"], &fields[..]].concat()))));
        }
        Ok(super::upstream::Target {
            host: addr.ip().to_string(),
            alternates: Vec::new(),
            twin: None,
            port: addr.port(),
            // the node there shows the fleet's relay identity, whatever the visitor's name
            tls,
            sni: visitor_host.to_string(),
            host_header: visitor_host.to_string(),
            h2: false,
            h2_offer: true,
            block_private_ips: false,
            block_fleet: false,
            relay,
            upper_tier: false,
        })
    }

    /// A request another node handed over for a `NODE` record that names
    /// this node: sent to the origin the header names, on this node. `None`
    /// when it is no such thing (the header is then gone and the request
    /// goes on as a visitor's).
    pub(super) async fn node_relayed(self: Arc<Self>, ip: IpAddr, req: &mut Request<Body>) -> Option<Response<Body>> {
        let (v2, v1) = (req.headers_mut().remove(NODE_RELAY2_HEADER), req.headers_mut().remove(NODE_RELAY_HEADER));
        let (value, edge) = self.signed_by_node(v2, v1)?;
        let from = sender(&self.store.snapshot(), ip);
        let origin = {
            let f: Vec<&str> = value.split(' ').collect();
            let [at, address, port, scheme, sni, host_header, signature] = f.as_slice() else {
                tracing::warn!(client = %ip, "a node relay header that does not parse: ignored");
                return None;
            };
            let fresh = at.parse::<i64>().is_ok_and(|t| (unix() - t).abs() <= SIGNED_FOR);
            let from_node = from.is_some();
            let label = if edge { "node-origin2" } else { "node-origin" };
            let signed = self.node_signed(edge, &[label, at, address, port, scheme, sni, host_header], signature);
            let (Ok(port), true, true, true) = (port.parse::<u16>(), fresh && from_node && signed, matches!(*scheme, "http" | "https"), !address.is_empty()) else {
                tracing::warn!(client = %ip, "a node relay header that does not verify: ignored");
                return None;
            };
            NodeOrigin {
                address: address.to_string(),
                port,
                scheme: scheme.to_string(),
                sni: if *sni == "-" { String::new() } else { sni.to_string() },
                host_header: host_header.to_string(),
            }
        };
        // Only an origin that the configuration gives for this node: the
        // header is signed with a secret every node (accelerate ones
        // included) holds, and must not let one of them make this node
        // connect wherever it likes.
        let me = crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.get().map(String::as_str));
        let host = super::request_host(req.uri().host().or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok())).unwrap_or_default());
        if !self.takes_from(&from?, &host, req) {
            return Some(not_yours(ip, &host));
        }
        if !configured_node_origin(&self.store.snapshot(), &me, &origin) {
            tracing::warn!(client = %ip, origin = %origin.address, port = origin.port, "a node relay names an origin no NODE record gives for this node: ignored");
            let mut resp = Response::new(full("this node has no such origin"));
            *resp.status_mut() = StatusCode::FORBIDDEN;
            return Some(resp);
        }
        let grpc = req.headers().get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"));
        let target = origin.local_target(grpc);
        let upgrade = super::websocket::is_websocket(req.headers());
        let visitor_side = upgrade.then(|| hyper::upgrade::on(&mut *req));
        let mut out = Request::new(full(Bytes::new()));
        *out.method_mut() = req.method().clone();
        *out.uri_mut() = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").parse().ok()?;
        *out.headers_mut() = std::mem::take(req.headers_mut());
        out.headers_mut().remove(header::HOST);
        strip_hop_by_hop(out.headers_mut());
        if upgrade {
            out.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            out.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        } else {
            *out.body_mut() = std::mem::replace(req.body_mut(), full(Bytes::new()));
        }
        if grpc {
            // "I can take trailers": where a gRPC server puts the status of a call
            out.headers_mut().insert(header::TE, HeaderValue::from_static("trailers"));
        }
        let answer = match self.upstream.send(&target, out).await {
            Ok(resp) => resp,
            Err(e) => {
                tracing::warn!(origin = %origin.address, port = origin.port, "the origin of a NODE record failed: {e:?}");
                // the answer goes back to the visitor through the node that handed the
                // request over: where the origin is on this node, and why it failed, stay in the log
                let mut resp = Response::new(full("the origin on this node did not answer"));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Some(resp);
            }
        };
        let (mut parts, body) = answer.into_parts();
        if let Some(visitor_side) = visitor_side.filter(|_| parts.status == StatusCode::SWITCHING_PROTOCOLS) {
            let origin_side = hyper::upgrade::on(Response::from_parts(parts.clone(), body));
            tokio::spawn(super::join_upgraded(super::websocket::ClientSide::Hyper(visitor_side), origin_side, true, self.ws_opts(false)));
            return Some(Response::from_parts(parts, full(Bytes::new())));
        }
        // (of the connection with the origin, not of the one with the node that asked, which may be HTTP/2)
        strip_hop_by_hop(&mut parts.headers);
        Some(Response::from_parts(parts, streaming(body)))
    }

    /// `GET /cdn-cgi/tunnel/connect`: `None` unless it is a tunnel client's
    /// valid request (the caller then answers as for any unknown path).
    pub(super) async fn tunnel_connect(self: Arc<Self>, ip: IpAddr, ssl: bool, req: &mut Request<Body>) -> Option<Response<Body>> {
        let h = req.headers();
        let bearer = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(|v| v.trim())?;
        let version = h.get(tunnel::CLIENT_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("unknown").chars().take(64).collect::<String>();
        let exe = h.get(tunnel::EXE_HEADER).and_then(|v| v.to_str().ok()).map(|v| v.trim().to_ascii_lowercase()).filter(|v| is_digest(v)).unwrap_or_default();
        let asks_status = h.get(tunnel::FEATURES_HEADER).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').any(|f| f.trim() == "status"));
        let snap = self.store.snapshot();
        // the tunnel the token names, if it exists: what becomes of the attempt is told to its owner
        let token = tunnel::Token::decode(bearer);
        let named = token.as_ref().and_then(|t| snap.tunnels.get(&t.tunnel)).cloned();
        let note = |kind: AttemptKind, extra: &str| {
            if let Some(t) = &named {
                self.note_attempt(&t.id, ip, &version, kind, extra);
            }
        };
        let upgrade = req.version() == hyper::Version::HTTP_11
            && req.method() == Method::GET
            && h.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
            && h.contains_key("sec-websocket-key");
        if !ssl || !upgrade {
            let kind = if !ssl { AttemptKind::NotTls } else { AttemptKind::NotUpgrade };
            note(kind, &format!("{:?} {}", req.version(), req.method()));
            tracing::debug!(client = %ip, tunnel = named.as_ref().map(|t| t.id.as_str()).unwrap_or("-"), "tunnel connect refused: {}", kind.code());
            return None;
        }
        if self.tunnels.barred(ip) {
            note(AttemptKind::Barred, "");
            tracing::debug!(client = %ip, "tunnel connect refused: too many failures from this address");
            return None;
        }
        let found = token.as_ref().zip(named.clone()).and_then(|(t, tunnel)| crate::auth::ct_eq(tunnel::digest(&t.secret).as_bytes(), tunnel.secret_sha256.as_bytes()).then_some(tunnel));
        let Some(tunnel) = found else {
            self.tunnels.failed(ip);
            note(AttemptKind::WrongSecret, "");
            tracing::debug!(client = %ip, "tunnel connect refused: {}", if named.is_some() { "a wrong secret" } else { "no such tunnel" });
            return None;
        };
        if !self.tunnels.reserve(&tunnel.id) {
            note(AttemptKind::TooMany, "");
            let mut resp = Response::new(full(format!("this node already holds {MAX_PER_NODE} connections of the tunnel\n")));
            *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return Some(resp);
        }
        let accept = websocket_accept(h.get("sec-websocket-key").map(|v| v.as_bytes()).unwrap_or_default());
        let on_upgrade = hyper::upgrade::on(req);
        let mut resp = Response::new(full(Bytes::new()));
        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let headers = resp.headers_mut();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        if let Ok(v) = HeaderValue::from_str(&accept) {
            headers.insert("sec-websocket-accept", v);
        }
        let others = self.other_edges(&snap);
        if let Ok(v) = HeaderValue::from_str(&others.iter().map(|(_, a)| a.as_str()).collect::<Vec<_>>().join(",")) {
            headers.insert(tunnel::EDGES_HEADER, v);
        }
        if let Ok(v) = HeaderValue::from_str(&others.iter().map(|(n, a)| format!("{n}={a}")).collect::<Vec<_>>().join(",")) {
            headers.insert(tunnel::NODES_HEADER, v);
        }
        if let Ok(v) = HeaderValue::from_str(&self.me()) {
            headers.insert(tunnel::NODE_HEADER, v);
        }
        let edge = self.clone();
        let place = Place { edge: self.clone(), tunnel: tunnel.id.clone() };
        let client = Client { ip, version, exe, asks_status };
        tokio::spawn(async move {
            match on_upgrade.await {
                Ok(io) => edge.hold(tunnel, client, io, place).await,
                Err(e) => tracing::debug!(client = %ip, "tunnel upgrade failed: {e}"),
            }
        });
        Some(resp)
    }

    /// The other nodes' names and public addresses, for a client to connect to as well.
    fn other_edges(&self, snap: &crate::store::Snapshot) -> Vec<(String, String)> {
        let me = self.me();
        let up = |name: &str| self.tunnels.health.get().is_none_or(|h| h.is_up(name));
        let mut out = Vec::new();
        for n in snap.nodes.iter().filter(|n| n.enabled && !n.name.eq_ignore_ascii_case(&me) && up(&n.name)) {
            if let Some(v4) = n.ipv4 {
                out.push((n.name.clone(), v4.to_string()));
            } else if let Some(v6) = n.ipv6 {
                out.push((n.name.clone(), format!("[{v6}]")));
            }
        }
        out
    }

    /// Run one client connection until it ends: HTTP/2 over it, the
    /// ingress rules sent first and again when they change, gone when the
    /// tunnel is deleted or its secret rotated.
    async fn hold(self: Arc<Self>, tunnel: Tunnel, client: Client, io: hyper::upgrade::Upgraded, place: Place) {
        let Client { ip, version, exe, asks_status } = client;
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(true)
            .adaptive_window(true);
        let handshake = tokio::time::timeout(Duration::from_secs(10), builder.handshake::<_, Body>(io)).await;
        let Ok(Ok((sender, conn))) = handshake else {
            self.note_attempt(&tunnel.id, ip, &version, AttemptKind::NoHttp2, "");
            tracing::info!(client = %ip, tunnel = %tunnel.id, "tunnel client did not start HTTP/2");
            return;
        };
        let mut driver = tokio::spawn(conn);
        let mut pushed = match push_config(&sender, &tunnel).await {
            Ok(json) => json,
            Err(e) => {
                self.note_attempt(&tunnel.id, ip, &version, AttemptKind::ConfigRefused, &e);
                tracing::info!(client = %ip, tunnel = %tunnel.id, "tunnel client did not take its configuration: {e}");
                driver.abort();
                return;
            }
        };
        let id = self.tunnels.next.fetch_add(1, Ordering::Relaxed) + 1;
        let conn = Arc::new(Conn {
            id,
            sender: sender.clone(),
            secret_sha256: tunnel.secret_sha256.clone(),
            info: ConnInfo { id: format!("{}-{id}", self.me()), node: self.me(), opened_at: crate::store::now(), client_version: version.clone(), origin_ip: ip.to_string(), client_exe: exe, client_status: None },
            status: Mutex::new(None),
            stop: tokio::sync::Notify::new(),
        });
        self.note_attempt(&tunnel.id, ip, &version, AttemptKind::Connected, "");
        self.tunnels.add(&tunnel.id, conn.clone());
        drop(place);
        let since = Instant::now();
        tracing::info!(client = %ip, tunnel = %tunnel.id, name = %tunnel.name, "tunnel connected");
        let mut changes = self.store.subscribe();
        let mut asked = Instant::now() - STATUS_EVERY;
        loop {
            if asks_status && asked.elapsed() >= STATUS_EVERY {
                asked = Instant::now();
                if let Some(status) = ask_status(&sender).await {
                    *conn.status.lock().unwrap() = Some(status);
                    self.tunnels.changed.notify_one();
                }
            }
            tokio::select! {
                _ = &mut driver => break,
                _ = conn.stop.notified() => break,
                changed = changes.changed() => if changed.is_err() { tokio::time::sleep(Duration::from_secs(5)).await },
                _ = tokio::time::sleep(if asks_status { STATUS_EVERY } else { Duration::from_secs(30) }) => {}
            }
            let current = self.store.snapshot().tunnels.get(&tunnel.id).cloned();
            match current {
                Some(t) if t.secret_sha256 == conn.secret_sha256 => {
                    let now = config_json(&t);
                    if now != pushed {
                        match push_config(&sender, &t).await {
                            Ok(json) => {
                                pushed = json;
                                // how it is under the new configuration (its updates may be off now)
                                asked = Instant::now() - STATUS_EVERY;
                            }
                            Err(e) => {
                                tracing::info!(tunnel = %tunnel.id, "the tunnel client did not take its new configuration: {e}");
                                break;
                            }
                        }
                    }
                }
                _ => break, // deleted, or its secret rotated
            }
        }
        driver.abort();
        self.tunnels.remove(&tunnel.id, id);
        let lasted = since.elapsed().as_secs();
        self.note_attempt(&tunnel.id, ip, &version, AttemptKind::Disconnected, &format!("连了 {}", human_secs(lasted)));
        tracing::info!(client = %ip, tunnel = %tunnel.id, lasted_secs = lasted, "tunnel disconnected");
    }

    /// A request another node relayed for one of this node's tunnels: `None`
    /// when it is no such thing (its header is then gone and the request goes
    /// on as a visitor's).
    pub(super) async fn tunnel_relayed(self: Arc<Self>, ip: IpAddr, req: &mut Request<Body>) -> Option<Response<Body>> {
        let (v2, v1) = (req.headers_mut().remove(RELAY2_HEADER), req.headers_mut().remove(RELAY_HEADER));
        let (value, edge) = self.signed_by_node(v2, v1)?;
        let from = sender(&self.store.snapshot(), ip);
        let (tunnel, host, pq) = {
            let mut it = value.splitn(3, '.');
            let (tunnel, at, signature) = (it.next()?, it.next()?, it.next()?);
            let fresh = at.parse::<i64>().is_ok_and(|t| (unix() - t).abs() <= SIGNED_FOR);
            let host = super::request_host(req.uri().host().or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok())).unwrap_or_default());
            let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
            let label = if edge { "relay2" } else { "relay" };
            if !(fresh && from.is_some() && self.node_signed(edge, &[label, tunnel, at, req.method().as_str(), &host, &pq], signature)) {
                tracing::warn!(client = %ip, "a tunnel relay header that does not verify: ignored");
                return None;
            }
            (tunnel.to_string(), host, pq)
        };
        let from = from?;
        let named = matches!(from, Sender::Full) || self.store.snapshot().edge_zone(&host).is_some_and(|zone| zone.records_for(&host).iter().any(|r| r.proxied && r.origin.as_ref().is_some_and(|o| o.tunnel.as_deref() == Some(&tunnel))));
        if !named || !self.takes_from(&from, &host, req) {
            return Some(not_yours(ip, &host));
        }
        let scheme = match req.headers().get("x-forwarded-proto").and_then(|v| v.to_str().ok()) {
            Some("http") => "http",
            _ => "https",
        };
        let upgrade = super::websocket::is_websocket(req.headers());
        let visitor_side = upgrade.then(|| hyper::upgrade::on(&mut *req));
        let mut out = Request::new(full(Bytes::new()));
        *out.method_mut() = if upgrade { Method::CONNECT } else { req.method().clone() };
        *out.uri_mut() = format!("{scheme}://{host}{pq}").parse().ok()?;
        *out.headers_mut() = std::mem::take(req.headers_mut());
        out.headers_mut().remove(header::HOST);
        strip_hop_by_hop(out.headers_mut());
        if upgrade {
            out.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
        } else {
            let body = std::mem::replace(req.body_mut(), full(Bytes::new()));
            *out.body_mut() = body;
        }
        let answer = match self.tunnels.send_local(&tunnel, out).await {
            Ok(resp) => resp,
            Err((Some(_), _)) => {
                let mut resp = Response::new(full(Bytes::new()));
                *resp.status_mut() = StatusCode::from_u16(530).unwrap_or(StatusCode::BAD_GATEWAY);
                resp.headers_mut().insert(OFFLINE_HEADER, HeaderValue::from_static("1"));
                return Some(resp);
            }
            Err((None, why)) => {
                let mut resp = Response::new(full(why));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Some(resp);
            }
        };
        self.tunnels.count(&tunnel, false);
        let (mut parts, body) = answer.into_parts();
        if let Some(visitor_side) = visitor_side {
            if parts.status != StatusCode::OK {
                // the service's own refusal (401, 404...), as the tunnel client passed it on
                strip_hop_by_hop(&mut parts.headers);
                return Some(Response::from_parts(parts, streaming(body)));
            }
            let tunnel_side = hyper::upgrade::on(Response::from_parts(parts.clone(), body));
            tokio::spawn(super::join_upgraded(super::websocket::ClientSide::Hyper(visitor_side), tunnel_side, true, self.ws_opts(false)));
            parts.status = StatusCode::SWITCHING_PROTOCOLS;
            parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            return Some(Response::from_parts(parts, full(Bytes::new())));
        }
        Some(Response::from_parts(parts, streaming(body)))
    }

    /// `POST /cdn-cgi/tunnel/presence` from another node: `None` unless it
    /// is one (the caller then answers as for any unknown path).
    pub(super) async fn tunnel_presence(&self, ip: IpAddr, req: &mut Request<Body>) -> Option<Response<Body>> {
        let (v2, v1) = (req.headers().get(PRESENCE2_HEADER).cloned(), req.headers().get(PRESENCE_HEADER).cloned());
        let (value, edge) = self.signed_by_node(v2, v1)?;
        let (at, signature) = value.split_once('.').map(|(a, s)| (a.to_string(), s.to_string()))?;
        let fresh = at.parse::<i64>().is_ok_and(|t| (unix() - t).abs() <= SIGNED_FOR);
        let snap = self.store.snapshot();
        if req.method() != Method::POST || !fresh || sender(&snap, ip).is_none() {
            return None;
        }
        let body = std::mem::replace(req.body_mut(), full(Bytes::new()));
        let bytes = super::collect_limited(body, 4 * PRESENCE_MOST).await.ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        if !self.node_signed(edge, &[if edge { "presence2" } else { "presence" }, &at, text], &signature) {
            tracing::warn!(client = %ip, "a tunnel presence message that does not verify: ignored");
            return None;
        }
        let msg: PresenceMsg = serde_json::from_slice(&bytes).ok()?;
        // a node speaks only for itself, from its own address
        let ip = ip.to_canonical();
        let own = snap.nodes.iter().any(|n| n.name.eq_ignore_ascii_case(&msg.node) && (n.ipv4.map(IpAddr::V4) == Some(ip) || n.ipv6.map(IpAddr::V6) == Some(ip)));
        if !own || msg.node.eq_ignore_ascii_case(&self.me()) {
            return None;
        }
        let mut remote = self.tunnels.remote.lock().unwrap();
        if msg.tunnels.is_empty() && msg.attempts.is_empty() {
            remote.remove(&msg.node);
        } else {
            let tunnels = msg.tunnels.into_iter().filter(|(t, _)| snap.tunnels.contains_key(t)).collect();
            // a node tells only of attempts at itself
            let attempts = msg
                .attempts
                .into_iter()
                .filter(|(t, _)| snap.tunnels.contains_key(t))
                .map(|(t, a)| {
                    let mine = |x: Option<Attempt>| x.filter(|x| x.node.eq_ignore_ascii_case(&msg.node));
                    (t, NodeAttempts { last: mine(a.last), last_failure: mine(a.last_failure) })
                })
                .collect();
            remote.insert(msg.node, Presence { at: Instant::now(), tunnels, attempts });
        }
        Some(super::cgi::plain(204, ""))
    }

    /// Tell the other nodes which tunnels this node holds, every
    /// [`PRESENCE_EVERY`] and when that changes; once more (empty) after the
    /// last connection is gone. Nodes that never hold any never send.
    pub async fn announce_tunnels(self: Arc<Self>) {
        let mut told_some = false;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(PRESENCE_EVERY) => {}
                _ = self.tunnels.changed.notified() => {}
            }
            let held = self.tunnels.summary();
            let attempts = self.tunnels.own_attempts();
            if held.is_empty() && attempts.is_empty() && !told_some {
                continue;
            }
            told_some = !held.is_empty() || !attempts.is_empty();
            self.tell_presence(held, attempts).await;
        }
    }

    /// The server name of presence messages: one the fronts of the fleet
    /// (HAProxy splitting TCP 443 by name) pass to fucf. The panel's host
    /// name is (clients of tunnels connect under it); the relay identity is
    /// shown whatever the name (see crate::edge::tls::RELAY_ALPN).
    fn presence_sni(&self) -> String {
        self.panel.get().map(|(host, _)| host.clone()).unwrap_or_else(|| "fucf.invalid".into())
    }

    async fn tell_presence(self: &Arc<Self>, mut held: HashMap<String, Vec<ConnInfo>>, attempts: HashMap<String, NodeAttempts>) {
        trim_statuses(&mut held, PRESENCE_MOST / 2);
        let Some((key2, key, tls)) = self.relay_keys() else { return };
        let me = self.me();
        let Ok(body) = serde_json::to_string(&PresenceMsg { node: me.clone(), tunnels: held, attempts }) else { return };
        let at = unix().to_string();
        let signature2 = sign(&key2, &["presence2", &at, &body]);
        let signature = key.map(|key| sign(key, &["presence", &at, &body]));
        let sni = self.presence_sni();
        let names: HashSet<String> = self.store.snapshot().nodes.iter().filter(|n| n.enabled && !n.name.eq_ignore_ascii_case(&me)).map(|n| n.name.clone()).collect();
        // all at once: a node that does not answer holds up no other
        let mut sends = tokio::task::JoinSet::new();
        for name in names {
            let Some(addr) = self.node_addr(&name) else { continue };
            let target = super::upstream::Target {
                host: addr.ip().to_string(),
                alternates: Vec::new(),
                twin: None,
                port: addr.port(),
                tls,
                sni: sni.clone(),
                host_header: sni.clone(),
                h2: false,
                h2_offer: false,
                block_private_ips: false,
                block_fleet: false,
                relay: Vec::new(),
                upper_tier: false,
            };
            let mut req = Request::new(full(body.clone()));
            *req.method_mut() = Method::POST;
            *req.uri_mut() = hyper::Uri::from_static(PRESENCE_PATH);
            req.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Ok(v) = HeaderValue::from_str(&format!("{at}.{signature2}")) {
                req.headers_mut().insert(PRESENCE2_HEADER, v);
            }
            if let Some(Ok(v)) = signature.as_ref().map(|s| HeaderValue::from_str(&format!("{at}.{s}"))) {
                req.headers_mut().insert(PRESENCE_HEADER, v);
            }
            let edge = self.clone();
            sends.spawn(async move {
                let failed = match tokio::time::timeout(Duration::from_secs(3), edge.upstream.send(&target, req)).await {
                    Ok(Ok(resp)) if resp.status() == StatusCode::NO_CONTENT => None,
                    Ok(Ok(resp)) => Some(format!("answered {} (not the fucf of that node, or it does not take this node's signature)", resp.status())),
                    Ok(Err(e)) => Some(format!("not delivered: {e:?}")),
                    Err(_) => Some("timed out".to_string()),
                };
                edge.presence_outcome(&name, addr, failed);
            });
        }
        while sends.join_next().await.is_some() {}
    }

    /// Say, at most every 10 minutes per node, that presence does not reach
    /// it: the panel's node then shows this node's tunnels as offline. Only
    /// once it has failed for [`PRESENCE_WARN_AFTER`]: a node swapping its
    /// binary in a roll-out refuses a few seconds of handshakes, and that
    /// is no news.
    fn presence_outcome(&self, node: &str, addr: SocketAddr, failed: Option<String>) {
        let mut failing = self.tunnels.presence_warned.lock().unwrap();
        match presence_step(&mut failing, node, failed.is_some(), Instant::now()) {
            PresenceSay::Back => tracing::info!(node, %addr, "tunnel presence reaches the node again"),
            PresenceSay::Warn(for_) => tracing::warn!(
                node,
                %addr,
                "tunnel presence to the node failed for {}s ({}): it does not know this node's tunnel connections; is fucf there reachable at that address (--fleet-https-port)?",
                for_.as_secs(),
                failed.as_deref().unwrap_or_default()
            ),
            PresenceSay::Quiet => {
                if let Some(why) = failed {
                    tracing::debug!(node, %addr, "tunnel presence failed: {why}");
                }
            }
        }
    }

    /// A WebSocket of a visitor through `tunnel` (an RFC 8441 CONNECT down
    /// the connection): the client's answer (status set to 101, with the
    /// upgrade headers), whose upgrade the caller splices with the visitor's.
    pub(super) async fn tunnel_websocket(&self, tunnel: &str, fallback: bool, uri: hyper::Uri, mut headers: HeaderMap) -> Result<Response<Incoming>, EdgeError> {
        strip_hop_by_hop(&mut headers);
        headers.remove(header::HOST);
        let mut req = Request::new(full(Bytes::new()));
        *req.method_mut() = Method::CONNECT;
        *req.uri_mut() = uri;
        *req.headers_mut() = headers;
        req.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
        let mut resp = self.through_tunnel(tunnel, fallback, req).await?;
        if resp.status() != StatusCode::OK && resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            if resp.status().is_success() {
                return Err(EdgeError::origin(502, super::ORIGIN_BAD_RESPONSE, format!("the tunnel's service refused the WebSocket ({})", resp.status())));
            }
            // the service's own refusal (401, 404...): the visitor gets it as it is
            strip_hop_by_hop(resp.headers_mut());
            return Ok(resp);
        }
        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        resp.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        resp.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        Ok(resp)
    }
}

/// The "tunnel offline" error: 530, as Cloudflare answers for a tunnel without connections.
/// The origin of a `NODE` record, on the node it names.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeOrigin {
    pub address: String,
    pub port: u16,
    /// `http` or `https` (certificate not checked: the origin is the node's own).
    pub scheme: String,
    /// TLS server name; empty for `http`.
    pub sni: String,
    pub host_header: String,
}

impl NodeOrigin {
    /// How the node it names reaches it.
    pub fn local_target(&self, h2: bool) -> super::upstream::Target {
        super::upstream::Target {
            host: self.address.clone(),
            alternates: Vec::new(),
            twin: None,
            port: self.port,
            tls: if self.scheme == "https" { super::upstream::Tls::NoVerify } else { super::upstream::Tls::Off },
            sni: if self.sni.is_empty() { self.host_header.clone() } else { self.sni.clone() },
            host_header: self.host_header.clone(),
            h2,
            h2_offer: false,
            block_private_ips: false,
            block_fleet: false,
            relay: Vec::new(),
            upper_tier: false,
        }
    }
}

/// Does some `NODE` record that names `me` (in a zone of an administrator)
/// have this origin: its address (127.0.0.1 when it gives none), and its
/// port (the scheme's default when it gives none) or a port one of the
/// zone's origin rules sets (the sending node may have taken it from a rule)?
pub(crate) fn configured_node_origin(snap: &crate::store::Snapshot, me: &str, origin: &NodeOrigin) -> bool {
    let default_port = if origin.scheme == "https" { 443 } else { 80 };
    snap.zones.values().filter(|z| !z.zone.restricted_origins).any(|zone| {
        zone.names.values().flatten().filter(|r| r.rtype == crate::store::NODE && r.proxied && r.content.eq_ignore_ascii_case(me)).any(|r| {
            let o = r.origin.as_ref();
            let address = o.and_then(|o| o.address.as_deref()).filter(|a| !a.is_empty()).unwrap_or("127.0.0.1");
            address.eq_ignore_ascii_case(&origin.address)
                && (o.and_then(|o| o.port).unwrap_or(default_port) == origin.port
                    || zone.origin_rules.iter().any(|(rule, _)| rule.origin_port == Some(origin.port)))
        })
    })
}

/// `secs` as people say it: 45 秒, 3 分钟, 2 小时 5 分钟.
fn human_secs(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} 秒"),
        60..=3599 => format!("{} 分钟", secs / 60),
        _ if secs % 3600 / 60 == 0 => format!("{} 小时", secs / 3600),
        _ => format!("{} 小时 {} 分钟", secs / 3600, secs % 3600 / 60),
    }
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

pub fn offline(tunnel: &str) -> EdgeError {
    EdgeError::origin(530, TUNNEL_OFFLINE, format!("no node holds a connection of tunnel {tunnel}"))
        .hint("隧道没有在线的连接：在内网机器上运行 fucf tunnel run --token <令牌>，或检查它能否连到边缘的 443 端口。")
}

/// Send the ingress rules down a connection; what was sent, as JSON.
/// What a client is sent of its tunnel: the ingress rules and whether it
/// follows the fleet's releases (clients before that know only the rules).
fn config_json(tunnel: &Tunnel) -> String {
    serde_json::json!({ "ingress": tunnel.ingress, "auto_update": tunnel.auto_update }).to_string()
}

/// Leave out what clients say of themselves where it is long, so that what
/// they say takes at most `most` bytes together: it is the clients' own word,
/// of any size up to what [`ask_status`] takes, and must not crowd out which
/// tunnels are held.
fn trim_statuses(held: &mut HashMap<String, Vec<ConnInfo>>, most: usize) {
    let mut sizes: Vec<usize> = held.values().flatten().filter_map(|c| c.client_status.as_ref()).map(|s| s.to_string().len()).collect();
    if sizes.iter().sum::<usize>() <= most {
        return;
    }
    // the largest size up to which all of them fit
    sizes.sort_unstable();
    let mut total = 0;
    let fits = sizes.iter().take_while(|n| {
        total += **n;
        total <= most
    });
    let longest = fits.last().copied().unwrap_or(0);
    // (several of that size may not all fit: then none of them stays)
    let all: usize = sizes.iter().filter(|n| **n <= longest).sum();
    let keep = |n: usize| if all <= most { n <= longest } else { n < longest };
    for c in held.values_mut().flatten() {
        if c.client_status.as_ref().is_some_and(|s| !keep(s.to_string().len())) {
            c.client_status = None;
        }
    }
}

/// How often a client that tells how it is (see [`Client::asks_status`]) is asked.
const STATUS_EVERY: Duration = Duration::from_secs(30);

/// Ask a client how it is: its JSON, small, or nothing.
async fn ask_status(sender: &hyper::client::conn::http2::SendRequest<Body>) -> Option<serde_json::Value> {
    let mut req = Request::new(full(Bytes::new()));
    *req.uri_mut() = hyper::Uri::from_static("https://fucf-tunnel.invalid/status");
    req.headers_mut().insert(tunnel::CONTROL_HEADER, HeaderValue::from_static("status"));
    let mut sender = sender.clone();
    let answer = tokio::time::timeout(Duration::from_secs(10), async {
        sender.ready().await.ok()?;
        let resp = sender.send_request(req).await.ok()?;
        if resp.status() != StatusCode::OK {
            return None;
        }
        use http_body_util::BodyExt;
        http_body_util::Limited::new(resp.into_body(), 16 << 10).collect().await.ok().map(|b| b.to_bytes())
    })
    .await
    .ok()??;
    serde_json::from_slice::<serde_json::Value>(&answer).ok().filter(serde_json::Value::is_object)
}

/// Who opened a connection, as its connect request said.
struct Client {
    ip: IpAddr,
    version: String,
    /// The digest of the binary it runs, if it said.
    exe: String,
    /// It answers `status` control requests.
    asks_status: bool,
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn push_config(sender: &hyper::client::conn::http2::SendRequest<Body>, tunnel: &Tunnel) -> Result<String, String> {
    let json = config_json(tunnel);
    let mut req = Request::new(full(json.clone()));
    *req.method_mut() = Method::POST;
    *req.uri_mut() = hyper::Uri::from_static("https://fucf-tunnel.invalid/config");
    req.headers_mut().insert(tunnel::CONTROL_HEADER, HeaderValue::from_static("config"));
    req.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let mut sender = sender.clone();
    let answer = tokio::time::timeout(Duration::from_secs(10), async {
        sender.ready().await.map_err(|e| e.to_string())?;
        sender.send_request(req).await.map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "timed out".to_string())??;
    match answer.status() {
        StatusCode::OK | StatusCode::NO_CONTENT => Ok(json),
        other => Err(format!("answered {other}")),
    }
}

/// The binary a node runs, as tunnel clients that follow the fleet learn
/// it ([`tunnel::PROBE_PATH`]) and fetch it ([`tunnel::RELEASE_PATH`]): its
/// digest, whether it is trusted here, and its signature, from the copy the
/// node keeps of a release rolled out to it or else looked up once among
/// the repository's releases (binaries installed by hand keep none). The
/// client checks the signature with its own key: a node can only hand out
/// what the release key signed.
pub struct OwnRelease {
    exe: String,
    /// Where the binary's bytes are (`/proc/self/exe`).
    path: std::path::PathBuf,
    trusted: Box<dyn Fn() -> bool + Send + Sync>,
    /// The signature kept on disk, if any.
    kept: Box<dyn Fn() -> Option<String> + Send + Sync>,
    /// GitHub, and the repository to look in.
    lookup: Option<(Arc<dyn crate::autoupdate::Http>, Box<dyn Fn() -> String + Send + Sync>)>,
    found: Mutex<Found>,
    /// Binaries sent at once.
    sending: Arc<tokio::sync::Semaphore>,
}

#[derive(Default)]
struct Found {
    signed: Option<(String, String)>,
    tried: Option<Instant>,
    busy: bool,
}

/// A lookup that found nothing is tried again after this long.
const LOOKUP_AGAIN: Duration = Duration::from_secs(1800);

impl OwnRelease {
    /// This process's binary, as `updater` knows it.
    pub fn of(updater: Arc<crate::release::Updater>, http: Arc<dyn crate::autoupdate::Http>, repo: impl Fn() -> String + Send + Sync + 'static) -> Arc<OwnRelease> {
        let (u1, u2) = (updater.clone(), updater.clone());
        Arc::new(OwnRelease {
            exe: updater.own().to_string(),
            path: "/proc/self/exe".into(),
            trusted: Box::new(move || u1.standing().0),
            kept: Box::new(move || u2.signature_of(u2.own())),
            lookup: Some((http, Box::new(repo))),
            found: Mutex::default(),
            sending: Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }

    /// Tests: a binary at `path` with this digest and signature.
    pub fn fixed(exe: &str, path: std::path::PathBuf, signature: Option<String>) -> Arc<OwnRelease> {
        Arc::new(OwnRelease {
            exe: exe.to_string(),
            path,
            trusted: Box::new(|| true),
            kept: Box::new(move || signature.clone()),
            lookup: None,
            found: Mutex::default(),
            sending: Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }

    /// The tag (empty when only the signature is known) and the signature,
    /// if known by now: else looked up in the background, for the next probe.
    fn signed(self: &Arc<Self>) -> Option<(String, String)> {
        let mut found = self.found.lock().unwrap();
        if let Some(s) = &found.signed {
            return Some(s.clone());
        }
        if let Some(sig) = (self.kept)() {
            found.signed = Some((String::new(), sig));
            return found.signed.clone();
        }
        let due = found.tried.is_none_or(|at| at.elapsed() >= LOOKUP_AGAIN);
        if self.lookup.is_some() && due && !found.busy && is_digest(&self.exe) {
            found.busy = true;
            let this = self.clone();
            tokio::spawn(async move {
                let Some((http, repo)) = &this.lookup else { return };
                let result = crate::autoupdate::find_release(&**http, &repo(), &this.exe).await;
                let mut found = this.found.lock().unwrap();
                (found.busy, found.tried) = (false, Some(Instant::now()));
                match result {
                    Ok(Some(signed)) => found.signed = Some(signed),
                    Ok(None) => tracing::info!("tunnel clients: this binary ({}) is not among the newest signed releases, so they are not told to take it", &this.exe[..12]),
                    Err(e) => tracing::info!("tunnel clients: cannot look up the release of this binary: {e}"),
                }
            });
        }
        None
    }
}

/// The load over the last minute per CPU (Linux).
fn load_per_cpu() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    let load: f64 = text.split_whitespace().next()?.parse().ok()?;
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    Some((load / cpus as f64 * 100.0).round() / 100.0)
}

impl Edge {
    /// The tunnel a client's bearer token names, if its secret holds (and the
    /// address is not barred); a wrong one counts as a failure of the address.
    fn authorized(&self, ip: IpAddr, headers: &HeaderMap) -> Option<Tunnel> {
        let bearer = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim)?;
        if self.tunnels.barred(ip) {
            return None;
        }
        let token = tunnel::Token::decode(bearer);
        let found = token.as_ref().and_then(|t| {
            let tunnel = self.store.snapshot().tunnels.get(&t.tunnel).cloned()?;
            crate::auth::ct_eq(tunnel::digest(&t.secret).as_bytes(), tunnel.secret_sha256.as_bytes()).then_some(tunnel)
        });
        if found.is_none() {
            self.tunnels.failed(ip);
        }
        found
    }

    /// `GET /cdn-cgi/tunnel/probe` of a tunnel's client over TLS: this node,
    /// what it runs and how busy it is. `None` for anything else (it goes on
    /// as an unknown path).
    pub(super) fn tunnel_probe(self: &Arc<Self>, ip: IpAddr, ssl: bool, req: &Request<Body>) -> Option<Response<Body>> {
        if !ssl || req.method() != Method::GET {
            return None;
        }
        self.authorized(ip, req.headers())?;
        let own = self.tunnels.own_release.get();
        let (tag, signature) = match own.and_then(|o| o.signed()) {
            Some((tag, sig)) => ((!tag.is_empty()).then_some(tag), Some(sig)),
            None => (None, None),
        };
        let answer = tunnel::ProbeAnswer {
            node: self.me(),
            exe: own.map(|o| o.exe.clone()).unwrap_or_default(),
            trusted: own.is_none_or(|o| (o.trusted)()),
            load: load_per_cpu(),
            tunnels: self.tunnels.conns.lock().unwrap().values().map(Vec::len).sum(),
            tag,
            signature,
        };
        let mut resp = Response::new(full(serde_json::to_vec(&answer).unwrap_or_default()));
        resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Some(resp)
    }

    /// `GET /cdn-cgi/tunnel/release/<sha256>` of a tunnel's client over TLS:
    /// the binary this node runs, when that is its digest. `None` otherwise.
    pub(super) async fn tunnel_release(self: &Arc<Self>, ip: IpAddr, ssl: bool, req: &Request<Body>) -> Option<Response<Body>> {
        let sha = req.uri().path().strip_prefix(tunnel::RELEASE_PATH)?;
        if !ssl || req.method() != Method::GET || !is_digest(sha) {
            return None;
        }
        self.authorized(ip, req.headers())?;
        let own = self.tunnels.own_release.get()?;
        if own.exe != sha {
            return None;
        }
        let Ok(permit) = own.sending.clone().try_acquire_owned() else {
            let mut resp = Response::new(full("this node is sending its binary to other clients: try again in a minute\n"));
            *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            return Some(resp);
        };
        let file = tokio::fs::File::open(&own.path).await.ok()?;
        let len = file.metadata().await.ok()?.len();
        tracing::info!(client = %ip, "tunnel client fetches this node's binary ({})", &sha[..12]);
        let mut resp = Response::new(super::files::file_body(file, permit));
        let h = resp.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(sig) = own.signed().and_then(|(_, sig)| HeaderValue::from_str(&sig).ok()) {
            h.insert(tunnel::SIGNATURE_HEADER, sig);
        }
        Some(resp)
    }
}

/// The request headers the edge itself uses for tunnels: never taken from a visitor.
pub fn strip_protocol_headers(headers: &mut HeaderMap) {
    let names: Vec<header::HeaderName> = headers.keys().filter(|k| k.as_str().starts_with(tunnel::HEADER_PREFIX)).cloned().collect();
    for name in names {
        headers.remove(name);
    }
    headers.remove(NODE_RELAY_HEADER);
    headers.remove(NODE_RELAY2_HEADER);
    headers.remove(EDGE_RELAY2_HEADER);
    headers.remove(super::tierfetch::EDGE_TIER2_HEADER);
}

/// How long presence to a node fails before this node warns of it.
const PRESENCE_WARN_AFTER: Duration = Duration::from_secs(60);
/// A pause in failures this long starts the count again (presence is not
/// sent while this node holds no tunnels, so failures can be far apart).
const PRESENCE_FAIL_GAP: Duration = Duration::from_secs(30);
/// How often, at most, the warning repeats for one node.
const PRESENCE_WARN_EVERY: Duration = Duration::from_secs(600);

/// Presence to one node failing: since when, the last failure, the last warning.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PresenceFailing {
    since: Instant,
    last: Instant,
    warned: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
enum PresenceSay {
    Quiet,
    Warn(Duration),
    Back,
}

/// One outcome of presence to `node`, and what to log of it.
fn presence_step(failing: &mut HashMap<String, PresenceFailing>, node: &str, failed: bool, now: Instant) -> PresenceSay {
    if !failed {
        return match failing.remove(node) {
            Some(f) if f.warned.is_some() => PresenceSay::Back,
            _ => PresenceSay::Quiet,
        };
    }
    let f = failing.entry(node.to_string()).or_insert(PresenceFailing { since: now, last: now, warned: None });
    if now.saturating_duration_since(f.last) >= PRESENCE_FAIL_GAP {
        // failures far apart: a new spell, unless it was warned of
        if f.warned.is_none() {
            f.since = now;
        }
    }
    f.last = now;
    let for_ = now.saturating_duration_since(f.since);
    if for_ >= PRESENCE_WARN_AFTER && f.warned.is_none_or(|at| now.saturating_duration_since(at) >= PRESENCE_WARN_EVERY) {
        f.warned = Some(now);
        return PresenceSay::Warn(for_);
    }
    PresenceSay::Quiet
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An accelerate node may hold tunnels too, but what it says of them is
    /// taken only where no full node says the same.
    #[test]
    fn a_tunnel_is_looked_for_at_full_nodes_first() {
        let store = crate::store::testutil::temp_store();
        store.save_node(None, serde_json::json!({ "name": "full", "ipv4": "192.0.2.1" })).unwrap();
        store.save_node(None, serde_json::json!({ "name": "fast", "ipv4": "192.0.2.2", "role": "accelerate" })).unwrap();
        let t = Tunnels::default();
        let conn = ConnInfo { id: "c".into(), node: "n".into(), opened_at: String::new(), client_version: String::new(), origin_ip: String::new(), client_exe: String::new(), client_status: None };
        let holds = |at: Instant| Presence { at, tunnels: HashMap::from([("tun".to_string(), vec![conn.clone()])]), attempts: HashMap::new() };
        let now = Instant::now();
        t.remote.lock().unwrap().insert("full".into(), holds(now - Duration::from_secs(5)));
        t.remote.lock().unwrap().insert("fast".into(), holds(now));
        assert_eq!(t.holders("tun", "me", &store.snapshot()), ["full", "fast"]);
        t.remote.lock().unwrap().remove("full");
        assert_eq!(t.holders("tun", "me", &store.snapshot()), ["fast"]);
    }

    #[test]
    fn what_a_client_says_of_itself_crowds_out_no_other_tunnel() {
        let conn = |id: usize, says: usize| ConnInfo {
            id: format!("c{id}"),
            node: "au".into(),
            opened_at: String::new(),
            client_version: "1".into(),
            origin_ip: "192.0.2.1".into(),
            client_exe: String::new(),
            client_status: Some(serde_json::json!({ "x": "y".repeat(says) })),
        };
        let mut held: HashMap<String, Vec<ConnInfo>> = (0..200).map(|k| (format!("t{k}"), vec![conn(k, if k < 100 { 16_000 } else { 400 })])).collect();
        trim_statuses(&mut held, PRESENCE_MOST / 2);
        assert_eq!(held.len(), 200, "every tunnel is still told of");
        assert!((100..200).all(|k| held[&format!("t{k}")][0].client_status.is_some()), "and the short ones whole");
        assert!(serde_json::to_string(&held).unwrap().len() < PRESENCE_MOST);
        let before = held.clone();
        trim_statuses(&mut held, PRESENCE_MOST / 2);
        assert_eq!(held, before, "what fits stays");
    }

    #[test]
    fn other_nodes_are_reached_on_the_public_port_when_this_one_sits_behind_a_front() {
        // behind HAProxy (loopback listener): the others hold 443 too
        assert_eq!(fleet_https_port("127.0.0.1:18443", None), 443);
        assert_eq!(fleet_https_port("[::1]:18443", None), 443);
        // a public listener: its own port, as before
        assert_eq!(fleet_https_port("0.0.0.0:443", None), 443);
        assert_eq!(fleet_https_port("0.0.0.0:8443", None), 8443);
        assert_eq!(fleet_https_port("[::]:9443", None), 9443);
        // the flag wins, 0 does not count
        assert_eq!(fleet_https_port("127.0.0.1:18443", Some(8443)), 8443);
        assert_eq!(fleet_https_port("0.0.0.0:8443", Some(0)), 8443);
        assert_eq!(fleet_https_port("nonsense", None), 443);
        assert_eq!(fleet_https_port("edge.local:7443", None), 7443);
    }

    #[test]
    fn durations_read_as_people_say_them() {
        assert_eq!(human_secs(5), "5 秒");
        assert!(human_secs(125).contains("2 分"), "{}", human_secs(125));
        assert!(human_secs(3 * 3600 + 60).contains("3 小时"), "{}", human_secs(3 * 3600 + 60));
    }

    fn attempt(node: &str, at: &str, kind: AttemptKind) -> Attempt {
        Attempt { node: node.into(), at: at.into(), client_ip: "192.0.2.7".into(), client_version: "x".into(), ok: kind.ok(), kind: kind.code().into(), detail: kind.explain() }
    }

    #[test]
    fn the_last_attempt_and_the_last_failure_are_kept_per_node() {
        let t = Tunnels::default();
        t.record("tun", attempt("a", "2026-12-05T10:00:00.000000Z", AttemptKind::WrongSecret));
        t.record("tun", attempt("a", "2026-12-05T10:00:20.000000Z", AttemptKind::Connected));
        let mine = t.attempts("tun");
        assert_eq!(mine.len(), 1);
        let last = mine[0].last.as_ref().unwrap();
        assert_eq!((last.at.as_str(), last.kind.as_str(), last.ok), ("2026-12-05T10:00:20.000000Z", "connected", true));
        let failure = mine[0].last_failure.as_ref().unwrap();
        assert_eq!((failure.at.as_str(), failure.kind.as_str(), failure.ok), ("2026-12-05T10:00:00.000000Z", "wrong_secret", false));
        assert!(t.attempts("other").is_empty());
        // what another node told is listed too, newest first
        let now = crate::store::now();
        let theirs = NodeAttempts { last: Some(attempt("b", &now, AttemptKind::NotUpgrade)), last_failure: Some(attempt("b", &now, AttemptKind::NotUpgrade)) };
        t.remote.lock().unwrap().insert("b".into(), Presence { at: Instant::now(), tunnels: HashMap::new(), attempts: HashMap::from([("tun".to_string(), theirs)]) });
        let all = t.attempts("tun");
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!(all[0].last.as_ref().unwrap().node, "b");
    }

    #[test]
    fn connections_arriving_at_once_still_get_only_max_per_node_places() {
        let t = Tunnels::default();
        // all accepted before any is held: the places count, not only the held ones
        for _ in 0..MAX_PER_NODE {
            assert!(t.reserve("tun"));
        }
        assert!(!t.reserve("tun"), "a fifth at the same moment is refused");
        assert!(t.reserve("other"), "per tunnel");
        t.release("tun");
        assert!(t.reserve("tun"), "a place given back is free again");
        assert!(!t.reserve("tun"));
        for _ in 0..MAX_PER_NODE {
            t.release("tun");
        }
        t.release("tun");
        assert!(t.pending.lock().unwrap().get("tun").is_none(), "nothing left over");
    }

    #[test]
    fn signatures_verify_only_what_was_signed() {
        let t = Tunnels::default();
        t.set_secret("fleet-token-example");
        let key = t.key.get().unwrap();
        let sig = sign(key, &["relay", "abc", "1", "GET", "a.example.com", "/"]);
        assert!(verify(key, &["relay", "abc", "1", "GET", "a.example.com", "/"], &sig));
        assert!(!verify(key, &["relay", "abc", "1", "GET", "a.example.com", "/x"], &sig), "another path");
        assert!(!verify(key, &["relay", "abd", "1", "GET", "a.example.com", "/"], &sig), "another tunnel");
        assert!(!verify(key, &["relay", "abc", "1", "GET", "a.example.com", "/"], "zz"), "not hex");
        assert!(!verify(key, &["relay", "abc", "1", "GET", "a.example.com", "/"], ""));
        let other = Tunnels::default();
        other.set_secret("another-fleet");
        assert!(!verify(other.key.get().unwrap(), &["relay", "abc", "1", "GET", "a.example.com", "/"], &sig), "another fleet's key");
    }

    #[test]
    fn the_breaker_holds_for_its_time_and_failures_bar_an_address() {
        let t = Tunnels::default();
        assert!(!t.tripped("z|a.example.com"));
        t.trip("z|a.example.com");
        assert!(t.tripped("z|a.example.com") && !t.tripped("z|b.example.com"));
        t.breaker.lock().unwrap().insert("z|a.example.com".into(), Instant::now() - Duration::from_secs(1));
        assert!(!t.tripped("z|a.example.com"), "and then the origin is tried again");
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        for _ in 0..MAX_FAILS - 1 {
            t.failed(ip);
        }
        assert!(!t.barred(ip));
        t.failed(ip);
        assert!(t.barred(ip) && !t.barred("192.0.2.8".parse().unwrap()));
        t.failures.lock().unwrap().get_mut(&ip).unwrap().0 = Instant::now() - FAIL_WINDOW;
        assert!(!t.barred(ip), "the window passes");
    }

    #[test]
    fn failures_of_an_ipv6_client_count_by_its_64_and_stay_bounded() {
        let t = Tunnels::default();
        // one /64, a different address each time: one count
        for i in 0..MAX_FAILS {
            t.failed(format!("2001:db8:1:2::{:x}", i + 1).parse().unwrap());
        }
        assert!(t.barred("2001:db8:1:2:ffff::9".parse().unwrap()), "any address of the /64");
        assert!(!t.barred("2001:db8:1:3::1".parse().unwrap()), "the next /64 is another client");
        // full of addresses all still counting: a new one is not added
        {
            let mut f = t.failures.lock().unwrap();
            for i in 0..MAX_FAILING as u32 {
                f.insert(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)), (Instant::now(), 1));
            }
        }
        let before = t.failures.lock().unwrap().len();
        t.failed("192.0.2.200".parse().unwrap());
        assert_eq!(t.failures.lock().unwrap().len(), before, "bounded");
        // an address already counted still is
        t.failed("10.0.0.1".parse().unwrap());
        assert_eq!(t.failures.lock().unwrap()[&"10.0.0.1".parse::<IpAddr>().unwrap()].1, 2);
        // once their window is over, they make room
        for v in t.failures.lock().unwrap().values_mut() {
            v.0 = Instant::now() - FAIL_WINDOW;
        }
        t.failed("192.0.2.200".parse().unwrap());
        assert_eq!(t.failures.lock().unwrap().len(), 1);
    }

    #[test]
    fn fallback_takes_failures_to_connect_not_answers() {
        use crate::edge::upstream::UpstreamError as U;
        assert!(falls_back(&U::Down("connection refused".into()), true, false));
        assert!(falls_back(&U::Tls("bad certificate".into()), true, false));
        assert!(falls_back(&U::Timeout, true, false));
        assert!(!falls_back(&U::Timeout, false, true), "the answer was slow: the request may have been processed");
        assert!(falls_back(&U::Lost("connection closed before message completed".into()), true, true));
        assert!(!falls_back(&U::Lost("connection reset by peer".into()), true, false), "a POST may have been carried out");
        assert!(!falls_back(&U::Other("invalid header".into()), true, true));
        assert_eq!(websocket_accept(b"dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "RFC 6455's example");
        let mut h = HeaderMap::new();
        h.insert("fucf-tunnel-relay", HeaderValue::from_static("x"));
        h.insert("fucf-tunnel-control", HeaderValue::from_static("config"));
        h.insert("x-other", HeaderValue::from_static("y"));
        strip_protocol_headers(&mut h);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn presence_warns_only_once_it_has_failed_for_a_minute() {
        let mut failing = HashMap::new();
        let t0 = Instant::now();
        let s = |secs: u64| t0 + Duration::from_secs(secs);
        // a roll-out: a few seconds refused, then back; nothing said
        assert_eq!(presence_step(&mut failing, "us3", true, s(0)), PresenceSay::Quiet);
        assert_eq!(presence_step(&mut failing, "us3", true, s(5)), PresenceSay::Quiet);
        assert_eq!(presence_step(&mut failing, "us3", false, s(10)), PresenceSay::Quiet);
        assert!(failing.is_empty());
        // down for good: warned once past a minute, not again for 10 minutes
        for at in (0..60).step_by(5) {
            assert_eq!(presence_step(&mut failing, "us2", true, s(100 + at)), PresenceSay::Quiet);
        }
        assert_eq!(presence_step(&mut failing, "us2", true, s(160)), PresenceSay::Warn(Duration::from_secs(60)));
        assert_eq!(presence_step(&mut failing, "us2", true, s(165)), PresenceSay::Quiet);
        assert_eq!(presence_step(&mut failing, "us2", true, s(760)), PresenceSay::Warn(Duration::from_secs(660)));
        // and said when it reaches it again
        assert_eq!(presence_step(&mut failing, "us2", false, s(770)), PresenceSay::Back);
        assert_eq!(presence_step(&mut failing, "us2", false, s(775)), PresenceSay::Quiet);
    }

    #[test]
    fn presence_failures_far_apart_do_not_add_up_to_a_warning() {
        let mut failing = HashMap::new();
        let t0 = Instant::now();
        let s = |secs: u64| t0 + Duration::from_secs(secs);
        // one refused send now and then (no sends in between): never a minute in a row
        for at in [0, 40, 80, 120, 200] {
            assert_eq!(presence_step(&mut failing, "jp2", true, s(at)), PresenceSay::Quiet);
        }
    }
}
