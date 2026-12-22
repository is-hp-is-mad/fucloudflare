//! The tunnel client: `fucf tunnel run --token <TOKEN>`.
//!
//! It keeps up to [`Options::connections`] connections to edge nodes, each
//! one TLS 1.3 to port 443 under the token's host name, opened with a
//! request shaped like a WebSocket upgrade. Over each, the edge asks with
//! HTTP/2 and this side answers: by the ingress rules the edge sends down
//! the connection, else by `--url`. It opens nothing of a node's own (no
//! store, no DNS, no listeners).
//!
//! Which nodes ([`super::select`]): every [`Options::probe_every`] each node
//! it knows of is measured ([`super::PROBE_PATH`]); a connection goes to the
//! best node no other one holds, moves at once when its node goes down and
//! after a while when another is clearly better (the new connection is up
//! before the old one is let go), and a connection that lasted and then
//! drops is opened again at once, elsewhere. The nodes it learned are kept
//! in the state directory for the next start.
//!
//! Updates ([`super::update`]): with a state directory and the release key,
//! it takes the binary the fleet agrees on from a node, on trial.

use super::select::{Move, Selector};
use super::update::{self, Decision, Facts, Offer, Tracker};
use super::{route, validate_ingress, IngressRule, ProbeAnswer, Service, Token, CLIENT_HEADER, CONNECT_PATH, CONTROL_HEADER, EDGES_HEADER, EXE_HEADER, FEATURES_HEADER, NODES_HEADER, NODE_HEADER, PROBE_PATH, RELEASE_PATH};
use crate::edge::upstream::{Target, Tls, Upstream};
use crate::release::Updater;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};

use crate::edge::Body;

/// At most this many connections (`--edge-connections`).
pub const MAX_CONNECTIONS: usize = 8;
/// The first wait before connecting again, doubled up to [`MAX_BACKOFF`].
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A connection that lasted this long is opened again at once when it drops,
/// and starts the waits over.
const STABLE: Duration = Duration::from_secs(60);
/// HTTP/2 pings, and how long an answer to one may take.
const PING_EVERY: Duration = Duration::from_secs(15);
const PING_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection that is let go (its slot moved) has this long for the requests on it.
const DRAIN: Duration = Duration::from_secs(30);
/// Before a new binary takes over, the connections have this long to end.
const DRAIN_FOR_UPDATE: Duration = Duration::from_secs(5);
/// A binary that could not be fetched is tried again after this long.
const FETCH_AGAIN: Duration = Duration::from_secs(600);
/// A probe takes at most this long.
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
/// At most this many nodes are remembered and measured.
const MAX_NODES: usize = 32;

/// How the client runs.
#[derive(Clone)]
pub struct Options {
    pub token: Token,
    /// `--url`: the service that takes what no ingress rule from the edge takes.
    pub url: Option<String>,
    /// `--edge`: these addresses (`ip`, `ip:port`, `[ip6]:port`) in place of
    /// the token's host name and the nodes the edge names.
    pub edges: Vec<String>,
    /// How many connections to keep, to different nodes (1 to [`MAX_CONNECTIONS`]).
    pub connections: usize,
    /// The port of addresses that name none (443).
    pub port: u16,
    /// TLS to the edge; none: TLS 1.3 checked against the public roots.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// Where the nodes it learned are kept for the next start.
    pub state_dir: Option<PathBuf>,
    /// What takes the fleet's releases (see [`super::update`]), or why nothing does.
    pub updater: Result<Arc<Updater>, &'static str>,
    /// How often each node is measured.
    pub probe_every: Duration,
    /// How long a release must have been the fleet's before it is taken.
    pub soak: Duration,
    /// Set once a connection got its configuration (what a new binary's trial asks).
    pub configured: Arc<AtomicBool>,
    /// Turn into a release once it is installed (tests: stop there instead).
    pub relaunch: bool,
}

impl Options {
    /// The defaults, for `token`: no `--url`, the edge's own nodes, two connections.
    pub fn new(token: Token) -> Options {
        Options {
            token,
            url: None,
            edges: Vec::new(),
            connections: 2,
            port: 443,
            tls: None,
            state_dir: None,
            updater: Err("updates are not set up"),
            probe_every: super::select::PROBE_EVERY,
            soak: update::SOAK,
            configured: Arc::new(AtomicBool::new(false)),
            relaunch: true,
        }
    }
}

/// The nodes the client knows of.
#[derive(Default)]
struct Nodes {
    /// What the token's host name resolved to last.
    resolved: Vec<SocketAddr>,
    /// Named by an edge (or remembered from before), with their names.
    named: Vec<(String, SocketAddr)>,
    /// Named by an edge before nodes had names in the tunnel's protocol.
    bare: Vec<SocketAddr>,
}

/// Where updates stand.
#[derive(Default)]
struct UpdateState {
    tracker: Tracker,
    last: Option<Decision>,
    busy: bool,
    /// The last attempt failed: why, and when.
    failed: Option<(String, Instant)>,
}

/// What the connections share.
struct Shared {
    opts: Options,
    /// The fallback service of `--url`, parsed.
    url: Option<Service>,
    /// The rules the edge sent last.
    ingress: RwLock<Vec<IngressRule>>,
    /// The panel's switch, as the edge sent it last (nodes before it send nothing: on).
    follow: AtomicBool,
    nodes: Mutex<Nodes>,
    selector: Mutex<Selector>,
    /// Addresses a connection is open (or opening) to.
    busy: Mutex<HashSet<SocketAddr>>,
    /// Per slot: the node its connection is open to, and since when.
    slots: Mutex<Vec<Option<(SocketAddr, Instant)>>>,
    /// Per slot: where the probes say it should go.
    moves: Vec<mpsc::Sender<Move>>,
    upstream: Upstream,
    tls: Arc<rustls::ClientConfig>,
    /// Addresses whose last connection failed, and when: tried after the others.
    failed: Mutex<HashMap<SocketAddr, Instant>>,
    /// What the last lookup of the token's host name gave, to log only changes.
    looked_up: Mutex<Option<Result<Vec<SocketAddr>, String>>>,
    /// The first probe round is done.
    probed: watch::Sender<bool>,
    /// A new binary is about to take over: connections end, none opens.
    leaving: watch::Sender<bool>,
    update: Mutex<UpdateState>,
}

impl Shared {
    /// The digest of the running binary, when updates are set up (else not worth reading it).
    fn exe(&self) -> Option<&str> {
        self.opts.updater.as_ref().ok().map(|u| u.own()).filter(|e| !e.is_empty())
    }

    /// The name of a node, else its address.
    fn name_of(&self, addr: &SocketAddr) -> String {
        self.selector.lock().unwrap().stats(addr).and_then(|s| s.name.clone()).unwrap_or_else(|| addr.to_string())
    }
}

/// An address whose connection failed within this long goes after the others.
const SHUN: Duration = Duration::from_secs(120);

/// Where a connection failed, for the log: each has its own causes (see the
/// tunnel section of the README, 排错).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The token's host name did not resolve.
    Dns,
    /// No TCP connection to the address.
    Tcp,
    /// TLS to the address did not work out.
    Tls,
    /// The connect request got no answer, or one that was not HTTP.
    Http,
    /// Something answered, not with the upgrade.
    Refused,
    /// The edge asked for a browser check.
    Challenged,
    /// The upgrade came, then the tunnel's HTTP/2 failed or ended.
    Tunnel,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Dns => "dns",
            Stage::Tcp => "tcp",
            Stage::Tls => "tls",
            Stage::Http => "http",
            Stage::Refused => "refused",
            Stage::Challenged => "challenged",
            Stage::Tunnel => "tunnel",
        }
    }
}

/// A failed connection: where, and why with what to do about it.
#[derive(Debug)]
pub struct Failure {
    pub stage: Stage,
    pub why: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stage={} {}", self.stage.name(), self.why)
    }
}

fn fail(stage: Stage, why: impl Into<String>) -> Failure {
    Failure { stage, why: why.into() }
}

/// Why TLS to the edge failed, in words that say where to look.
pub fn explain_tls(e: &std::io::Error, host: &str) -> String {
    use rustls::{CertificateError, Error as E};
    let inner = e.get_ref().and_then(|i| i.downcast_ref::<E>());
    match inner {
        Some(E::InvalidCertificate(CertificateError::Expired)) => "the certificate shown has expired (or this machine's clock is ahead: check it)".into(),
        Some(E::InvalidCertificate(CertificateError::NotValidYet)) => "the certificate shown is not valid yet (this machine's clock is behind: check it)".into(),
        Some(E::InvalidCertificate(CertificateError::NotValidForName)) | Some(E::InvalidCertificate(CertificateError::NotValidForNameContext { .. })) => {
            format!("the certificate shown is not for {host}: what answers at this address does not serve {host} (a front such as HAProxy or Caddy sending this name elsewhere, or the wrong address)")
        }
        Some(E::InvalidCertificate(CertificateError::UnknownIssuer)) => {
            "the certificate shown is not from a public CA: something on the way intercepts TLS (a proxy or firewall of this network), or the address is not an edge node".into()
        }
        Some(E::AlertReceived(alert)) => format!("the server ended TLS with the alert {alert:?}: it does not serve {host} with TLS 1.3 (an old front, or not an edge node)"),
        Some(E::PeerIncompatible(p)) => format!("the server's TLS does not fit this client ({p:?}): the tunnel takes TLS 1.3"),
        Some(other) => format!("TLS failed: {other}"),
        None if e.kind() == std::io::ErrorKind::UnexpectedEof || e.kind() == std::io::ErrorKind::ConnectionReset => {
            format!("the connection was closed during TLS: whatever answers at this address took TCP and dropped TLS for {host} (a front not passing this name on, or a firewall that filters TLS by name)")
        }
        None => format!("TLS failed: {e}"),
    }
}

/// Why the edge's answer to the connect request was not the upgrade.
pub fn explain_refusal(status: StatusCode, headers: &HeaderMap, body: &[u8], host: &str) -> Failure {
    let server = headers.get(header::SERVER).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let fucf = server.eq_ignore_ascii_case("fucf") || headers.contains_key("fucf-ray");
    let snippet: String = String::from_utf8_lossy(&body[..body.len().min(200)]).chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_string();
    let said = if snippet.is_empty() { String::new() } else { format!(" (it said: {snippet})") };
    if headers.get("fcf-mitigated").and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("challenge")) {
        return fail(Stage::Challenged, format!("the edge answered {status} with a browser check: a security rule of the zone of {host} challenges this request; the tunnel's connect request should never be (update the node), or make the zone's rules skip /cdn-cgi/tunnel/connect"));
    }
    if status == StatusCode::TOO_MANY_REQUESTS && fucf {
        return fail(Stage::Refused, format!("the node already holds {} connections of this tunnel: another client runs with the same token", crate::edge::tunnel::MAX_PER_NODE));
    }
    if !fucf {
        let who = if server.is_empty() { "a server that is not fucf".to_string() } else { format!("'{server}', not fucf") };
        return fail(Stage::Refused, format!("{who} answered {status}{said}: whatever holds this address does not pass {host} on to fucf (a front such as Caddy, nginx or HAProxy), or it is not an edge node"));
    }
    if status.is_redirection() {
        let to = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("?");
        return fail(Stage::Refused, format!("fucf answered {status} to {to}: the request reached it without TLS (a front ending TLS and passing plain HTTP on)"));
    }
    if status == StatusCode::NOT_FOUND {
        return fail(
            Stage::Refused,
            "fucf refused the tunnel (it answers as for an unknown path, on purpose): a wrong or rotated token, a deleted tunnel, this address barred for 10 minutes after 20 failures, or the request did not reach fucf as TLS + an HTTP/1.1 upgrade (a front in between); the panel's 隧道 > 连接记录 says which when the token names a tunnel".to_string(),
        );
    }
    fail(Stage::Refused, format!("fucf answered {status}{said} instead of the upgrade: a rule of the zone of {host} (firewall, rate limit, Access) takes the connect request, or the node is updating"))
}


/// TLS 1.3 only, the public roots, HTTP/1.1 offered (as a browser opening a WebSocket would).
fn default_tls() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// An address as `--edge` or the edge names it, with `port` when it has none.
pub fn parse_addr(raw: &str, port: u16) -> Option<SocketAddr> {
    let raw = raw.trim();
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Some(addr);
    }
    let bare = raw.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, port))
}

/// Run until the process ends: keep the connections up, answer through them.
pub async fn run(opts: Options) -> anyhow::Result<()> {
    let url = match &opts.url {
        Some(u) => match Service::parse(u).map_err(anyhow::Error::msg)? {
            s @ Service::Http { .. } => Some(s),
            Service::Status(_) => anyhow::bail!("--url takes http://host[:port] or https://host[:port]"),
        },
        None => None,
    };
    for e in &opts.edges {
        parse_addr(e, opts.port).ok_or_else(|| anyhow::anyhow!("--edge '{e}' is not an address (ip, ip:port or [ip6]:port)"))?;
    }
    let tls = match &opts.tls {
        Some(t) => t.clone(),
        None => default_tls()?,
    };
    let connections = opts.connections.clamp(1, MAX_CONNECTIONS);
    let (moves, receivers): (Vec<_>, Vec<_>) = (0..connections).map(|_| mpsc::channel(4)).unzip();
    let mut nodes = Nodes::default();
    let mut selector = Selector::default();
    if opts.edges.is_empty() {
        nodes.named = remembered(opts.state_dir.as_deref(), opts.port);
        for (name, addr) in &nodes.named {
            selector.name(*addr, name);
        }
    }
    match &opts.updater {
        Ok(u) => tracing::info!(exe = %short(u.own()), "tunnel client follows the fleet's releases (unless the panel turns it off for this tunnel)"),
        Err(why) => tracing::info!("tunnel client does not update itself: {why}"),
    }
    let shared = Arc::new(Shared {
        opts,
        url,
        ingress: RwLock::new(Vec::new()),
        follow: AtomicBool::new(true),
        nodes: Mutex::new(nodes),
        selector: Mutex::new(selector),
        busy: Mutex::new(HashSet::new()),
        slots: Mutex::new(vec![None; connections]),
        moves,
        upstream: Upstream::new()?,
        tls,
        failed: Mutex::new(Default::default()),
        looked_up: Mutex::new(None),
        probed: watch::channel(false).0,
        leaving: watch::channel(false).0,
        update: Mutex::default(),
    });
    tokio::spawn(probe_loop(shared.clone()));
    let mut slots = Vec::new();
    for (slot, moves) in receivers.into_iter().enumerate() {
        slots.push(tokio::spawn(keep_up(shared.clone(), slot, moves)));
    }
    for s in slots {
        let _ = s.await;
    }
    Ok(())
}

/// The first 12 hex digits of a digest, as releases are named.
fn short(exe: &str) -> &str {
    &exe[..exe.len().min(12)]
}

/// The nodes remembered from before (`<state dir>/nodes.json`).
fn remembered(dir: Option<&std::path::Path>, port: u16) -> Vec<(String, SocketAddr)> {
    #[derive(serde::Deserialize)]
    struct Kept {
        node: String,
        addr: String,
    }
    let Some(dir) = dir else { return Vec::new() };
    let kept: Vec<Kept> = std::fs::read(dir.join("nodes.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    kept.into_iter().filter_map(|k| Some((k.node, parse_addr(&k.addr, port)?))).take(MAX_NODES).collect()
}

fn remember(dir: Option<&std::path::Path>, named: &[(String, SocketAddr)]) {
    let Some(dir) = dir else { return };
    let list: Vec<serde_json::Value> = named.iter().map(|(n, a)| serde_json::json!({ "node": n, "addr": a.to_string() })).collect();
    let (path, tmp) = (dir.join("nodes.json"), dir.join("nodes.json.tmp"));
    let written = std::fs::create_dir_all(dir).and_then(|_| std::fs::write(&tmp, serde_json::to_vec(&list).unwrap_or_default())).and_then(|_| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        tracing::debug!("cannot keep the nodes in {}: {e}", path.display());
    }
}

/// Every address to measure and connect to: the `--edge` ones, else the
/// token's host name's and the nodes named.
fn candidates(shared: &Shared) -> Vec<SocketAddr> {
    let opts = &shared.opts;
    let fixed: Vec<SocketAddr> = opts.edges.iter().filter_map(|e| parse_addr(e, opts.port)).collect();
    if !fixed.is_empty() {
        return fixed;
    }
    let nodes = shared.nodes.lock().unwrap();
    let mut seen = HashSet::new();
    nodes.resolved.iter().chain(nodes.named.iter().map(|(_, a)| a)).chain(&nodes.bare).copied().filter(|a| seen.insert(*a)).take(MAX_NODES).collect()
}

/// Look the token's host name up (logging only changes).
async fn resolve(shared: &Shared) {
    let opts = &shared.opts;
    let host = opts.token.host.as_str();
    let found = match tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, opts.port))).await {
        Ok(Ok(found)) => {
            let found: Vec<SocketAddr> = found.collect();
            if found.is_empty() { Err("no addresses".to_string()) } else { Ok(found) }
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out after 10 s".to_string()),
    };
    let others = !shared.nodes.lock().unwrap().named.is_empty();
    let mut last = shared.looked_up.lock().unwrap();
    if last.as_ref() != Some(&found) {
        match &found {
            Ok(addrs) => tracing::info!(host, addresses = %addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(","), "tunnel edge host name resolved"),
            Err(e) => tracing::warn!(
                host,
                "tunnel connection failed: {}",
                fail(Stage::Dns, format!("{host} does not resolve ({e}): check this machine's DNS, or give edge addresses with --edge{}", if others { " (the nodes an edge named are tried meanwhile)" } else { "" }))
            ),
        }
        *last = Some(found.clone());
    }
    if let Ok(addrs) = found {
        shared.nodes.lock().unwrap().resolved = addrs;
    }
}

/// Until the flag behind `rx` is set (or its sender is gone).
async fn until_set(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|set| *set).await;
}

/// A connection being served.
struct Serving {
    addr: SocketAddr,
    since: Instant,
    stop: Option<oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<Result<(), Failure>>,
}

impl Serving {
    /// Let it go: no new requests, those on it may finish (see [`DRAIN`]).
    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// One connection slot: connect to the best free node, serve until the
/// connection ends or the slot is told to move, again.
async fn keep_up(shared: Arc<Shared>, slot: usize, mut moves: mpsc::Receiver<Move>) {
    // the first probe round says which nodes are best: a moment for it
    let _ = tokio::time::timeout(Duration::from_secs(3), until_set(&mut shared.probed.subscribe())).await;
    let mut leaving = shared.leaving.subscribe();
    let mut backoff = MIN_BACKOFF;
    let mut current: Option<Serving> = None;
    loop {
        let left = *leaving.borrow();
        if left {
            if let Some(mut c) = current.take() {
                c.stop();
                let _ = c.done.await;
            }
            return;
        }
        let Some(cur) = current.as_mut() else {
            match open_next(&shared, slot).await {
                Some(Ok(serving)) => current = Some(serving),
                Some(Err(())) => {
                    tokio::time::sleep(jittered(backoff)).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
                // nothing free to connect to (yet): the first connection names other nodes
                None => tokio::time::sleep(jittered(Duration::from_secs(5))).await,
            }
            continue;
        };
        tokio::select! {
            ended = &mut cur.done => {
                let (addr, lasted) = (cur.addr, cur.since.elapsed());
                current = None;
                {
                    let mut slots = shared.slots.lock().unwrap();
                    if slots[slot].is_some_and(|(a, _)| a == addr) {
                        slots[slot] = None;
                    }
                }
                match ended.unwrap_or_else(|e| Err(fail(Stage::Tunnel, format!("the connection's task ended: {e}")))) {
                    Ok(()) => {
                        shared.failed.lock().unwrap().remove(&addr);
                        tracing::info!(edge = %addr, node = %shared.name_of(&addr), "tunnel connection closed by the edge (it restarts, updates, or the token was rotated)");
                    }
                    Err(e) => {
                        shared.failed.lock().unwrap().insert(addr, Instant::now());
                        shared.selector.lock().unwrap().failed(addr);
                        tracing::warn!(edge = %addr, node = %shared.name_of(&addr), lasted_secs = lasted.as_secs(), "tunnel connection lost: {e}");
                    }
                }
                if lasted >= STABLE {
                    // it had worked: open one again at once, on the best node left
                    backoff = MIN_BACKOFF;
                } else {
                    tokio::time::sleep(jittered(backoff)).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
            Some(m) = moves.recv() => {
                let to = m.to();
                if to == cur.addr || !shared.busy.lock().unwrap().insert(to) {
                    continue;
                }
                let from = cur.addr;
                match open(&shared, to).await {
                    Ok(opened) => {
                        let mut old = current.replace(serve(shared.clone(), slot, to, opened)).expect("a connection");
                        match m {
                            Move::Failover(_) => tracing::warn!(from = %shared.name_of(&from), to = %shared.name_of(&to), "tunnel connection moved: its node is down"),
                            Move::Better(_) => tracing::info!(from = %shared.name_of(&from), to = %shared.name_of(&to), "tunnel connection moved to a node that has been clearly faster"),
                        }
                        old.stop();
                        tokio::spawn(async move {
                            let _ = old.done.await;
                        });
                    }
                    Err(e) => {
                        shared.busy.lock().unwrap().remove(&to);
                        shared.failed.lock().unwrap().insert(to, Instant::now());
                        shared.selector.lock().unwrap().failed(to);
                        tracing::warn!(edge = %to, node = %shared.name_of(&to), "tunnel connection failed (staying on {}): {e}", shared.name_of(&from));
                    }
                }
            }
            _ = until_set(&mut leaving) => {}
        }
    }
}

/// Open a connection on the best node free for `slot`: `None` when there is none.
async fn open_next(shared: &Arc<Shared>, slot: usize) -> Option<Result<Serving, ()>> {
    let mut cands = candidates(shared);
    if cands.is_empty() && shared.opts.edges.is_empty() {
        resolve(shared).await;
        cands = candidates(shared);
    }
    let addr = {
        let mut busy = shared.busy.lock().unwrap();
        let failed = shared.failed.lock().unwrap();
        let recent = |a: &SocketAddr| failed.get(a).is_some_and(|at| at.elapsed() < SHUN);
        let addr = shared.selector.lock().unwrap().pick(&cands, &busy, recent)?;
        busy.insert(addr);
        addr
    };
    Some(match open(shared, addr).await {
        Ok(opened) => Ok(serve(shared.clone(), slot, addr, opened)),
        Err(e) => {
            shared.busy.lock().unwrap().remove(&addr);
            shared.failed.lock().unwrap().insert(addr, Instant::now());
            shared.selector.lock().unwrap().failed(addr);
            tracing::warn!(edge = %addr, node = %shared.name_of(&addr), "tunnel connection failed: {e}");
            Err(())
        }
    })
}

/// TCP and TLS to `addr` under the token's host name: the stream, and how
/// long TCP took to connect (in milliseconds).
async fn dial(shared: &Shared, addr: SocketAddr, wait: Duration) -> Result<(tokio_rustls::client::TlsStream<tokio::net::TcpStream>, u32), Failure> {
    let host_name = shared.opts.token.host.as_str();
    let started = Instant::now();
    let secs = wait.as_secs();
    let tcp = match tokio::time::timeout(wait, tokio::net::TcpStream::connect(addr)).await {
        Err(_) => return Err(fail(Stage::Tcp, format!("no TCP connection within {secs} s: the node is down or its port is filtered (a firewall here, there, or this network blocks the port)"))),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err(fail(Stage::Tcp, format!("connection refused: nothing listens on {addr} (fucf not running there, or the wrong port)"))),
        Ok(Err(e)) => return Err(fail(Stage::Tcp, format!("cannot connect: {e} (no route: this network or the node has no IPv{} route?)", if addr.is_ipv6() { 6 } else { 4 }))),
        Ok(Ok(tcp)) => tcp,
    };
    let rtt = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX).max(1);
    let _ = tcp.set_nodelay(true);
    let name = rustls::pki_types::ServerName::try_from(shared.opts.token.host.clone()).map_err(|_| fail(Stage::Tls, format!("the token's host name '{host_name}' is not a valid server name: make a new token")))?;
    match tokio::time::timeout(wait, tokio_rustls::TlsConnector::from(shared.tls.clone()).connect(name, tcp)).await {
        Err(_) => Err(fail(
            Stage::Tls,
            format!("TLS handshake timed out ({secs} s): the node took TCP but did not answer TLS for {host_name}: fucf there is hung or overloaded, or a front holds this name and does not pass it on"),
        )),
        Ok(Err(e)) => Err(fail(Stage::Tls, explain_tls(&e, host_name))),
        Ok(Ok(tls)) => Ok((tls, rtt)),
    }
}

/// The `Host` of requests to the edge.
fn host_header(opts: &Options) -> String {
    if opts.port == 443 { opts.token.host.clone() } else { format!("{}:{}", opts.token.host, opts.port) }
}

/// `GET path` of the node at `addr` with the token, on a connection of its
/// own: the TCP time (ms), the status, the headers and at most `limit` bytes.
async fn get(shared: &Shared, addr: SocketAddr, path: &str, limit: usize, wait: Duration) -> Result<(u32, StatusCode, HeaderMap, Bytes), String> {
    let exchange = async {
        let (tls, rtt) = dial(shared, addr, wait.min(Duration::from_secs(10))).await.map_err(|e| e.to_string())?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls)).await.map_err(|e| format!("HTTP/1.1 over TLS did not start: {e}"))?;
        let driver = tokio::spawn(conn);
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, host_header(&shared.opts))
            .header(header::AUTHORIZATION, format!("Bearer {}", shared.opts.token.encode()))
            .header(CLIENT_HEADER, concat!("fucf/", env!("CARGO_PKG_VERSION")))
            .body(Full::new(Bytes::new()))
            .map_err(|e| e.to_string())?;
        let result = async {
            let resp = sender.send_request(req).await.map_err(|e| format!("the request failed: {e}"))?;
            let (parts, body) = resp.into_parts();
            let body = http_body_util::Limited::new(body, limit).collect().await.map_err(|e| format!("the answer did not arrive whole: {e}"))?.to_bytes();
            Ok::<_, String>((rtt, parts.status, parts.headers, body))
        }
        .await;
        driver.abort();
        result
    };
    tokio::time::timeout(wait, exchange).await.map_err(|_| format!("no whole answer within {} s", wait.as_secs()))?
}

/// What opening a connection gave.
struct Opened {
    io: hyper::upgrade::Upgraded,
    /// The HTTP/1.1 connection the upgrade came over.
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}

/// Dial `addr` and open the tunnel; learn the nodes the edge names.
async fn open(shared: &Arc<Shared>, addr: SocketAddr) -> Result<Opened, Failure> {
    let opts = &shared.opts;
    let host_name = opts.token.host.as_str();
    let (tls, _) = dial(shared, addr, Duration::from_secs(10)).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls)).await.map_err(|e| fail(Stage::Http, format!("HTTP/1.1 over TLS did not start: {e}")))?;
    let driver = tokio::spawn(conn.with_upgrades());
    let key = websocket_key();
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(CONNECT_PATH)
        .header(header::HOST, host_header(opts))
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &key)
        .header(header::AUTHORIZATION, format!("Bearer {}", opts.token.encode()))
        .header(CLIENT_HEADER, concat!("fucf/", env!("CARGO_PKG_VERSION")))
        .header(FEATURES_HEADER, "status");
    if let Some(exe) = shared.exe() {
        req = req.header(EXE_HEADER, exe);
    }
    let req = req.body(Full::new(Bytes::new())).map_err(|e| fail(Stage::Http, format!("cannot make the connect request: {e}")))?;
    let resp = match tokio::time::timeout(Duration::from_secs(15), sender.send_request(req)).await {
        Err(_) => {
            driver.abort();
            return Err(fail(Stage::Http, "the edge did not answer the connect request within 15 s (the node is hung or overloaded)"));
        }
        Ok(Err(e)) => {
            driver.abort();
            return Err(fail(Stage::Http, format!("the connect request failed: {e} (the connection was closed: a front dropped it, or the node restarted)")));
        }
        Ok(Ok(resp)) => resp,
    };
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (parts, body) = resp.into_parts();
        let body = tokio::time::timeout(Duration::from_secs(5), http_body_util::Limited::new(body, 4096).collect()).await.ok().and_then(Result::ok).map(|b| b.to_bytes()).unwrap_or_default();
        driver.abort();
        return Err(explain_refusal(parts.status, &parts.headers, &body, host_name));
    }
    let accepted = resp.headers().get("sec-websocket-accept").and_then(|v| v.to_str().ok()) == Some(websocket_accept(&key).as_str());
    if !accepted {
        driver.abort();
        return Err(fail(Stage::Refused, "the answer is an upgrade, but not to this request (a proxy on the way answered it itself)"));
    }
    learn_nodes(shared, addr, resp.headers());
    let io = hyper::upgrade::on(resp).await.map_err(|e| fail(Stage::Http, format!("the upgrade did not complete: {e}")))?;
    tracing::info!(edge = %addr, node = %shared.name_of(&addr), "tunnel connected");
    Ok(Opened { io, driver })
}

/// The nodes an edge named when it took a connection (from `addr`): kept,
/// with those named before that are still up.
fn learn_nodes(shared: &Shared, addr: SocketAddr, headers: &HeaderMap) {
    let opts = &shared.opts;
    if !opts.edges.is_empty() {
        return;
    }
    let value = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let me = value(NODE_HEADER).trim().to_string();
    let mut named: Vec<(String, SocketAddr)> = value(NODES_HEADER)
        .split(',')
        .filter_map(|pair| {
            let (name, a) = pair.split_once('=')?;
            Some((name.trim().to_string(), parse_addr(a, opts.port)?))
        })
        .filter(|(n, _)| !n.is_empty())
        .take(MAX_NODES)
        .collect();
    let bare: Vec<SocketAddr> = value(EDGES_HEADER).split(',').filter_map(|a| parse_addr(a, opts.port)).take(MAX_NODES).collect();
    let mut selector = shared.selector.lock().unwrap();
    if !me.is_empty() {
        selector.name(addr, &me);
        if !named.iter().any(|(_, a)| *a == addr) {
            named.insert(0, (me, addr));
        }
    }
    for (n, a) in &named {
        selector.name(*a, n);
    }
    let mut nodes = shared.nodes.lock().unwrap();
    if named.is_empty() {
        if !bare.is_empty() {
            nodes.bare = bare;
        }
        return;
    }
    // a node down just now is not named: kept while its probes still answer
    for (n, a) in &nodes.named {
        let up = selector.stats(a).is_some_and(|s| s.up() && s.last_ok.is_some_and(|t| t.elapsed() < Duration::from_secs(600)));
        if up && !named.iter().any(|(_, x)| x == a) && named.len() < MAX_NODES {
            named.push((n.clone(), *a));
        }
    }
    if nodes.named != named {
        remember(opts.state_dir.as_deref(), &named);
        nodes.named = named;
    }
    nodes.bare.clear();
}

/// Serve the edge's requests on an opened connection, in a task of its own.
fn serve(shared: Arc<Shared>, slot: usize, addr: SocketAddr, opened: Opened) -> Serving {
    let (stop, stopped) = oneshot::channel();
    let since = Instant::now();
    shared.slots.lock().unwrap()[slot] = Some((addr, since));
    let done = tokio::spawn(async move {
        let result = serve_h2(&shared, opened, stopped).await;
        shared.busy.lock().unwrap().remove(&addr);
        result
    });
    Serving { addr, since, stop: Some(stop), done }
}

async fn serve_h2(shared: &Arc<Shared>, opened: Opened, mut stopped: oneshot::Receiver<()>) -> Result<(), Failure> {
    let since = Instant::now();
    let service = {
        let shared = shared.clone();
        hyper::service::service_fn(move |req: Request<Incoming>| {
            let shared = shared.clone();
            async move { Ok::<_, std::convert::Infallible>(answer(&shared, req).await) }
        })
    };
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(PING_EVERY))
        .keep_alive_timeout(PING_TIMEOUT)
        .enable_connect_protocol()
        .adaptive_window(true)
        .max_concurrent_streams(1000);
    let conn = builder.serve_connection(opened.io, service);
    tokio::pin!(conn);
    let mut leaving = shared.leaving.subscribe();
    let served = tokio::select! {
        served = conn.as_mut() => served,
        drain = async {
            tokio::select! {
                Ok(()) = &mut stopped => DRAIN,
                _ = until_set(&mut leaving) => DRAIN_FOR_UPDATE,
            }
        } => {
            conn.as_mut().graceful_shutdown();
            // let go: whatever it ends with is no failure
            let _ = tokio::time::timeout(drain, conn.as_mut()).await;
            Ok(())
        }
    };
    opened.driver.abort();
    served.map_err(|e| {
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            text = format!("{text}: {s}");
            source = s.source();
        }
        let why = if e.is_timeout() || text.contains("keep-alive timed out") {
            format!("the edge stopped answering pings ({}s): the network dropped the connection (NAT timeout, Wi-Fi) or the node hung", PING_TIMEOUT.as_secs())
        } else if since.elapsed() < Duration::from_secs(10) && text.contains("connection") {
            format!("the edge ended the tunnel right after the upgrade ({text}): it did not take this client (see the panel's 隧道 > 连接记录)")
        } else {
            format!("the tunnel ended: {text}")
        };
        fail(Stage::Tunnel, why)
    })
}

/// Measure a node: the TCP time and what it answers about itself (nothing
/// from nodes before the probe); `Err` when it cannot be reached with TLS.
async fn probe(shared: &Shared, addr: SocketAddr) -> Result<(u32, Option<ProbeAnswer>), ()> {
    let (rtt, status, _, body) = get(shared, addr, PROBE_PATH, 64 << 10, PROBE_TIMEOUT).await.map_err(|_| ())?;
    let answer = if status == StatusCode::OK { serde_json::from_slice::<ProbeAnswer>(&body).ok() } else { None };
    Ok((rtt, answer))
}

/// Every [`Options::probe_every`]: measure the nodes, move connections that
/// should go elsewhere, and see about updates.
async fn probe_loop(shared: Arc<Shared>) {
    loop {
        let left = *shared.leaving.borrow();
        if left {
            return;
        }
        if shared.opts.edges.is_empty() {
            resolve(&shared).await;
        }
        let cands = candidates(&shared);
        let mut probes = tokio::task::JoinSet::new();
        for addr in cands.iter().copied() {
            let shared = shared.clone();
            probes.spawn(async move { (addr, probe(&shared, addr).await) });
        }
        let mut results = Vec::new();
        while let Some(r) = probes.join_next().await {
            if let Ok(r) = r {
                results.push(r);
            }
        }
        let now = Instant::now();
        {
            let mut selector = shared.selector.lock().unwrap();
            for (addr, result) in results {
                selector.observe(addr, result, now);
            }
            let slots = shared.slots.lock().unwrap().clone();
            let busy = shared.busy.lock().unwrap().clone();
            for (slot, held) in slots.iter().enumerate() {
                let Some((addr, since)) = held else { continue };
                if let Some(m) = selector.move_for(slot, *addr, since.elapsed(), &cands, &busy) {
                    let _ = shared.moves[slot].try_send(m);
                }
            }
        }
        shared.probed.send_replace(true);
        consider_update(&shared, &cands);
        tokio::time::sleep(jittered(shared.opts.probe_every)).await;
    }
}

/// When the file at `path` was written (Unix seconds).
fn written(path: &std::path::Path) -> Option<u64> {
    let at = std::fs::metadata(path).ok()?.modified().ok()?;
    at.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// After a probe round: decide about updates, and start one when it is time.
fn consider_update(shared: &Arc<Shared>, cands: &[SocketAddr]) {
    let updater = match &shared.opts.updater {
        Ok(u) => u.clone(),
        Err(why) => {
            shared.update.lock().unwrap().last = Some(Decision::Off(why));
            return;
        }
    };
    let up: Vec<(SocketAddr, Option<ProbeAnswer>)> = {
        let selector = shared.selector.lock().unwrap();
        cands.iter().filter_map(|a| selector.stats(a).filter(|s| s.up() && s.last_ok.is_some()).map(|s| (*a, s.answer.clone()))).collect()
    };
    let up_refs: Vec<(SocketAddr, Option<&ProbeAnswer>)> = up.iter().map(|(a, x)| (*a, x.as_ref())).collect();
    let answers: Vec<&ProbeAnswer> = up.iter().filter_map(|(_, x)| x.as_ref()).collect();
    let key = updater.key();
    let own = updater.own().to_string();
    let own_signed = key.as_deref().and_then(|k| update::own_signed(k, &own, updater.signature_of(&own).as_deref(), &answers, written(updater.launcher())));
    let rejected = updater.rejected();
    let facts = Facts { enabled: shared.follow.load(Ordering::Relaxed), key: key.as_deref(), own: &own, own_signed, rejected: &rejected, up: &up_refs, soak: shared.opts.soak };
    let mut state = shared.update.lock().unwrap();
    let decision = state.tracker.decide(&facts, Instant::now());
    if state.last.as_ref().map(Decision::summary) != Some(decision.summary()) {
        match &decision {
            Decision::Off(why) => tracing::info!("tunnel client updates: off ({why})"),
            Decision::Refused { exe, why } => tracing::info!("tunnel client updates: not taking the fleet's release {}: {why}", short(exe)),
            Decision::Soaking { exe, left } => tracing::info!("tunnel client updates: the fleet runs release {}; taking it in {} s if that holds", short(exe), left.as_secs()),
            Decision::Take(o) => tracing::info!("tunnel client updates: taking the fleet's release {} ({} of {} nodes up run it)", short(&o.exe), o.holders.len(), o.of),
            Decision::Current | Decision::NoConsensus => {}
        }
    }
    state.last = Some(decision.clone());
    let Decision::Take(offer) = decision else { return };
    let retry = state.failed.as_ref().is_none_or(|(_, at)| at.elapsed() >= FETCH_AGAIN);
    if state.busy || !retry || updater.on_trial() {
        return;
    }
    state.busy = true;
    tokio::spawn(take(shared.clone(), updater, offer));
}

/// Fetch the fleet's binary, install it on trial, and turn into it.
async fn take(shared: Arc<Shared>, updater: Arc<Updater>, offer: Offer) {
    match fetch_and_install(&shared, &updater, &offer).await {
        Ok(from) => {
            tracing::warn!(from = %from, "tunnel client: release {} is installed; starting over as it (on trial: if no connection gets its configuration in {} s, back to {})", short(&offer.exe), update::TRIAL.as_secs(), short(updater.own()));
            leave(&shared).await;
            if !shared.opts.relaunch {
                return;
            }
            let failed = tokio::task::spawn_blocking(move || updater.relaunch()).await.unwrap_or_else(|e| e.to_string());
            tracing::error!("{failed}");
            std::process::exit(1);
        }
        Err(e) => {
            tracing::warn!("tunnel client: cannot take release {}: {e} (trying again in {} min)", short(&offer.exe), FETCH_AGAIN.as_secs() / 60);
            let mut state = shared.update.lock().unwrap();
            (state.busy, state.failed) = (false, Some((e, Instant::now())));
        }
    }
}

/// Fetch `offer` from a node that runs it (the best first), check it and
/// install it as the release to run. Returns the node it came from.
async fn fetch_and_install(shared: &Shared, updater: &Arc<Updater>, offer: &Offer) -> Result<String, String> {
    let order = shared.selector.lock().unwrap().ranking(&offer.holders);
    let mut last = "no node runs it".to_string();
    for addr in order {
        let node = shared.name_of(&addr);
        let bytes = match get(shared, addr, &format!("{RELEASE_PATH}{}", offer.exe), update::MAX_BINARY, Duration::from_secs(900)).await {
            Ok((_, StatusCode::OK, _, body)) => body,
            Ok((_, status, ..)) => {
                last = format!("{node} answered {status}");
                continue;
            }
            Err(e) => {
                last = format!("{node}: {e}");
                continue;
            }
        };
        if crate::release::sha256_hex(&bytes) != offer.exe {
            last = format!("{node} sent a binary that is not the one it runs");
            continue;
        }
        let (u, exe, sig) = (updater.clone(), offer.exe.clone(), offer.signature.clone());
        tokio::task::spawn_blocking(move || u.install(&exe, &sig, &bytes).and_then(|_| u.activate(&exe))).await.map_err(|e| e.to_string())??;
        return Ok(node);
    }
    Err(last)
}

/// Let the connections go before the process turns into another binary.
async fn leave(shared: &Shared) {
    shared.leaving.send_replace(true);
    let until = Instant::now() + DRAIN_FOR_UPDATE + Duration::from_secs(1);
    while Instant::now() < until && !shared.busy.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// How the client is, for the edge to show in the panel: what it runs, its
/// connections, the nodes as measured (best first) and where updates stand.
fn status_json(shared: &Shared) -> serde_json::Value {
    let cands = candidates(shared);
    let slots = shared.slots.lock().unwrap().clone();
    let selector = shared.selector.lock().unwrap();
    let name = |a: &SocketAddr| selector.stats(a).and_then(|s| s.name.clone()).unwrap_or_else(|| a.to_string());
    let connections: Vec<serde_json::Value> = slots.iter().flatten().map(|(a, since)| serde_json::json!({ "node": name(a), "secs": since.elapsed().as_secs() })).collect();
    let held: HashSet<SocketAddr> = slots.iter().flatten().map(|(a, _)| *a).collect();
    let nodes: Vec<serde_json::Value> = selector
        .ranking(&cands)
        .iter()
        .take(MAX_NODES)
        .map(|a| {
            let s = selector.stats(a);
            serde_json::json!({
                "node": name(a),
                "up": s.is_none_or(|s| s.up()),
                "rtt_ms": s.and_then(|s| s.rtt_ms()),
                "load": s.and_then(|s| s.load()),
                "exe": s.and_then(|s| s.answer.as_ref()).map(|x| short(&x.exe).to_string()).filter(|e| !e.is_empty()),
                "connected": held.contains(a),
            })
        })
        .collect();
    drop(selector);
    let state = shared.update.lock().unwrap();
    // the panel's switch counts at once, not only from the next probe round
    let off = Decision::Off("turned off for this tunnel in the panel");
    let last = if shared.opts.updater.is_ok() && !shared.follow.load(Ordering::Relaxed) { Some(&off) } else { state.last.as_ref() };
    let (word, exe) = last.map_or(("waiting", None), Decision::summary);
    let why = match last {
        Some(Decision::Off(why)) => Some(why.to_string()),
        Some(Decision::Refused { why, .. }) => Some(why.to_string()),
        _ => None,
    };
    let left = match last {
        Some(Decision::Soaking { left, .. }) => Some(left.as_secs()),
        _ => None,
    };
    let on_trial = shared.opts.updater.as_ref().is_ok_and(|u| u.on_trial());
    serde_json::json!({
        "exe": shared.exe().map(short),
        "version": env!("CARGO_PKG_VERSION"),
        "connections": connections,
        "nodes": nodes,
        "update": {
            "state": if on_trial { "trial" } else { word },
            "release": exe.map(short),
            "why": why,
            "left_secs": left,
            "error": state.failed.as_ref().map(|(e, _)| e.clone()),
        },
    })
}

/// A random number, for the jitter of the waits.
fn random_u32() -> u32 {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 4];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    u32::from_le_bytes(b)
}

/// `base` give or take a quarter.
fn jittered(base: Duration) -> Duration {
    let ms = base.as_millis() as u64;
    let spread = ms / 2;
    Duration::from_millis(ms - ms / 4 + u64::from(random_u32()) % spread.max(1))
}

/// The `Sec-WebSocket-Key` of a connect request.
fn websocket_key() -> String {
    use base64::Engine;
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn websocket_accept(key: &str) -> String {
    use base64::Engine;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(ctx.finish())
}

fn empty() -> Body {
    Full::new(Bytes::new()).map_err(|e| match e {}).boxed()
}

fn text(status: StatusCode, body: &str) -> Response<Body> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())).map_err(|e| match e {}).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    resp
}

/// Where a request goes: the first ingress rule that takes it, else `--url`.
/// Nothing else: the host of the request's URL is never connected to.
pub fn pick(rules: &[IngressRule], url: Option<&Service>, host: &str, path: &str) -> Option<(Service, IngressRule)> {
    match route(rules, host, path) {
        Some(rule) => Some((Service::parse(&rule.service).ok()?, rule.clone())),
        None => url.map(|s| (s.clone(), IngressRule::default())),
    }
}

/// One request of the edge: its configuration, or a visitor's.
async fn answer(shared: &Shared, mut req: Request<Incoming>) -> Response<Body> {
    if req.headers().get(CONTROL_HEADER).is_some_and(|v| v == "status") {
        let mut resp = Response::new(Full::new(Bytes::from(status_json(shared).to_string())).map_err(|e| match e {}).boxed());
        resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return resp;
    }
    if req.headers().get(CONTROL_HEADER).is_some_and(|v| v == "config") {
        let body = match http_body_util::Limited::new(req.into_body(), 1 << 20).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return text(StatusCode::BAD_REQUEST, "unreadable configuration"),
        };
        #[derive(serde::Deserialize)]
        struct Config {
            ingress: Vec<IngressRule>,
            /// The panel's switch (nodes before it send none: on).
            #[serde(default = "on")]
            auto_update: bool,
        }
        fn on() -> bool {
            true
        }
        return match serde_json::from_slice::<Config>(&body).map_err(|e| e.to_string()).and_then(|c| Ok((validate_ingress(c.ingress)?, c.auto_update))) {
            Ok((rules, follow)) => {
                tracing::info!(rules = rules.len(), "tunnel configuration received");
                *shared.ingress.write().unwrap() = rules;
                shared.follow.store(follow, Ordering::Relaxed);
                shared.opts.configured.store(true, Ordering::Relaxed);
                Response::builder().status(StatusCode::NO_CONTENT).body(empty()).unwrap_or_else(|_| text(StatusCode::NO_CONTENT, ""))
            }
            Err(e) => {
                tracing::warn!("the edge sent a configuration this client does not take: {e}");
                text(StatusCode::BAD_REQUEST, &e)
            }
        };
    }
    let host = req.uri().host().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
    let path = req.uri().path().to_string();
    let picked = pick(&shared.ingress.read().unwrap(), shared.url.as_ref(), &host, &path);
    let Some((service, rule)) = picked else {
        return text(StatusCode::NOT_FOUND, "no ingress rule of this tunnel takes this host name and path\n");
    };
    let (https, svc_host, port) = match service {
        Service::Status(code) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::NOT_FOUND);
            return Response::builder().status(status).body(empty()).unwrap_or_else(|_| text(StatusCode::NOT_FOUND, ""));
        }
        Service::Http { https, host, port } => (https, host, port),
    };
    let o = &rule.origin_request;
    let target = Target {
        host: svc_host.clone(),
        alternates: Vec::new(),
        twin: None,
        port,
        tls: match (https, o.no_tls_verify) {
            (false, _) => Tls::Off,
            (true, true) => Tls::NoVerify,
            (true, false) => Tls::Verify,
        },
        sni: o.origin_server_name.clone().unwrap_or(svc_host),
        host_header: o.http_host_header.clone().unwrap_or_else(|| host.clone()),
        h2: false,
        h2_offer: false,
        block_private_ips: false,
        block_fleet: false,
        relay: Vec::new(),
        upper_tier: false,
    };
    let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    let websocket = req.method() == Method::CONNECT && req.extensions().get::<hyper::ext::Protocol>().is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"));
    let mut headers = std::mem::take(req.headers_mut());
    strip_hop_by_hop(&mut headers);
    let mut out = Request::new(empty());
    *out.uri_mut() = match pq.parse() {
        Ok(u) => u,
        Err(_) => return text(StatusCode::BAD_REQUEST, "invalid request URI"),
    };
    if websocket {
        let edge_side = hyper::upgrade::on(&mut req);
        *out.method_mut() = Method::GET;
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.entry("sec-websocket-version").or_insert(HeaderValue::from_static("13"));
        if !headers.contains_key("sec-websocket-key") {
            if let Ok(v) = HeaderValue::from_str(&websocket_key()) {
                headers.insert("sec-websocket-key", v);
            }
        }
        *out.headers_mut() = headers;
        let mut resp = match shared.upstream.send(&target, out).await {
            Ok(r) => r,
            Err(e) => return text(StatusCode::BAD_GATEWAY, &format!("the service did not answer: {e:?}")),
        };
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            if resp.status().is_success() {
                return text(StatusCode::BAD_GATEWAY, &format!("the service refused the WebSocket ({})", resp.status()));
            }
            // its own refusal (401, 404...): the visitor gets that, not a 502
            let (mut parts, body) = resp.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            return Response::from_parts(parts, body.map_err(Into::into).boxed());
        }
        let mut back = HeaderMap::new();
        for name in ["sec-websocket-accept", "sec-websocket-protocol", "sec-websocket-extensions"] {
            if let Some(v) = resp.headers().get(name) {
                back.insert(name, v.clone());
            }
        }
        let service_side = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            if let (Ok(a), Ok(b)) = tokio::join!(edge_side, service_side) {
                // a service that goes away is told to the visitor with a Close frame
                crate::edge::websocket::relay(TokioIo::new(a), TokioIo::new(b), Default::default()).await;
            }
        });
        let mut ok = Response::new(empty());
        *ok.headers_mut() = back;
        return ok;
    }
    *out.method_mut() = req.method().clone();
    *out.headers_mut() = headers;
    *out.body_mut() = req.into_body().map_err(Into::into).boxed();
    match shared.upstream.send(&target, out).await {
        Ok(resp) => {
            let (mut parts, body) = resp.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            Response::from_parts(parts, body.map_err(Into::into).boxed())
        }
        Err(e) => {
            tracing::warn!(service = %format!("{}:{}", target.host, target.port), "tunnel service unreachable: {e:?}");
            text(StatusCode::BAD_GATEWAY, "the tunnel's service did not answer\n")
        }
    }
}

/// Headers of one hop: neither HTTP/2 nor the service takes them as they are.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .collect();
    for n in named {
        headers.remove(n.as_str());
    }
    for n in ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "host"] {
        headers.remove(n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::OriginRequest;

    fn rule(hostname: &str, service: &str) -> IngressRule {
        IngressRule { hostname: hostname.into(), path: None, service: service.into(), origin_request: OriginRequest::default() }
    }

    #[test]
    fn requests_go_only_where_the_rules_or_the_url_say() {
        let rules = vec![rule("app.example.com", "http://127.0.0.1:8080"), rule("*.example.com", "http_status:418")];
        let url = Service::parse("http://127.0.0.1:9090").unwrap();
        let svc = |host: &str, url: Option<&Service>| pick(&rules, url, host, "/").map(|(s, _)| s);
        assert_eq!(svc("app.example.com", None), Some(Service::Http { https: false, host: "127.0.0.1".into(), port: 8080 }));
        assert_eq!(svc("x.example.com", None), Some(Service::Status(418)), "wildcard");
        // a name no rule takes: the URL's service, never the name itself
        assert_eq!(svc("internal.example.net", Some(&url)), Some(url.clone()));
        assert_eq!(svc("internal.example.net", None), None);
        assert_eq!(svc("169.254.169.254", None), None);
        assert_eq!(pick(&[], None, "app.example.com", "/"), None);
    }

    #[test]
    fn a_refusal_says_where_it_came_from() {
        let fucf = |extra: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            h.insert(header::SERVER, "fucf".parse().unwrap());
            for (k, v) in extra {
                h.insert(header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
            }
            h
        };
        let host = "dashboard.example.com";
        let r = explain_refusal(StatusCode::FORBIDDEN, &fucf(&[("fcf-mitigated", "challenge")]), b"", host);
        assert_eq!(r.stage, Stage::Challenged);
        let r = explain_refusal(StatusCode::NOT_FOUND, &fucf(&[]), b"not found", host);
        assert!(r.why.contains("token"), "{}", r.why);
        let r = explain_refusal(StatusCode::TOO_MANY_REQUESTS, &fucf(&[]), b"", host);
        assert!(r.why.contains("same token"), "{}", r.why);
        let r = explain_refusal(StatusCode::MOVED_PERMANENTLY, &fucf(&[("location", "https://x/")]), b"", host);
        assert!(r.why.contains("without TLS"), "{}", r.why);
        let mut caddy = HeaderMap::new();
        caddy.insert(header::SERVER, "Caddy".parse().unwrap());
        let r = explain_refusal(StatusCode::NOT_FOUND, &caddy, b"", host);
        assert!(r.why.contains("'Caddy', not fucf"), "{}", r.why);
        let r = explain_refusal(StatusCode::BAD_GATEWAY, &HeaderMap::new(), b"<html>\nbad gateway</html>", host);
        assert!(r.why.contains("not fucf") && r.why.contains("bad gateway"), "{}", r.why);
        assert_eq!(format!("{}", explain_refusal(StatusCode::FORBIDDEN, &fucf(&[]), b"", host)).split(' ').next(), Some("stage=refused"));
    }

    #[test]
    fn addresses_and_waits() {
        assert_eq!(parse_addr("192.0.2.1", 443), Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(parse_addr("192.0.2.1:8443", 443), Some("192.0.2.1:8443".parse().unwrap()));
        assert_eq!(parse_addr("[2001:db8::1]", 443), Some("[2001:db8::1]:443".parse().unwrap()));
        assert_eq!(parse_addr("[2001:db8::1]:444", 443), Some("[2001:db8::1]:444".parse().unwrap()));
        assert_eq!(parse_addr("edge.example.com", 443), None);
        for _ in 0..100 {
            let j = jittered(Duration::from_secs(4));
            assert!(j >= Duration::from_secs(3) && j < Duration::from_secs(5), "{j:?}");
        }
        assert_eq!(websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }
}
