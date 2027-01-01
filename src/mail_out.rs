//! Sending mail out: forwarded mail, bounces passed back and the links that
//! verify an address leave a node here, whether or not it takes mail itself
//! (`--smtp-listen`, crate::mail).
//!
//! Many networks do not let port 25 out, so the fleet can name the nodes
//! that send its mail (crate::items::EdgeNode::mail_send). Where it has
//! some, only they talk to the world's mail exchangers: any other node hands
//! them what is to go over the fleet's own signed connection
//! (`POST /replication/mail`) and waits for the answer, so that whoever
//! sent the message still hears "250" only once it went, and a temporary
//! error (and tries again later, as mail servers do) while no sending node
//! can take it. Nothing is queued here. With no sending node, every node
//! sends from where it is, as before; a relay a node was started with
//! (`--mail-relay`) is used by that node in any case.
//!
//! A sending node sends at most so many messages an hour (its record's
//! `mail_send_per_hour`), to keep a new address's reputation, and takes
//! from the others only what is mail of the fleet: from an address of one
//! of its zones (or a bounce, from nobody), to at most a few mailboxes of
//! one domain. A node whose record says port 25 gets out from it
//! (`port25_out`) may also be set to look now and then whether it really
//! does (`port25_probe`, off unless set), which the panel shows next to it.

use crate::mail::{Conn, Failure, Hop, Relay};
use crate::store::Store;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Messages a sending node sends out per hour when its record names no
/// figure (`mail_send_per_hour`), counted in recipients.
pub const SEND_PER_HOUR: u32 = 2000;
/// The most a node asks of the sending nodes for one message: each gets
/// [`HOP_TIMEOUT`], the ones that failed lately are asked last.
const HOPS: usize = 2;
/// How long a sending node gets to deliver what another node handed it:
/// [`DELIVER_BUDGET`] to reach an exchanger that takes the envelope, then
/// [`crate::mail::BODY_WAIT`] for the message itself, with room to spare.
const HOP_TIMEOUT: Duration = Duration::from_secs(500);

/// How long the HTTP request that hands a message over waits for its answer
/// (past the usual limit of a request to another node, which a delivery to
/// slow exchangers can outlast).
pub const HANDED_WAIT: Duration = HOP_TIMEOUT;
/// A sending node that could not take a message is asked last for this long.
const COOL_DOWN: Duration = Duration::from_secs(120);
/// How often a node looks whether port 25 gets out from where it is.
const PROBE_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Largest body `POST /replication/mail` takes: a message as SMTP takes it,
/// with the trace line and the DKIM signature put on top.
pub const MAX_HANDED: usize = crate::mail::MAX_MESSAGE + (256 << 10);
/// Notices (alerts, tests) of one kind sent from a node in an hour.
const NOTICES_PER_HOUR: u32 = 30;
/// Messages the Workers of one user send in an hour, from a node.
const USER_WORKER_MAILS_PER_HOUR: u32 = 200;
/// Messages the administrators' Workers send in an hour, from a node.
const ADMIN_WORKER_MAILS_PER_HOUR: u32 = 1000;
/// Replies an email Worker sends one sender in an hour.
const REPLIES_PER_HOUR: u32 = 10;
/// Recipients one handed message may have (crate::mail batches per domain).
const MAX_HANDED_TO: usize = crate::mail::MAX_RECIPIENTS;
/// How long a node takes at most to send one message out from where it is
/// (all the exchangers it tries together): less than [`HOP_TIMEOUT`], so
/// that a node that handed it on always hears the answer and never hands
/// the same message to a second sending node while the first still sends it.
const DELIVER_BUDGET: Duration = Duration::from_secs(170);
const _: () = assert!(DELIVER_BUDGET.as_secs() + crate::mail::BODY_WAIT.as_secs() + 15 < HOP_TIMEOUT.as_secs());
/// Hourly allowances kept apart at most (senders replied to, accounts...):
/// past this, a new one is refused until the hour of old ones is over.
const MAX_ALLOWANCES: usize = 100_000;
/// Allowance keys handed along with one message.
const MAX_QUOTAS: usize = 4;

/// An hourly allowance a message uses, one per recipient: checked on the
/// node it starts from and again on the sending node it is handed to, so
/// that where the fleet has sending nodes the allowance holds for the whole
/// fleet, not once on every node.
#[derive(Debug, Clone, PartialEq)]
pub struct Quota {
    pub key: String,
    pub limit: u32,
}

impl Quota {
    pub fn new(key: impl Into<String>, limit: u32) -> Quota {
        Quota { key: key.into(), limit }
    }
}

/// How a message leaves this node.
#[derive(Debug, Clone, PartialEq)]
pub enum Way {
    /// Through the relay this node was started with (`--mail-relay`).
    Relay,
    /// Straight to the destination's exchangers, from here.
    Direct,
    /// Handed to one of these sending nodes (their names, best first).
    Senders(Vec<String>),
}

impl Way {
    fn as_str(&self) -> &'static str {
        match self {
            Way::Relay => "relay",
            Way::Direct => "direct",
            Way::Senders(_) => "senders",
        }
    }
}

/// How this node reaches the others (set once the edge is up).
pub struct PeerLink {
    pub edge: Arc<crate::edge::Edge>,
    /// The fleet's token: what the sending nodes know a peer by.
    pub token: String,
    /// The panel's host name: the nodes' certificates are for it.
    pub panel_host: String,
    pub fleet: Arc<crate::fleet::Fleet>,
}

#[derive(Default)]
struct Counts {
    /// Messages that left from here (straight or through the relay).
    sent: u64,
    /// Messages handed to a sending node, that it then sent.
    handed: u64,
    /// Messages taken from other nodes and sent.
    taken: u64,
    failed: u64,
    /// The last failure: when, and what kind (no addresses, no hosts).
    last_failure: Option<(String, &'static str)>,
    /// Port 25 out: `open`, `blocked` or `unknown`, and when it was looked at.
    port25: Option<(&'static str, String)>,
}

/// The sending side of a full node.
pub struct Outbound {
    store: Arc<Store>,
    /// The names this node takes mail at (`--mail-host`), for its greeting
    /// when its record names none.
    hosts: Vec<String>,
    pub relay: Option<Relay>,
    verified: Arc<rustls::ClientConfig>,
    unverified: Arc<rustls::ClientConfig>,
    resolver: tokio::sync::OnceCell<SocketAddr>,
    /// Tests: where all outgoing mail goes instead of the destinations' exchangers.
    exchanger: Option<SocketAddr>,
    /// How this node finds its own record (`--edge-ip`, `--node-name`).
    edge_ips: Vec<IpAddr>,
    node_name: Option<String>,
    /// One of the fleet's nodes (`known_as`): it may hand its mail to the
    /// sending nodes. A sending side made for the SMTP listener alone (an
    /// accelerate node's) sends from where it is, as before.
    in_fleet: bool,
    link: OnceLock<PeerLink>,
    /// What was used of an hourly allowance: key -> (start of the hour, unix
    /// seconds; count), and when the table was last cleared of old hours.
    allowances: Mutex<(HashMap<String, (u64, u32)>, u64)>,
    /// Where the allowances are kept over a restart (crate::main: the data directory).
    counts_file: Option<std::path::PathBuf>,
    /// Sending nodes that could not take a message lately.
    cooling: Mutex<HashMap<String, Instant>>,
    counts: Mutex<Counts>,
}

/// The node's own sending side, for what it says about itself (crate::node).
static OWN: OnceLock<Arc<Outbound>> = OnceLock::new();

/// Make `out` the one this node reports on.
pub fn publish(out: Arc<Outbound>) {
    let _ = OWN.set(out);
}

/// This node's sending side, if it has one (a full node with the fleet's token).
pub fn own() -> Option<Arc<Outbound>> {
    OWN.get().cloned()
}

/// How an accelerate node, which holds no signing keys and sends nothing,
/// reaches a full node to send its Workers' mail (`POST /replication/storage`,
/// store "mail").
static ACCELERATE_FORWARD: OnceLock<Arc<dyn crate::sync::storage::Forward>> = OnceLock::new();

pub fn set_accelerate_forward(fwd: Arc<dyn crate::sync::storage::Forward>) {
    let _ = ACCELERATE_FORWARD.set(fwd);
}

pub fn accelerate_forward() -> Option<Arc<dyn crate::sync::storage::Forward>> {
    ACCELERATE_FORWARD.get().cloned()
}

/// What this node's sending side says about itself (null on a node without one).
pub fn own_status() -> Value {
    OWN.get().map_or(Value::Null, |o| o.status())
}

impl Outbound {
    pub fn new(store: Arc<Store>, hosts: Vec<String>, relay: Option<Relay>) -> anyhow::Result<Outbound> {
        Ok(Outbound {
            store,
            hosts,
            relay,
            verified: crate::edge::tls::client_config(true)?,
            unverified: crate::edge::tls::client_config(false)?,
            resolver: tokio::sync::OnceCell::new(),
            exchanger: None,
            edge_ips: Vec::new(),
            node_name: None,
            in_fleet: false,
            link: OnceLock::new(),
            allowances: Mutex::default(),
            counts_file: None,
            cooling: Mutex::default(),
            counts: Mutex::default(),
        })
    }

    /// How this node finds its own record among the fleet's (as crate::fleet::self_name).
    pub fn known_as(mut self, edge_ips: Vec<IpAddr>, node_name: Option<String>) -> Outbound {
        (self.edge_ips, self.node_name, self.in_fleet) = (edge_ips, node_name, true);
        self
    }

    /// Tests: this node is called `name`.
    #[cfg(test)]
    pub(crate) fn named(self, name: &str) -> Outbound {
        self.known_as(Vec::new(), Some(name.into()))
    }

    /// Tests: all mail goes to this exchanger.
    #[cfg(test)]
    pub(crate) fn sending_to(mut self, exchanger: SocketAddr) -> Outbound {
        self.exchanger = Some(exchanger);
        self
    }

    /// From now on the sending nodes can be reached.
    pub fn link(&self, link: PeerLink) {
        let _ = self.link.set(link);
    }

    fn me(&self) -> String {
        crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.as_deref())
    }

    /// This node's record, if it has one.
    fn own_record(&self) -> Option<crate::items::EdgeNode> {
        let me = self.me();
        self.store.snapshot().nodes.iter().find(|n| n.name.eq_ignore_ascii_case(&me)).cloned()
    }

    /// Is this node one that sends the fleet's mail out?
    pub fn is_sender(&self) -> bool {
        self.own_record().is_some_and(|n| n.enabled && n.mail_send)
    }

    /// Keep the hourly allowances in `path` over a restart: what is there
    /// now is read (an upgrade does not start the hour over), and
    /// [`Outbound::spawn_probe`] writes them back now and then.
    pub fn keep_counts_in(mut self, path: std::path::PathBuf) -> Outbound {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let kept: HashMap<String, (u64, u32)> = serde_json::from_str(&text).unwrap_or_default();
            let now = unix_now();
            let mut table = self.allowances.lock().unwrap();
            table.0 = kept.into_iter().filter(|(_, (since, _))| now.saturating_sub(*since) < 3600).take(MAX_ALLOWANCES).collect();
        }
        self.counts_file = Some(path);
        self
    }

    /// Write the allowances of the hour to their file.
    fn save_counts(&self) {
        let Some(path) = &self.counts_file else { return };
        let now = unix_now();
        let text = {
            let table = self.allowances.lock().unwrap();
            let live: HashMap<&String, &(u64, u32)> = table.0.iter().filter(|(_, (since, _))| now.saturating_sub(*since) < 3600).collect();
            serde_json::to_string(&live).unwrap_or_default()
        };
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, path)).is_err() {
            tracing::debug!("the mail allowances were not written to {}", path.display());
        }
    }

    /// Use `n` of the hourly allowance `limit` under `key`; false (and
    /// nothing used) when that would go over it.
    pub fn allow(&self, key: &str, n: u32, limit: u32) -> bool {
        self.allow_at(key, n, limit, unix_now())
    }

    fn allow_at(&self, key: &str, n: u32, limit: u32, now: u64) -> bool {
        let mut guard = self.allowances.lock().unwrap();
        let (used, cleared) = &mut *guard;
        // old hours go at most once a minute: not a pass over the whole table on every message
        if used.len() > 10_000 && now.saturating_sub(*cleared) >= 60 {
            used.retain(|_, (since, _)| now.saturating_sub(*since) < 3600);
            *cleared = now;
        }
        // (a key that would be refused at once is not kept either)
        if !used.contains_key(key) && (used.len() >= MAX_ALLOWANCES || n > limit) {
            return false;
        }
        let entry = used.entry(key.to_string()).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 3600 {
            *entry = (now, 0);
        }
        if entry.1.saturating_add(n) > limit {
            return false;
        }
        entry.1 += n;
        true
    }

    /// Give back `n` of the allowance under `key`: what was counted for
    /// messages that then did not go.
    pub fn refund(&self, key: &str, n: u32) {
        let mut guard = self.allowances.lock().unwrap();
        if let Some(entry) = guard.0.get_mut(key) {
            entry.1 = entry.1.saturating_sub(n);
            if entry.1 == 0 {
                guard.0.remove(key);
            }
        }
    }

    /// All of these allowances, `n` each, or none of them.
    pub fn allow_all(&self, quotas: &[Quota], n: u32) -> bool {
        for (i, q) in quotas.iter().enumerate() {
            if !self.allow(&q.key, n, q.limit) {
                for taken in &quotas[..i] {
                    self.refund(&taken.key, n);
                }
                return false;
            }
        }
        true
    }

    pub fn refund_all(&self, quotas: &[Quota], n: u32) {
        for q in quotas {
            self.refund(&q.key, n);
        }
    }

    /// The name this node greets other mail servers with: its record's
    /// (`mail_hostname`, which the reverse DNS of its address should give),
    /// else the first it takes mail at, else the panel's.
    pub fn helo(&self) -> String {
        if let Some(name) = self.own_record().and_then(|n| n.mail_hostname) {
            return name;
        }
        if let Some(host) = self.hosts.first() {
            return host.clone();
        }
        self.link.get().map_or_else(|| "localhost".into(), |l| l.panel_host.clone())
    }

    /// How a message leaves this node now.
    pub fn way(&self) -> Way {
        if self.relay.is_some() {
            return Way::Relay;
        }
        if !self.in_fleet || (self.exchanger.is_some() && self.node_name.is_none()) {
            return Way::Direct;
        }
        let snap = self.store.snapshot();
        let senders: Vec<&crate::items::EdgeNode> = snap.nodes.iter().filter(|n| n.enabled && n.mail_send).collect();
        let me = self.me();
        if senders.is_empty() || senders.iter().any(|n| n.name.eq_ignore_ascii_case(&me)) {
            return Way::Direct;
        }
        // those heard from lately first, then those that did not fail lately; by name otherwise
        let quiet = |name: &str| self.link.get().and_then(|l| l.fleet.silence(name)).is_none_or(|s| s > Duration::from_secs(180));
        let cooling = {
            let mut c = self.cooling.lock().unwrap();
            c.retain(|_, at| at.elapsed() < COOL_DOWN);
            c.keys().cloned().collect::<Vec<_>>()
        };
        let mut names: Vec<String> = senders.iter().map(|n| n.name.to_ascii_lowercase()).collect();
        names.sort_by_key(|n| (quiet(n), cooling.contains(n), n.clone()));
        Way::Senders(names)
    }

    /// Send a message to mailboxes of one domain (through a relay, to any),
    /// the way this node sends.
    pub async fn send(&self, domain: &str, from: &str, to: &[String], data: &[u8]) -> Result<(), Failure> {
        self.send_counted(domain, from, to, data, &[]).await
    }

    /// The same, using these hourly allowances (already used here, one per
    /// recipient) on the sending node it is handed to as well.
    pub async fn send_counted(&self, domain: &str, from: &str, to: &[String], data: &[u8], quotas: &[Quota]) -> Result<(), Failure> {
        let result = match self.way() {
            Way::Relay | Way::Direct => self.send_here(domain, from, to, data, quotas).await,
            Way::Senders(names) => self.hand_to_senders(&names, domain, from, to, data, quotas).await,
        };
        if let Err(e) = &result {
            let kind = if e.permanent { "refused" } else { "deferred" };
            let mut counts = self.counts.lock().unwrap();
            counts.failed += 1;
            counts.last_failure = Some((crate::store::now(), kind));
        }
        result
    }

    /// Send from this node itself: through its relay, else straight to the
    /// destination's exchangers. A sending node keeps to its hourly allowance.
    async fn send_here(&self, domain: &str, from: &str, to: &[String], data: &[u8], quotas: &[Quota]) -> Result<(), Failure> {
        let n = to.len() as u32;
        let mut counted = Vec::new();
        if let Some(node) = self.own_record().filter(|n| n.mail_send) {
            counted = self.send_out_quotas(node.mail_send_per_hour.unwrap_or(SEND_PER_HOUR), quotas);
            if !self.allow_all(&counted, n) {
                return Err(Failure::temporary("the sending node sent all it may this hour"));
            }
        }
        let result = self.deliver(domain, from, to, data).await;
        match &result {
            Ok(()) => self.counts.lock().unwrap().sent += 1,
            Err(_) => self.refund_all(&counted, n),
        }
        result
    }

    /// The allowances of the sending node a message uses: the node's own
    /// (`limit` an hour) and, for mail users' zones and Workers send (or
    /// strangers' bounces), a share of it: all of that together at most
    /// three quarters, so the fleet's own mail (verification links, alerts)
    /// still goes, and one account at most a quarter, so one busy account
    /// does not take the others' turn. `quotas`: the ones the message was
    /// counted under where it came from (see [`tenant`]).
    fn send_out_quotas(&self, limit: u32, quotas: &[Quota]) -> Vec<Quota> {
        let mut counted = vec![Quota::new("send out", limit)];
        if let Some(who) = tenant(&self.store.snapshot(), quotas) {
            counted.push(Quota::new("send out users", (limit / 4 * 3).max(1)));
            counted.push(Quota::new(format!("send out by {who}"), (limit / 4).max(1)));
        }
        counted
    }

    async fn deliver(&self, domain: &str, from: &str, to: &[String], data: &[u8]) -> Result<(), Failure> {
        let helo = self.helo();
        if let Some(relay) = &self.relay {
            let stream = connect((&relay.host, relay.port), "the relay").await?;
            let local = relay.host == "localhost" || relay.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
            let mut conn = Conn::new(stream);
            if relay.implicit_tls {
                conn.start_tls(self.verified.clone(), &relay.host).await?;
            }
            let hop = Hop {
                name: &relay.host,
                tls: (!relay.implicit_tls).then(|| self.verified.clone()),
                require_tls: !relay.implicit_tls && !local,
                login: relay.login.as_ref(),
            };
            return crate::mail::submit_within(&mut conn, &helo, hop, from, to, data, crate::mail::IDLE).await.map_err(|(e, _)| e);
        }
        if let Some(addr) = self.exchanger {
            let mut conn = Conn::new(connect((&addr.ip().to_string(), addr.port()), "the exchanger").await?);
            return crate::mail::submit(&mut conn, &helo, Hop { name: domain, tls: None, require_tls: false, login: None }, from, to, data).await;
        }
        let mut last = Failure::temporary("the destination has no mail exchanger");
        let started = Instant::now();
        let resolver = *self.resolver.get_or_init(crate::mail::system_resolver).await;
        for host in crate::mail::mail_exchangers(resolver, domain).await?.into_iter().take(3) {
            // all the exchangers together within the budget (see DELIVER_BUDGET)
            let left = DELIVER_BUDGET.saturating_sub(started.elapsed()).min(crate::mail::IDLE);
            if left < Duration::from_secs(5) {
                break;
            }
            let stream = match tokio::time::timeout(left, connect_public(&host, 25)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    last = e;
                    continue;
                }
                Err(_) => {
                    last = Failure::temporary("the next server timed out");
                    continue;
                }
            };
            let over_ipv6 = stream.peer_addr().is_ok_and(|a| a.is_ipv6());
            let left = DELIVER_BUDGET.saturating_sub(started.elapsed()).min(crate::mail::IDLE).max(Duration::from_secs(5));
            let again = || async {
                let left = DELIVER_BUDGET.saturating_sub(started.elapsed()).min(crate::mail::IDLE).max(Duration::from_secs(5));
                match tokio::time::timeout(left, connect_public(&host, 25)).await {
                    Ok(Ok(stream)) => Ok((stream, left)),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(Failure::temporary("the next server timed out")),
                }
            };
            let first = submit_opportunistic(stream, left, again, &helo, &host, self.unverified.clone(), from, to, data).await;
            // refused over IPv4 for what the sender is (its address's reputation, a policy)
            // or for now, before the server took the message: the same exchanger once more
            // over IPv6, a source address of its own
            let first = match first {
                Err((e, false)) if retry_over_ipv6(&e, over_ipv6) => {
                    match self.over_ipv6(&host, started, &helo, from, to, data).await {
                        None => Err((e, false)),
                        Some(Ok(())) => {
                            tracing::info!("{host}: refused over IPv4 ({}), taken over IPv6", e.message);
                            return Ok(());
                        }
                        Some(Err((again, on_its_way))) => {
                            let both = Failure { permanent: again.permanent, message: format!("over IPv4: {}; over IPv6: {}", e.message, again.message) };
                            // refused for policy both ways: another exchanger of the same provider judges the same
                            if on_its_way || (both.permanent && refused_for_policy(&again)) {
                                return Err(both);
                            }
                            Err((both, false))
                        }
                    }
                }
                other => other,
            };
            match first {
                Ok(()) => return Ok(()),
                // the message was on its way: this server may have it, so not another one as well
                Err((e, true)) => return Err(e),
                Err((e, false)) => match e {
                // refused for coming over IPv6 (by policy, not for the mailbox):
                // the next exchanger may take it, and over IPv4 later it may go
                    e if e.permanent && over_ipv6 && refused_for_policy(&e) => last = Failure::temporary(e.message),
                    e if e.permanent => return Err(e),
                    e => last = e,
                },
            }
        }
        Err(last)
    }

    /// The message to exchanger `host` over IPv6 (within what is left of
    /// [`DELIVER_BUDGET`]), after it did not go over IPv4. None: the
    /// exchanger has no public IPv6 address, or it cannot be reached that
    /// way, or no time is left: nothing was tried.
    async fn over_ipv6(&self, host: &str, started: Instant, helo: &str, from: &str, to: &[String], data: &[u8]) -> Option<Result<(), (Failure, bool)>> {
        let left = DELIVER_BUDGET.saturating_sub(started.elapsed()).min(crate::mail::IDLE);
        if left < Duration::from_secs(5) {
            return None;
        }
        let stream = match tokio::time::timeout(left, connect_public_over(host, 25, Family::V6)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                tracing::info!("{host}: not tried over IPv6: {}", e.message);
                return None;
            }
            Err(_) => return None,
        };
        let left = DELIVER_BUDGET.saturating_sub(started.elapsed()).min(crate::mail::IDLE).max(Duration::from_secs(5));
        let again = || async {
            let left = DELIVER_BUDGET.saturating_sub(started.elapsed()).min(crate::mail::IDLE).max(Duration::from_secs(5));
            match tokio::time::timeout(left, connect_public_over(host, 25, Family::V6)).await {
                Ok(Ok(stream)) => Ok((stream, left)),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(Failure::temporary("the next server timed out")),
            }
        };
        Some(submit_opportunistic(stream, left, again, helo, host, self.unverified.clone(), from, to, data).await)
    }

}

/// One SMTP transaction with an exchanger over `stream`: encrypted if it
/// offers STARTTLS, whatever its certificate (better than in the clear),
/// and if starting TLS fails there, once more over a new connection
/// (`again`) without it, the way mail servers take TLS only if it works:
/// a server with a broken TLS setup still gets its mail.
#[allow(clippy::too_many_arguments)]
async fn submit_opportunistic<S, F, Fut>(stream: S, left: Duration, again: F, helo: &str, host: &str, tls: Arc<rustls::ClientConfig>, from: &str, to: &[String], data: &[u8]) -> Result<(), (Failure, bool)>
where
    S: crate::mail::Io + 'static,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(S, Duration), Failure>>,
{
    let mut conn = Conn::new(stream);
    let hop = Hop { name: host, tls: Some(tls), require_tls: false, login: None };
    match crate::mail::submit_within(&mut conn, helo, hop, from, to, data, left).await {
        Err((e, false)) if crate::mail::tls_failed(&e) => {
            tracing::info!("{host}: {}; sending without TLS", e.message);
            let (stream, left) = again().await.map_err(|e| (e, false))?;
            let mut conn = Conn::new(stream);
            let hop = Hop { name: host, tls: None, require_tls: false, login: None };
            crate::mail::submit_within(&mut conn, helo, hop, from, to, data, left).await
        }
        other => other,
    }
}

impl Outbound {
    /// Hand the message to the sending nodes in turn, until one takes it
    /// (or says that it will never go). What fails between the nodes is
    /// logged here; the failure says only what kind it was, since it may
    /// reach whoever sent the message.
    async fn hand_to_senders(&self, names: &[String], domain: &str, from: &str, to: &[String], data: &[u8], quotas: &[Quota]) -> Result<(), Failure> {
        let Some(link) = self.link.get() else {
            return Err(Failure::temporary("no sending node can be reached from here right now"));
        };
        let snap = self.store.snapshot();
        let mut last = Failure::temporary("no sending node could take the message right now");
        for name in names.iter().take(HOPS) {
            let Some(node) = snap.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(name)) else { continue };
            let Some(bearer) = link.fleet.bearer_for(&link.token, node, &snap.fleet_security) else {
                tracing::warn!(node = %name, "mail not handed to the sending node: it was not heard of since this node started, or its credential was revoked");
                continue;
            };
            let Ok(answer) = tokio::time::timeout(HOP_TIMEOUT, hand_to(link, node, &bearer, domain, from, to, data, quotas)).await else {
                // it may still be sending it: not handed to another node as well (that would be twice)
                tracing::warn!(node = %name, "the sending node did not answer in time: the message may still go");
                self.cooling.lock().unwrap().insert(name.clone(), Instant::now());
                return Err(Failure::temporary("the node that sends mail out did not answer in time"));
            };
            match answer {
                Ok(Ok(())) => {
                    self.counts.lock().unwrap().handed += 1;
                    return Ok(());
                }
                // the destination said no, or will take it later: that is its answer, not the node's
                Ok(Err(e)) => {
                    if !e.permanent {
                        self.cooling.lock().unwrap().insert(name.clone(), Instant::now());
                    }
                    return Err(e);
                }
                Err(why) => {
                    tracing::warn!(node = %name, "mail not handed to the sending node: {}", why.detail());
                    self.cooling.lock().unwrap().insert(name.clone(), Instant::now());
                    last = Failure::temporary(why.public());
                }
            }
        }
        Err(last)
    }

    /// `POST /replication/mail`: send what another node handed this one.
    /// Err: this node will not take it (the reason, for that node).
    pub async fn take(&self, from: &str, to: &[String], data: &[u8], quotas: &[Quota]) -> Result<Result<(), Failure>, String> {
        if !self.is_sender() {
            return Err("this node does not send the fleet's mail".into());
        }
        if to.is_empty() || to.len() > MAX_HANDED_TO {
            return Err(format!("a handed message goes to 1 to {MAX_HANDED_TO} mailboxes"));
        }
        if data.is_empty() || data.len() > MAX_HANDED {
            return Err("the message is empty or too big".into());
        }
        let mut domain = None;
        for address in to {
            // (a bounce goes back to whatever address the mail came from)
            let checked = envelope_address(address).ok_or_else(|| format!("'{}' is not an e-mail address", address.chars().take(80).collect::<String>()))?;
            let d = checked.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
            match &domain {
                None => domain = Some(d),
                Some(first) if *first == d => {}
                Some(_) => return Err("a handed message goes to mailboxes of one domain".into()),
            }
        }
        if quotas.len() > MAX_QUOTAS || quotas.iter().any(|q| q.key.is_empty() || q.key.len() > 400 || q.limit == 0) {
            return Err("the allowances handed with the message are not valid".into());
        }
        // only mail of the fleet: from an address of one of its zones, or a bounce (from nobody)
        if !from.is_empty() {
            // (a forward's SRS address is longer than a mailbox the panel takes)
            envelope_address(from).ok_or_else(|| "the sender is not an e-mail address".to_string())?;
            let zone = from.rsplit_once('@').map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
            if zone.is_empty() || self.store.snapshot().find_zone(&zone).is_none() {
                return Err("the sender is not an address of a zone of the fleet".into());
            }
        }
        // the allowances of the whole fleet are kept here
        let n = to.len() as u32;
        if !self.allow_all(quotas, n) {
            return Ok(Err(Failure::temporary("too many messages were sent this hour: try again later")));
        }
        let result = self.send_here(&domain.unwrap_or_default(), from, to, data, quotas).await;
        match &result {
            Ok(()) => self.counts.lock().unwrap().taken += 1,
            Err(_) => self.refund_all(quotas, n),
        }
        Ok(result)
    }

    /// The zone verification mails come from: one of the administrators'
    /// with a DKIM key (unsigned mail from a forwarding service is what spam
    /// filters look for), the one the panel's host name is in if it has one.
    pub fn sending_zone(&self, panel_host: Option<&str>) -> Option<String> {
        let snap = self.store.snapshot();
        let mut zones: Vec<&str> = snap.zones.values().filter(|z| z.zone.owner.is_none() && z.zone.email_dkim.is_some()).map(|z| z.zone.name.as_str()).collect();
        zones.sort();
        let host = panel_host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
        let under = |z: &str| host == z || host.ends_with(&format!(".{z}"));
        zones.iter().filter(|z| under(z)).max_by_key(|z| z.len()).or(zones.first()).map(|z| z.to_string())
    }

    /// Send the link that verifies a destination address (crate::mail_addresses),
    /// from `verify@` the zone, signed by its key. `account` names whose
    /// allowance of such mails it uses.
    pub async fn send_verification(&self, account: &str, zone: &str, to: &str, link: &str) -> Result<(), String> {
        let quota = Quota::new(format!("verify {account}"), crate::mail_addresses::SENDS_PER_HOUR);
        if !self.allow_all(std::slice::from_ref(&quota), 1) {
            return Err("too many verification mails were sent for this account this hour: try again later".into());
        }
        let brand = self.store.deployment().brand().to_string();
        let (subject, text) = crate::mail_addresses::verification_text(&brand, to, link);
        let sent = self.send_notice(zone, Purpose::Verify, &brand, to, &subject, &text, std::slice::from_ref(&quota)).await;
        if sent.is_err() {
            self.refund(&quota.key, 1);
        }
        sent.map_err(|e| e.message)
    }

    /// Send a short notice of the fleet's own (a verification link, an
    /// alert, a test) from the zone's address for its purpose, under the
    /// deployment's name, signed by the zone's key: plain text in UTF-8.
    #[allow(clippy::too_many_arguments)]
    async fn send_notice(&self, zone: &str, purpose: Purpose, brand: &str, to: &str, subject: &str, text: &str, quotas: &[Quota]) -> Result<(), Failure> {
        let from = purpose.from(zone);
        let message = compose(&purpose.sender_name(brand), &from, to, subject, text, chrono::Utc::now());
        let data = crate::dkim::sign_forwarded(&self.store.snapshot(), zone, &message, chrono::Utc::now().timestamp().max(0) as u64);
        let domain = to.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
        self.send_counted(&domain, &from, &[to.to_string()], &data, quotas).await
    }

    /// A notice to an administrator (an alert, a test): from the zone
    /// verification mails come from, at the address for its purpose. `key`
    /// names whose allowance of such mails it uses. Ok: the address it came
    /// from. Err when no zone can sign it, or it did not go (`permanent`:
    /// trying again will not help).
    pub async fn notify(&self, purpose: Purpose, key: &str, to: &str, subject: &str, text: &str) -> Result<String, Failure> {
        let zone = self.sending_zone(self.link.get().map(|l| l.panel_host.as_str())).ok_or_else(|| Failure::permanent("no zone of the administrators has a DKIM key to sign the mail with"))?;
        let quota = Quota::new(format!("notice {key}"), NOTICES_PER_HOUR);
        if !self.allow_all(std::slice::from_ref(&quota), 1) {
            return Err(Failure::permanent("too many of these mails were sent this hour: try again later"));
        }
        let brand = self.store.deployment().brand().to_string();
        match self.send_notice(&zone, purpose, &brand, to, subject, text, std::slice::from_ref(&quota)).await {
            Ok(()) => Ok(purpose.from(&zone)),
            Err(e) => {
                self.refund(&quota.key, 1);
                Err(e)
            }
        }
    }

    /// Whether the domain of `sender` vouches (SPF) for the server at `ip`
    /// that greeted with `helo`: a reply goes only to such a sender.
    pub async fn sender_vouched(&self, ip: IpAddr, sender: &str, helo: &str) -> bool {
        let resolver = *self.resolver.get_or_init(crate::mail::system_resolver).await;
        let dns = crate::spf::SystemDns { resolver };
        let verdict = tokio::time::timeout(Duration::from_secs(15), crate::spf::check(&dns, ip, sender, helo)).await.unwrap_or(crate::spf::Verdict::TempError);
        tracing::debug!("SPF of {sender} for {ip}: {verdict:?}");
        verdict == crate::spf::Verdict::Pass
    }

    /// A message a Worker sends (its `send_email` binding, or `message.reply()`
    /// in an email handler), checked by [`worker_mail`]: signed by the
    /// sender's zone and sent to the recipient domains side by side. Each
    /// recipient uses one of the hourly allowances it counts against, given
    /// back for those it did not reach. Err: what did not go, and why
    /// (after what did, if some did).
    pub async fn send_worker_mail(self: &Arc<Self>, mail: WorkerMail) -> Result<(), String> {
        let quotas = mail.allowance.quotas();
        if !self.allow_all(&quotas, mail.to.len() as u32) {
            return Err("too many messages were sent this hour: try again later".into());
        }
        let data: Arc<Vec<u8>> = Arc::new(crate::dkim::sign_forwarded(&self.store.snapshot(), &mail.zone, &mail.data, chrono::Utc::now().timestamp().max(0) as u64).into_owned());
        let mut by_domain: Vec<(String, Vec<String>)> = Vec::new();
        for t in &mail.to {
            let d = t.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
            match by_domain.iter_mut().find(|(x, _)| *x == d) {
                Some((_, list)) => list.push(t.clone()),
                None => by_domain.push((d, vec![t.clone()])),
            }
        }
        let mut running = tokio::task::JoinSet::new();
        for (i, (domain, to)) in by_domain.iter().cloned().enumerate() {
            let (out, from, data, quotas) = (self.clone(), mail.from.clone(), data.clone(), quotas.clone());
            running.spawn(async move { (i, out.send_counted(&domain, &from, &to, &data, &quotas).await) });
        }
        let mut results: Vec<Option<Result<(), Failure>>> = vec![None; by_domain.len()];
        while let Some(done) = running.join_next().await {
            if let Ok((i, result)) = done {
                results[i] = Some(result);
            }
        }
        let (mut sent, mut failed) = (Vec::new(), Vec::new());
        for ((domain, to), result) in by_domain.iter().zip(results) {
            match result.unwrap_or_else(|| Err(Failure::temporary("sending stopped"))) {
                Ok(()) => sent.push(domain.clone()),
                Err(e) => {
                    self.refund_all(&quotas, to.len() as u32);
                    failed.push(format!("{}: {}", to.join(", "), e.message));
                }
            }
        }
        match (failed.is_empty(), sent.is_empty()) {
            (true, _) => Ok(()),
            (false, true) => Err(failed.join("; ")),
            (false, false) => Err(format!("sent to the recipients at {}; not sent to {}", sent.join(", "), failed.join("; "))),
        }
    }

    /// How this node sends, for the API and the fleet page.
    pub fn status(&self) -> Value {
        let way = self.way();
        let counts = self.counts.lock().unwrap();
        json!({
            "way": way.as_str(),
            "senders": match &way { Way::Senders(names) => json!(names), _ => json!([]) },
            "is_sender": self.is_sender(),
            "helo": self.helo(),
            "relay": self.relay.as_ref().map(|r| format!("{}:{}", r.host, r.port)),
            "port25": counts.port25.as_ref().map(|(state, at)| json!({ "state": state, "checked_at": at })),
            "sent": counts.sent,
            "handed_to_senders": counts.handed,
            "taken_for_others": counts.taken,
            "failed": counts.failed,
            "last_failure": counts.last_failure.as_ref().map(|(at, kind)| json!({ "at": at, "kind": kind })),
        })
    }

    /// Whether this node is to look now and then whether port 25 gets out:
    /// its record says port 25 gets out and asks for the check
    /// (`port25_out`, `port25_probe`; off unless set).
    fn probes_port25(&self) -> bool {
        self.own_record().is_some_and(|n| n.port25_out && n.port25_probe)
    }

    /// Look now and then whether port 25 gets out from here, where the
    /// node's record asks for it ([`Outbound::probes_port25`]): an
    /// exchanger of a big mail provider is greeted and left at once. Where
    /// it is not asked for, nothing is tried and nothing is shown.
    pub fn spawn_probe(self: Arc<Self>) {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(90)).await;
            // when the last look was (none yet in this process)
            let mut last: Option<Instant> = None;
            loop {
                let out = self.clone();
                let wanted = tokio::task::spawn_blocking(move || out.probes_port25()).await.unwrap_or(false);
                if !wanted {
                    last = None;
                    self.counts.lock().unwrap().port25 = None;
                } else if last.is_none_or(|at| at.elapsed() >= PROBE_EVERY) {
                    let state = tokio::time::timeout(Duration::from_secs(45), self.probe()).await.unwrap_or("blocked");
                    tracing::info!("port 25 out from this node: {state}");
                    self.counts.lock().unwrap().port25 = Some((state, crate::store::now()));
                    last = Some(Instant::now());
                }
                // the hourly counts are written down every minute, so that a restart does not reset them
                tokio::time::sleep(Duration::from_secs(60)).await;
                let out = self.clone();
                let _ = tokio::task::spawn_blocking(move || out.save_counts()).await;
            }
        });
    }

    async fn probe(&self) -> &'static str {
        let resolver = *self.resolver.get_or_init(crate::mail::system_resolver).await;
        let mut hosts = Vec::new();
        for domain in ["gmail.com", "outlook.com"] {
            if let Ok(found) = crate::mail::mail_exchangers(resolver, domain).await {
                hosts.extend(found.into_iter().take(1));
            }
        }
        if hosts.is_empty() {
            return "unknown";
        }
        for host in hosts {
            let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(15), connect_public(&host, 25)).await else { continue };
            let mut conn = Conn::new(stream);
            if let Ok(Ok((220, _))) = tokio::time::timeout(Duration::from_secs(15), conn.reply()).await {
                let _ = conn.send(b"QUIT\r\n").await;
                return "open";
            }
        }
        "blocked"
    }
}

// ------------------------------------------------------ writing messages ----

/// A header value as RFC 2047 encoded words when it is not plain ASCII
/// (UTF-8, base64, at most 45 bytes a word so each stays under 76).
pub fn encode_header(value: &str) -> String {
    use base64::Engine;
    if value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return value.to_string();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in value.chars() {
        if chunk.len() + c.len_utf8() > 39 {
            words.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(chunk);
    }
    words.iter().map(|w| format!("=?UTF-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(w))).collect::<Vec<_>>().join("\r\n ")
}

/// `Name <address>`, the name quoted or encoded as it needs.
fn mailbox_with_name(name: &str, address: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    let name = name.trim();
    if name.is_empty() {
        return format!("<{address}>");
    }
    if name.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        let quoted = name.replace('\\', "\\\\").replace('"', "\\\"");
        return format!("\"{quoted}\" <{address}>");
    }
    format!("{} <{address}>", encode_header(name))
}

/// Text as base64 lines of 76 characters, each ending in CRLF.
fn base64_lines(bytes: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut lines = String::new();
    for chunk in encoded.as_bytes().chunks(76) {
        lines.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        lines.push_str("\r\n");
    }
    lines
}

/// The words of a notice as simple HTML: its paragraphs (split at empty
/// lines), line ends kept, everything escaped; no images, no outside
/// resources.
fn html_of(text: &str) -> String {
    let esc = crate::edge::escape;
    let paragraphs: Vec<String> = text
        .replace("\r\n", "\n")
        .split("\n\n")
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| format!("<p style=\"margin:0 0 12px\">{}</p>", p.lines().map(|l| esc(l)).collect::<Vec<_>>().join("<br>\r\n")))
        .collect();
    format!(
        "<!doctype html>\r\n<html><head><meta charset=\"utf-8\"></head>\r\n<body style=\"font-family:sans-serif;font-size:14px;line-height:1.6;color:#222\">\r\n{}\r\n</body></html>\r\n",
        paragraphs.join("\r\n")
    )
}

/// A notice: the same words as plain text and as simple HTML
/// (multipart/alternative, each part UTF-8 in base64), with every header
/// field a mail provider looks for (Date, Message-ID of the sender's domain,
/// MIME). Ordinary mail comes in both forms; a bare text/plain message of a
/// line or two from a new domain is what spam filters see most from scripts.
pub fn compose(name: &str, from: &str, to: &str, subject: &str, text: &str, now: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let body: String = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let id = uuid::Uuid::new_v4().simple().to_string();
    let boundary = format!("=_fucf_{}", &id[..24]);
    format!(
        "From: {from_field}\r\n\
         To: <{to}>\r\n\
         Subject: {subject}\r\n\
         Date: {date}\r\n\
         Message-ID: <{id}@{domain}>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative;\r\n boundary=\"{boundary}\"\r\n\
         Auto-Submitted: auto-generated\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {plain}\
         --{boundary}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {html}\
         --{boundary}--\r\n",
        from_field = mailbox_with_name(name, from),
        subject = encode_header(subject),
        date = now.to_rfc2822(),
        plain = base64_lines(body.as_bytes()),
        html = base64_lines(html_of(&body).as_bytes()),
    )
    .into_bytes()
}

/// What a mail of the fleet's own is for. Each comes from its own address
/// of the sending zone, so the reader (and their mail filters) can tell a
/// verification link from an alert at a glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The link that confirms a destination address.
    Verify,
    /// An alert of an alert channel of kind `email`.
    Alert,
    /// The test message of the zone e-mail page.
    Test,
}

impl Purpose {
    /// The address it comes from in `zone`.
    pub fn from(self, zone: &str) -> String {
        let local = match self {
            Purpose::Verify => "verify",
            Purpose::Alert => "alerts",
            Purpose::Test => "test",
        };
        format!("{local}@{zone}")
    }

    /// The name it is sent under.
    pub fn sender_name(self, brand: &str) -> String {
        match self {
            Purpose::Alert => format!("{brand} 告警"),
            Purpose::Verify | Purpose::Test => brand.to_string(),
        }
    }
}

/// Whose hourly allowance a Worker's message uses.
#[derive(Debug, Clone, PartialEq)]
pub enum Allowance {
    /// A Worker of this owner (`None`: the administrators').
    Account(Option<String>),
    /// A reply to this sender, from an email Worker of this owner: it counts
    /// against the replies to that sender and the owner's own allowance.
    Reply { to: String, owner: Option<String> },
}

impl Allowance {
    /// The allowances it uses, each one per recipient.
    pub fn quotas(&self) -> Vec<Quota> {
        let account = |owner: &Option<String>| match owner {
            Some(owner) => Quota::new(format!("worker {owner}"), USER_WORKER_MAILS_PER_HOUR),
            None => Quota::new("worker administrators", ADMIN_WORKER_MAILS_PER_HOUR),
        };
        match self {
            Allowance::Account(owner) => vec![account(owner)],
            // (the account's first: replies refused for it leave no key per sender behind)
            Allowance::Reply { to, owner } => vec![account(owner), Quota::new(format!("reply {to}"), REPLIES_PER_HOUR)],
        }
    }
}

/// A Worker's message, checked and ready to sign and send.
#[derive(Debug, Clone)]
pub struct WorkerMail {
    pub zone: String,
    pub from: String,
    pub to: Vec<String>,
    pub data: Vec<u8>,
    pub allowance: Allowance,
    /// The message's Message-ID, without its angle brackets.
    pub message_id: String,
}

/// What a Worker may send.
#[derive(Clone, Copy)]
pub enum Sending<'a> {
    /// Through its `send_email` binding.
    Binding { owner: Option<&'a str>, binding: &'a crate::items::SendEmailBinding },
    /// `message.reply()` by a Worker of `owner` to mail that came from
    /// `sender` to `recipient`, whose Message-ID was `message_id` (the
    /// reply names it in In-Reply-To). Whether the sender's domain vouches
    /// for the server it came from is for the caller to ask
    /// ([`Outbound::sender_vouched`]).
    Reply { owner: Option<&'a str>, sender: &'a str, recipient: &'a str, message_id: Option<&'a str> },
}

/// The header block of a message and where its body starts.
fn header_block(raw: &[u8]) -> Option<(&[u8], usize)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&raw[..end + 2], end + 4))
}

/// Unfolded header fields: (lower-case name, value).
fn header_fields(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split("\r\n") {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

/// Whose mail a message is, by the allowances it was counted under where it
/// came from: the user whose Worker sent it or whose zone passed it on,
/// `strangers` for bounces passed back (anybody may send those), `None` for
/// the fleet's own (the administrators', verification links, notices).
fn tenant(snap: &crate::store::Snapshot, quotas: &[Quota]) -> Option<String> {
    let mut strangers = false;
    for q in quotas {
        if let Some(owner) = q.key.strip_prefix("worker ") {
            return (owner != "administrators").then(|| owner.to_string());
        }
        if let Some(zone) = q.key.strip_prefix("zone ") {
            if let Some(owner) = snap.find_zone(zone).and_then(|z| z.zone.owner.clone()) {
                return Some(owner);
            }
        }
        if q.key.starts_with("bounce ") || q.key.starts_with("reply ") {
            strangers = true;
        }
    }
    strangers.then(|| "strangers".to_string())
}

/// The domains of the addresses in a message's From fields, in lower case.
/// None: it has no header block, or a From field that cannot be read.
pub(crate) fn from_domains(raw: &[u8]) -> Option<Vec<String>> {
    let (head, _) = header_block(raw)?;
    let mut out = Vec::new();
    for (_, field) in header_fields(head).into_iter().filter(|(n, _)| n == "from") {
        for address in addresses_in(&field)? {
            out.push(address.rsplit_once('@')?.1.trim_end_matches('.').to_string());
        }
    }
    Some(out)
}

/// Whether two domains line up as DMARC's relaxed alignment takes them
/// (near enough): one is the other, or under it.
pub(crate) fn aligned(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_end_matches('.').to_ascii_lowercase(), b.trim_end_matches('.').to_ascii_lowercase());
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// The addresses in an address field (`a@b`, `Name <a@b>`, several
/// separated by commas, groups), in lower case. Quoted text and comments
/// are taken out first, so a comma or an angle bracket in a display name
/// counts for nothing. None: it cannot be read.
fn addresses_in(field: &str) -> Option<Vec<String>> {
    let mut clean = String::new();
    let (mut quoted, mut comment, mut escaped) = (false, 0u32, false);
    for c in field.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted || comment > 0 => escaped = true,
            '"' if comment == 0 => {
                quoted = !quoted;
                if quoted {
                    clean.push('q');
                }
            }
            _ if quoted => {}
            '(' => comment += 1,
            ')' if comment > 0 => comment -= 1,
            _ if comment > 0 => {}
            _ => clean.push(c),
        }
    }
    if quoted || comment > 0 {
        return None;
    }
    let mut out = Vec::new();
    for part in clean.split([',', ';']) {
        let part = match (part.find('<'), part.rfind('>')) {
            (Some(a), Some(b)) if a < b && part.matches('<').count() == 1 && part.matches('>').count() == 1 => &part[a + 1..b],
            (None, None) => part,
            _ => return None,
        };
        // a group's name ("friends: a@b, c@d;"), or a source route inside the brackets
        let part = part.rsplit_once(':').map_or(part, |(_, a)| a).trim();
        if !part.is_empty() {
            out.push(part.to_ascii_lowercase());
        }
    }
    Some(out)
}

/// Check what a Worker asks to send and get it ready: the sender is an
/// address of a zone of the Worker's owner with a DKIM key (an
/// administrators' Worker: of any zone), and the message's one From names
/// it, so that the zone's signature lines up with what a reader sees
/// (DMARC); a user's Worker sends only to that user's verified destination
/// addresses, as Cloudflare's binding does; a reply goes only back to the
/// sender, from the address the mail came to. A missing Date or Message-ID
/// is added, bare line feeds become CRLF. Err: why not, for the script.
pub fn worker_mail(store: &Store, how: Sending, from: &str, to: &[String], raw: &[u8], now: chrono::DateTime<chrono::Utc>) -> Result<WorkerMail, String> {
    let why = |e: crate::store::StoreError| match e {
        crate::store::StoreError::Invalid(why) => why,
        _ => "not an e-mail address".to_string(),
    };
    let from = crate::items::check_mailbox("from", from).map_err(why)?.to_ascii_lowercase();
    if to.is_empty() || to.len() > MAX_HANDED_TO {
        return Err(format!("a message goes to 1 to {MAX_HANDED_TO} recipients"));
    }
    let mut checked = Vec::new();
    for t in to {
        let t = crate::items::check_mailbox("to", t).map_err(why)?.to_ascii_lowercase();
        if !checked.contains(&t) {
            checked.push(t);
        }
    }
    let domain = from.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    let snap = store.snapshot();
    let Some(zone) = snap.find_zone(&domain) else { return Err(format!("{from} is not an address of a zone here")) };
    let zone_name = zone.zone.name.clone();
    if zone.zone.email_dkim.is_none() {
        return Err(format!("the zone {zone_name} has no DKIM key: add one on its e-mail page first"));
    }
    let allowance = match how {
        Sending::Binding { owner, binding } => {
            if owner.is_some() && zone.zone.owner.as_deref() != owner {
                return Err(format!("{from} is not an address of a zone of this Worker's account"));
            }
            for t in &checked {
                binding.allows(&from, t)?;
                if owner.is_some() && !store.is_verified_destination(owner, t) {
                    return Err(format!("{t} is not a verified destination address of this account"));
                }
            }
            Allowance::Account(owner.map(str::to_string))
        }
        Sending::Reply { owner, sender, recipient, .. } => {
            if sender.is_empty() {
                return Err("a bounce is not replied to".into());
            }
            if owner.is_some() && zone.zone.owner.as_deref() != owner {
                return Err(format!("{from} is not an address of a zone of this Worker's account"));
            }
            if !from.eq_ignore_ascii_case(recipient) {
                return Err(format!("a reply comes from the address the mail came to ({recipient})"));
            }
            if checked.len() != 1 || !checked[0].eq_ignore_ascii_case(sender) {
                return Err(format!("a reply goes only to the sender ({sender})"));
            }
            Allowance::Reply { to: sender.to_ascii_lowercase(), owner: owner.map(str::to_string) }
        }
    };
    if raw.len() > crate::mail::MAX_MESSAGE {
        return Err("the message is too big".into());
    }
    // a CR alone, or a NUL, is no part of a message (RFC 5322), and a server
    // further on may read a lone CR as a line end: a way to smuggle a second
    // message in after the end of this one
    if raw.contains(&0) {
        return Err("the message has a NUL byte".into());
    }
    if raw.iter().enumerate().any(|(i, b)| *b == b'\r' && raw.get(i + 1) != Some(&b'\n')) {
        return Err("the message has a carriage return that does not end a line (CR without LF)".into());
    }
    // CRLF line ends throughout
    let mut data = Vec::with_capacity(raw.len() + 256);
    let mut prev = 0u8;
    for &b in raw {
        if b == b'\n' && prev != b'\r' {
            data.push(b'\r');
        }
        data.push(b);
        prev = b;
    }
    let Some((head, _)) = header_block(&data) else { return Err("the message has no header block (header fields, an empty line, the body)".into()) };
    let fields = header_fields(head);
    let froms: Vec<&String> = fields.iter().filter(|(n, _)| n == "from").map(|(_, v)| v).collect();
    // one From field, of one address: a reader sees the first of several, the check the last
    if froms.len() != 1 || addresses_in(froms[0]) != Some(vec![from.clone()]) {
        return Err(format!("the message needs one From header field naming {from} alone"));
    }
    // a reply answers the message it was given, by its Message-ID
    if let Sending::Reply { message_id, .. } = how {
        let Some(original) = message_id.map(|m| m.trim().trim_start_matches('<').trim_end_matches('>').to_ascii_lowercase()).filter(|m| !m.is_empty()) else {
            return Err("the message replied to has no Message-ID, so a reply cannot name it".into());
        };
        let answers = fields.iter().filter(|(n, _)| n == "in-reply-to").any(|(_, v)| v.to_ascii_lowercase().contains(&format!("<{original}>")));
        if !answers {
            return Err(format!("a reply needs an In-Reply-To header field naming the message it answers (<{original}>)"));
        }
    }
    let mut extra = String::new();
    if !fields.iter().any(|(n, _)| n == "date") {
        extra.push_str(&format!("Date: {}\r\n", now.to_rfc2822()));
    }
    let message_id = match fields.iter().find(|(n, _)| n == "message-id") {
        Some((_, v)) => v.trim().trim_start_matches('<').trim_end_matches('>').to_string(),
        None => {
            let id = format!("{}@{domain}", uuid::Uuid::new_v4().simple());
            extra.push_str(&format!("Message-ID: <{id}>\r\n"));
            id
        }
    };
    if !fields.iter().any(|(n, _)| n == "mime-version") && fields.iter().any(|(n, _)| n == "content-type") {
        extra.push_str("MIME-Version: 1.0\r\n");
    }
    if !extra.is_empty() {
        data.splice(0..0, extra.into_bytes());
    }
    Ok(WorkerMail { zone: zone_name, from, to: checked, data, allowance, message_id })
}

/// An address as it may stand in an envelope (MAIL FROM, RCPT TO), in a
/// form safe to write there: wider than [`crate::items::check_mailbox`],
/// which a forward's SRS address (an original sender with 16 characters
/// added) or a mailing list's return address often fails, but without
/// spaces, angle brackets or other characters that end or change the
/// command. The domain in lower case.
pub(crate) fn envelope_address(address: &str) -> Option<String> {
    let (local, domain) = address.trim().rsplit_once('@')?;
    let ok_local = !local.is_empty() && local.len() <= 256 && local.bytes().all(|b| b.is_ascii_graphic() && !b"<>()[]\\,;:\"@".contains(&b));
    let domain = crate::items::check_host("to", domain).ok()?;
    (ok_local && domain.contains('.') && domain.parse::<IpAddr>().is_err()).then(|| format!("{local}@{domain}"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Connect to a server of our own (the relay a node was started with):
/// the failure names it only as `what`, since it may reach whoever sent the
/// message (a Worker's owner, a sender over SMTP), and where the fleet's
/// relay is is none of theirs.
async fn connect(addr: (&str, u16), what: &str) -> Result<TcpStream, Failure> {
    match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => {
            tracing::warn!("cannot connect to {}:{}: {e}", addr.0, addr.1);
            Err(Failure::temporary(format!("cannot connect to {what}: {}", e.kind())))
        }
        Err(_) => Err(Failure::temporary(format!("cannot connect to {what}: timed out"))),
    }
}

/// Did the exchanger refuse the message for where it came from (a policy:
/// reverse DNS, authentication, IPv6 rules), rather than for the mailbox?
/// (5.7.x, or a word of IPv6 in what it said.)
fn refused_for_policy(e: &Failure) -> bool {
    let text = e.message.to_ascii_lowercase();
    text.contains(" 5.7.") || text.contains("ipv6")
}

/// The addresses of an exchanger in the order they are tried: IPv4 first.
/// The system's own order puts IPv6 first, and big providers (Gmail above
/// all) judge mail that comes over IPv6 more strictly, by the reputation of
/// the sender's whole /64, which on a VPS is shared with other customers.
/// IPv6 is still tried when IPv4 does not get through. At most two of each.
fn sending_order(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let v4 = addrs.iter().filter(|a| a.is_ipv4()).take(2);
    let v6 = addrs.iter().filter(|a| a.is_ipv6()).take(2);
    v4.chain(v6).copied().collect()
}

/// Whether a message an exchanger did not take over IPv4 goes to it once
/// more over IPv6: when it was refused for now, or for what the sender is
/// (a policy, the reputation of its address), not for the mailbox; the
/// caller knows the server does not have it.
fn retry_over_ipv6(e: &Failure, over_ipv6: bool) -> bool {
    !over_ipv6 && (!e.permanent || refused_for_policy(e))
}

/// Which addresses of a host to connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// IPv4 first, then IPv6 ([`sending_order`]).
    Any,
    /// IPv6 alone.
    V6,
}

async fn connect_public(host: &str, port: u16) -> Result<TcpStream, Failure> {
    connect_public_over(host, port, Family::Any).await
}

async fn connect_public_over(host: &str, port: u16, family: Family) -> Result<TcpStream, Failure> {
    let lookup = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| Failure::temporary(format!("cannot resolve {host}: timed out")))?
        .map_err(|e| Failure::temporary(format!("cannot resolve {host}: {e}")))?;
    let addrs = sending_order(lookup.filter(|a| crate::mail::is_public_ip(a.ip()) && (family == Family::Any || a.is_ipv6())).collect());
    if addrs.is_empty() {
        let what = if family == Family::V6 { "public IPv6 address" } else { "public address" };
        return Err(Failure::permanent(format!("mail exchanger {host} has no {what}")));
    }
    let mut last = Failure::temporary(format!("cannot connect to {host}:{port}"));
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = Failure::temporary(format!("cannot connect to {host}:{port}: {e}")),
            Err(_) => last = Failure::temporary(format!("cannot connect to {host}:{port}: timed out")),
        }
    }
    Err(last)
}

/// Why a message could not be handed to a sending node.
#[derive(Debug)]
enum Hand {
    Unreachable(String),
    OldBuild,
    Refused(String),
    Mismatch,
}

impl Hand {
    /// For this node's log.
    fn detail(&self) -> String {
        match self {
            Hand::Unreachable(why) => format!("unreachable: {why}"),
            Hand::OldBuild => "it runs a build without this (404)".into(),
            Hand::Refused(why) => format!("refused: {why}"),
            Hand::Mismatch => "another node answered at its address".into(),
        }
    }

    /// For whoever sent the message: no names, no addresses.
    fn public(&self) -> &'static str {
        match self {
            Hand::Unreachable(_) | Hand::Mismatch => "the node that sends mail out could not be reached right now",
            Hand::OldBuild => "the node that sends mail out is being updated",
            Hand::Refused(_) => "the node that sends mail out could not take the message right now",
        }
    }
}

/// The sending node `node` is asked to send the message, at each of its
/// addresses in turn, under the panel's name (which its certificate is
/// for), with `bearer` (crate::fleet::Fleet::bearer_for), as nodes speak to
/// each other for sync. Ok(its answer: sent, or what the destination said).
#[allow(clippy::too_many_arguments)]
async fn hand_to(link: &PeerLink, node: &crate::items::EdgeNode, bearer: &str, domain: &str, from: &str, to: &[String], data: &[u8], quotas: &[Quota]) -> Result<Result<(), Failure>, Hand> {
    use http_body_util::BodyExt;
    let addrs: Vec<IpAddr> = [node.ipv4.map(IpAddr::V4), node.ipv6.map(IpAddr::V6)].into_iter().flatten().collect();
    if addrs.is_empty() {
        return Err(Hand::Unreachable("it has no address".into()));
    }
    let template = crate::edge::upstream::Target::from_url(&format!("https://{}", link.panel_host)).map_err(Hand::Unreachable)?;
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let mut query = format!("from={}&domain={}", enc(from), enc(domain));
    for t in to {
        query.push_str(&format!("&to={}", enc(t)));
    }
    // (a sending node of an older build reads none of these, and counts only its own)
    for q in quotas.iter().take(MAX_QUOTAS) {
        query.push_str(&format!("&quota={}&quota_limit={}", enc(&q.key), q.limit));
    }
    let uri = format!("/client/v4/replication/mail?{query}");
    let seal = crate::fleetkey::direct_seal(bearer);
    let mut miss = Hand::Unreachable("no address answered".into());
    for ip in addrs {
        let mut target = template.clone();
        (target.host, target.alternates) = (ip.to_string(), Vec::new());
        let req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(uri.as_str())
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-fucf-node-role", "peer")
            .header("content-type", "message/rfc822")
            .header(crate::edge::SYNC_DIRECT, seal.as_str())
            .body(crate::edge::full(data.to_vec()))
            .map_err(|e| Hand::Refused(e.to_string()))?;
        let mut req = req;
        req.extensions_mut().insert(crate::edge::upstream::ResponseWait(HANDED_WAIT));
        let resp = match link.edge.upstream.send(&target, req).await {
            Ok(resp) => resp,
            Err(e) => {
                miss = Hand::Unreachable(format!("{e:?}"));
                continue;
            }
        };
        let status = resp.status();
        let bytes = match resp.into_body().collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                miss = Hand::Unreachable(e.to_string());
                continue;
            }
        };
        link.edge.limits.add_fleet_kind(crate::limits::FleetKind::Sync, (data.len() + bytes.len()) as u64);
        if status == hyper::StatusCode::NOT_FOUND {
            return Err(Hand::OldBuild);
        }
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if !status.is_success() {
            let why = v["errors"][0]["message"].as_str().unwrap_or_default().chars().take(200).collect::<String>();
            return Err(Hand::Refused(format!("{status} {why}")));
        }
        let r = &v["result"];
        // whoever answers under this address must be that node (not the panel's, passed on)
        if !r["node"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&node.name)) {
            return Err(Hand::Mismatch);
        }
        return Ok(match r["sent"].as_bool() {
            Some(true) => Ok(()),
            _ => Err(Failure {
                permanent: r["permanent"] == true,
                message: r["message"].as_str().unwrap_or("the destination did not take the message").chars().take(300).collect(),
            }),
        });
    }
    Err(miss)
}

/// Tests: the plain text of a message made by [`compose`] (after any field
/// put in front, such as a DKIM-Signature), its base64 part decoded.
#[cfg(test)]
pub(crate) fn text_of(data: &str) -> String {
    part_of(data, "text/plain")
}

/// Tests: a part of a message made by [`compose`], decoded.
#[cfg(test)]
pub(crate) fn part_of(data: &str, kind: &str) -> String {
    use base64::Engine;
    let marker = format!("Content-Type: {kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    let start = data.find(&marker).map_or(0, |i| i + marker.len());
    let body = &data[start..];
    let body = body.split("\r\n--").next().unwrap_or_default();
    let squeezed: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(squeezed).unwrap()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testutil::temp_store;

    #[test]
    fn users_share_the_sending_nodes_hour_and_one_account_does_not_take_all_of_it() {
        let store = Arc::new(temp_store());
        let zone = store.create_zone("users.example").unwrap().id;
        tokio::runtime::Runtime::new().unwrap().block_on(store.set_zone_owner_async(&zone, Some("u1".into()), false)).unwrap();
        store.create_zone("admins.example").unwrap();
        let snap = store.snapshot();
        let who = |keys: &[&str]| tenant(&snap, &keys.iter().map(|k| Quota::new(*k, 10)).collect::<Vec<_>>());
        assert_eq!(who(&["worker u2", "reply a@b.example"]), Some("u2".into()));
        assert_eq!(who(&["worker administrators"]), None, "the administrators' Workers");
        assert_eq!(who(&["zone users.example"]), Some("u1".into()));
        assert_eq!(who(&["bounce a@b.example", "zone users.example"]), Some("u1".into()), "a bounce through a user's zone");
        assert_eq!(who(&["bounce a@b.example"]), Some("strangers".into()));
        assert_eq!(who(&["verify u1"]), None, "verification links");
        assert_eq!(who(&["notice alert-1"]), None);
        assert_eq!(who(&[]), None);

        let out = Outbound::new(store.clone(), vec![], None).unwrap();
        let counted = |keys: &[&str]| out.send_out_quotas(100, &keys.iter().map(|k| Quota::new(*k, 10)).collect::<Vec<_>>());
        assert_eq!(counted(&["notice x"]), vec![Quota::new("send out", 100)]);
        let theirs = counted(&["worker u2"]);
        assert_eq!(theirs, vec![Quota::new("send out", 100), Quota::new("send out users", 75), Quota::new("send out by u2", 25)]);
        // one account a quarter of the hour, all users three quarters, the fleet's own mail the rest
        assert!(out.allow_all(&theirs, 25) && !out.allow_all(&theirs, 1));
        for other in ["u3", "u4"] {
            assert!(out.allow_all(&counted(&[&format!("worker {other}")]), 25));
        }
        assert!(!out.allow_all(&counted(&["worker u5"]), 1), "the users' three quarters are used");
        assert!(out.allow_all(&counted(&["notice alert"]), 25), "the fleet's own still goes");
        assert!(!out.allow_all(&counted(&["notice alert"]), 1));
    }

    /// A server that offers STARTTLS but fails it (`broken`), or one that
    /// takes the message in the clear; what it was given.
    async fn exchanger_side(io: tokio::io::DuplexStream, broken: bool) -> Vec<String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (r, mut w) = tokio::io::split(io);
        let mut lines = BufReader::new(r).lines();
        let mut said = Vec::new();
        w.write_all(b"220 mx.example\r\n").await.unwrap();
        while let Ok(Some(line)) = lines.next_line().await {
            said.push(line.clone());
            let up = line.to_ascii_uppercase();
            let answer: &[u8] = if up.starts_with("EHLO") {
                b"250-mx.example\r\n250 STARTTLS\r\n"
            } else if up == "STARTTLS" && broken {
                w.write_all(b"220 go ahead\r\nthis is not TLS at all\r\n").await.unwrap();
                return said;
            } else if up.starts_with("MAIL") || up.starts_with("RCPT") {
                b"250 ok\r\n"
            } else if up == "DATA" {
                b"354 go\r\n"
            } else if up == "." {
                b"250 queued\r\n"
            } else if up == "QUIT" {
                return said;
            } else {
                continue;
            };
            w.write_all(answer).await.unwrap();
        }
        said
    }

    #[tokio::test]
    async fn an_exchanger_whose_tls_fails_gets_the_mail_in_the_clear() {
        let tls = crate::edge::tls::client_config(false).unwrap();
        let (first, server) = tokio::io::duplex(1 << 16);
        let broken = tokio::spawn(exchanger_side(server, true));
        let (second, server) = tokio::io::duplex(1 << 16);
        let clear = tokio::spawn(exchanger_side(server, false));
        let again = || async move { Ok((second, Duration::from_secs(10))) };
        let to = ["bob@mx.example".to_string()];
        let sent = submit_opportunistic(first, Duration::from_secs(10), again, "us.example", "mx.example", tls, "a@us.example", &to, b"Subject: hi\r\n\r\nhello\r\n").await;
        assert!(sent.is_ok(), "{:?}", sent.err().map(|e| e.0.message));
        let tried = broken.await.unwrap();
        assert_eq!(tried.last().map(String::as_str), Some("STARTTLS"), "{tried:?}");
        let said = clear.await.unwrap();
        assert!(!said.iter().any(|l| l == "STARTTLS") && said.iter().any(|l| l == "MAIL FROM:<a@us.example>") && said.iter().any(|l| l == "hello"), "{said:?}");
    }

    fn fleet(store: &Store, nodes: &[(&str, bool)]) {
        for (i, (name, sends)) in nodes.iter().enumerate() {
            store.save_node(None, json!({ "name": name, "ipv4": format!("192.0.2.{}", i + 1), "mail_send": sends })).unwrap();
        }
    }

    #[test]
    fn port_25_is_looked_at_only_where_it_is_said_to_get_out_and_asked_for() {
        let store = Arc::new(temp_store());
        fleet(&store, &[("jp", false), ("us", true)]);
        let (jp, us) = (Outbound::new(store.clone(), vec![], None).unwrap().named("jp"), Outbound::new(store.clone(), vec![], None).unwrap().named("us"));
        let id = |name: &str| store.list_nodes().into_iter().find(|n| n.name == name).unwrap().id;
        // off unless asked for, a sending node too (which has port 25 out)
        assert!(!jp.probes_port25() && !us.probes_port25());
        assert!(store.list_nodes().iter().any(|n| n.name == "us" && n.port25_out));
        // asked for where port 25 is not said to get out: refused
        assert!(store.save_node(Some(&id("jp")), json!({ "port25_probe": true })).is_err());
        store.save_node(Some(&id("jp")), json!({ "port25_out": true })).unwrap();
        assert!(!jp.probes_port25(), "port 25 out, but no check asked for");
        store.save_node(Some(&id("jp")), json!({ "port25_probe": true })).unwrap();
        store.save_node(Some(&id("us")), json!({ "port25_probe": true })).unwrap();
        assert!(jp.probes_port25() && us.probes_port25());
        assert!(store.save_node(Some(&id("jp")), json!({ "port25_out": false })).is_err(), "the check needs it");
        store.save_node(Some(&id("jp")), json!({ "port25_out": false, "port25_probe": false })).unwrap();
        assert!(!jp.probes_port25());
    }

    #[test]
    fn with_no_sending_node_every_node_sends_itself_and_with_some_only_they_do() {
        let store = Arc::new(temp_store());
        fleet(&store, &[("jp", false), ("us", false)]);
        let jp = Outbound::new(store.clone(), vec![], None).unwrap().named("jp");
        assert_eq!(jp.way(), Way::Direct, "nothing changes until a node is marked");
        assert!(!jp.is_sender());
        // a sending node is marked: the others hand it their mail, it sends its own
        let us = store.list_nodes().into_iter().find(|n| n.name == "us").unwrap();
        store.save_node(Some(&us.id), json!({ "mail_send": true })).unwrap();
        assert_eq!(jp.way(), Way::Senders(vec!["us".into()]));
        let us_out = Outbound::new(store.clone(), vec![], None).unwrap().named("us");
        assert_eq!(us_out.way(), Way::Direct);
        assert!(us_out.is_sender());
        // switched off, it is not asked
        store.save_node(Some(&us.id), json!({ "enabled": false })).unwrap();
        assert_eq!(jp.way(), Way::Direct);
        // a relay this node was started with comes first
        let relayed = Outbound::new(store.clone(), vec![], Some(Relay::parse("smtp://relay.example:587").unwrap())).unwrap().named("jp");
        assert_eq!(relayed.way(), Way::Relay);
    }

    #[test]
    fn exchangers_are_tried_over_ipv4_first_then_ipv6() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let got = sending_order(vec![a("[2001:db8::1]:25"), a("[2001:db8::2]:25"), a("[2001:db8::3]:25"), a("192.0.2.1:25"), a("192.0.2.2:25"), a("192.0.2.3:25")]);
        assert_eq!(got, vec![a("192.0.2.1:25"), a("192.0.2.2:25"), a("[2001:db8::1]:25"), a("[2001:db8::2]:25")]);
        assert_eq!(sending_order(vec![a("[2001:db8::1]:25")]), vec![a("[2001:db8::1]:25")]);
    }

    #[test]
    fn the_greeting_is_the_records_name_else_the_mail_host() {
        let store = Arc::new(temp_store());
        fleet(&store, &[("us", true)]);
        let us = Outbound::new(store.clone(), vec!["mx.example.com".into()], None).unwrap().named("us");
        assert_eq!(us.helo(), "mx.example.com");
        let id = store.list_nodes()[0].id.clone();
        store.save_node(Some(&id), json!({ "mail_hostname": "Out1.Example.com." })).unwrap();
        assert_eq!(us.helo(), "out1.example.com");
        assert!(store.save_node(Some(&id), json!({ "mail_hostname": "not a name" })).is_err());
        assert!(store.save_node(Some(&id), json!({ "mail_send_per_hour": 0 })).is_err());
        assert!(store.save_node(Some(&id), json!({ "role": "accelerate" })).is_err(), "an accelerate node does not send mail");
    }

    #[tokio::test]
    async fn a_sending_node_takes_only_the_fleets_mail_and_keeps_to_its_allowance() {
        let store = Arc::new(temp_store());
        store.create_zone("example.com").unwrap();
        fleet(&store, &[("jp", false), ("us", true)]);
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let jp = Outbound::new(store.clone(), vec![], None).unwrap().named("jp");
        let to = vec!["a@dest.example".to_string()];
        assert!(jp.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await.is_err(), "not a sending node");
        let us = Outbound::new(store.clone(), vec![], None).unwrap().named("us").sending_to(mx);
        for (from, to) in [
            ("x@elsewhere.example", vec!["a@dest.example".to_string()]),
            ("x@example.com", vec![]),
            ("x@example.com", vec!["a@dest.example".to_string(), "b@other.example".to_string()]),
            ("x@example.com", vec!["not an address".to_string()]),
        ] {
            assert!(us.take(from, &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await.is_err(), "{from} {to:?}");
        }
        assert!(taken.lock().unwrap().is_empty());
        assert_eq!(us.take("srs0=x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await, Ok(Ok(())));
        assert_eq!(us.take("", &to, b"Subject: bounce\r\n\r\nhi\r\n", &[]).await, Ok(Ok(())), "a bounce, from nobody");
        assert_eq!(taken.lock().unwrap().len(), 2);
        // past its hourly allowance it takes no more, for now
        let id = store.list_nodes().into_iter().find(|n| n.name == "us").unwrap().id;
        store.save_node(Some(&id), json!({ "mail_send_per_hour": 3 })).unwrap();
        assert_eq!(us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await, Ok(Ok(())));
        let over = us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await.unwrap().unwrap_err();
        assert!(!over.permanent);
        assert_eq!(us.status()["taken_for_others"], 3);
    }

    #[tokio::test]
    async fn a_sending_node_keeps_the_allowances_handed_with_the_mail_for_the_whole_fleet() {
        let store = Arc::new(temp_store());
        store.create_zone("example.com").unwrap();
        fleet(&store, &[("us", true)]);
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let us = Outbound::new(store.clone(), vec![], None).unwrap().named("us").sending_to(mx);
        let to = vec!["a@dest.example".to_string()];
        let quota = [Quota::new("worker u1", 2)];
        // two nodes each hand one: the sending node counts both
        for _ in 0..2 {
            assert_eq!(us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &quota).await, Ok(Ok(())));
        }
        let over = us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &quota).await.unwrap().unwrap_err();
        assert!(!over.permanent && over.message.contains("this hour"), "{over:?}");
        assert_eq!(taken.lock().unwrap().len(), 2);
        // a message that is refused gives its share back
        let fresh = [Quota::new("worker u2", 1)];
        let gone = vec!["gone@dest.example".to_string()];
        assert!(us.take("x@example.com", &gone, b"Subject: hi\r\n\r\nhi\r\n", &fresh).await.unwrap().is_err());
        assert_eq!(us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &fresh).await, Ok(Ok(())));
        // allowances that cannot be right are not taken
        for bad in [vec![Quota::new("", 1)], vec![Quota::new("k", 0)], vec![Quota::new("k", 1); MAX_QUOTAS + 1]] {
            assert!(us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", &bad).await.is_err());
        }
        // a forward's SRS address of a long original sender, and a bounce to a long return address, go
        let srs = format!("srs0=abcdef=xy=bounces.mailer.example={}@example.com", "b".repeat(70));
        let back = vec![format!("{}+caf_=x=example.com@lists.example", "r".repeat(70))];
        assert_eq!(us.take(&srs, &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await, Ok(Ok(())));
        assert_eq!(us.take("", &back, b"Subject: bounce\r\n\r\nhi\r\n", &[]).await, Ok(Ok(())));
        // what would end or change the SMTP command is refused
        for bad in ["x@example.com@evil.example", "x>y@example.com", "x y@example.com", "x@example.com\r\nRCPT TO:<a@b.example>", "@example.com"] {
            assert!(us.take(bad, &to, b"Subject: hi\r\n\r\nhi\r\n", &[]).await.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_hourly_allowances_stay_bounded_and_outlive_a_restart() {
        let store = Arc::new(temp_store());
        let file = std::env::temp_dir().join(format!("fucf-mail-allowances-{}.json", uuid::Uuid::new_v4().simple()));
        let out = Outbound::new(store.clone(), vec![], None).unwrap().keep_counts_in(file.clone());
        let now = unix_now();
        assert!(out.allow_at("reply a@b.example", 3, 3, now) && !out.allow_at("reply a@b.example", 1, 3, now));
        // an hour on, it starts again
        assert!(out.allow_at("reply a@b.example", 1, 3, now + 3600));
        assert!(out.allow_at("k", 2, 3, now));
        out.save_counts();
        let again = Outbound::new(store.clone(), vec![], None).unwrap().keep_counts_in(file);
        assert!(!again.allow_at("k", 2, 3, now), "the count was kept");
        assert!(again.allow_at("k", 1, 3, now));
        // all or nothing, and given back
        let qs = [Quota::new("x", 5), Quota::new("y", 1)];
        assert!(again.allow_all(&qs, 1) && !again.allow_all(&qs, 1));
        assert!(again.allow_at("x", 4, 5, now), "the refused one took nothing from x");
        again.refund_all(&qs, 1);
        assert!(again.allow_all(&qs, 1));
        // the table does not grow without end
        {
            let mut t = again.allowances.lock().unwrap();
            for i in 0..MAX_ALLOWANCES {
                t.0.insert(format!("filler {i}"), (now, 1));
            }
        }
        assert!(!again.allow_at("a new key", 1, 10, now), "full: a new key is refused");
        assert!(again.allow_at("a new key", 1, 10, now + 3600), "the old hours went");        let _ = std::fs::remove_file(again.counts_file.as_ref().unwrap());
    }

    #[test]
    fn a_refusal_over_ipv4_for_the_sender_or_for_now_is_tried_again_over_ipv6() {
        let gmail = Failure::permanent("the next server said: 550 5.7.28 [192.0.2.1] There is an unusual rate of unsolicited email originating from your IP address.");
        assert!(retry_over_ipv6(&gmail, false));
        assert!(!retry_over_ipv6(&gmail, true), "it came over IPv6 already");
        assert!(retry_over_ipv6(&Failure::temporary("the next server said: 421 4.7.28 rate limited"), false));
        assert!(!retry_over_ipv6(&Failure::permanent("the next server said: 550 5.1.1 no such user"), false), "the mailbox is the same over IPv6");
    }

    #[test]
    fn a_policy_refusal_over_ipv6_is_one_to_try_over_ipv4() {
        assert!(refused_for_policy(&Failure::permanent("550 5.7.1 [2001:db8::1] our policy refuses mail from this network")));
        assert!(refused_for_policy(&Failure::permanent("550 IPv6 sender has no PTR")));
        assert!(!refused_for_policy(&Failure::permanent("550 5.1.1 no such user")));
    }

    #[tokio::test]
    async fn a_node_that_cannot_reach_a_sending_node_says_so_without_naming_it() {
        let store = Arc::new(temp_store());
        fleet(&store, &[("jp", false), ("us", true)]);
        let jp = Outbound::new(store.clone(), vec![], None).unwrap().named("jp");
        let e = jp.send("dest.example", "x@example.com", &["a@dest.example".into()], b"hi\r\n").await.unwrap_err();
        assert!(!e.permanent && !e.message.contains("us") && !e.message.contains("192.0.2"), "{e:?}");
        assert_eq!(jp.status()["way"], "senders");
        assert_eq!(jp.status()["failed"], 1);
    }

    fn keyed_store() -> (Arc<Store>, String) {
        let store = Arc::new(temp_store());
        let zone = store.create_zone("example.com").unwrap().id;
        (store, zone)
    }

    async fn with_key(store: &Store, zone: &str) {
        let body = json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_2048() });
        crate::dkim::patch(store, zone, &body).await.unwrap();
    }

    #[test]
    fn each_kind_of_notice_has_its_own_address() {
        assert_eq!(Purpose::Verify.from("example.com"), "verify@example.com");
        assert_eq!(Purpose::Alert.from("example.com"), "alerts@example.com");
        assert_eq!(Purpose::Test.from("example.com"), "test@example.com");
        assert_eq!(Purpose::Alert.sender_name("fucf"), "fucf 告警");
        assert_eq!(Purpose::Verify.sender_name("fucf"), "fucf");
    }

    #[test]
    fn a_notice_is_plain_text_utf8_with_the_fields_providers_look_for() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-15T23:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let data = String::from_utf8(compose("fucloudflare", "noreply@example.com", "a@b.example", "fucloudflare：确认邮件转发地址 / Confirm", "第一行\nline two\n", now)).unwrap();
        let head = data.split_once("\r\n\r\n").unwrap().0;
        assert!(head.starts_with("From: \"fucloudflare\" <noreply@example.com>\r\nTo: <a@b.example>\r\nSubject: =?UTF-8?B?"), "{head}");
        assert!(head.contains("\r\nDate: Tue, 15 Dec 2026 23:00:00 +0000\r\n"), "{head}");
        assert!(head.contains("@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative;\r\n boundary=\"=_fucf_"), "{head}");
        assert!(head.ends_with("\r\nAuto-Submitted: auto-generated"), "{head}");
        let boundary = head.split("boundary=\"").nth(1).unwrap().split('"').next().unwrap();
        assert_eq!(data.matches(&format!("--{boundary}\r\n")).count(), 2, "two parts");
        assert!(data.ends_with(&format!("--{boundary}--\r\n")), "closed");
        assert!(data.lines().all(|l| l.len() <= 78), "short lines");
        assert_eq!(text_of(&data), "第一行\r\nline two\r\n");
        let html = part_of(&data, "text/html");
        assert!(html.contains("<p style=\"margin:0 0 12px\">第一行<br>\r\nline two</p>"), "{html}");
        let tricky = String::from_utf8(compose("f", "n@example.com", "a@b.example", "s", "<script>x</script> & y", now)).unwrap();
        assert!(part_of(&tricky, "text/html").contains("&lt;script&gt;x&lt;/script&gt; &amp; y"), "escaped");
        // headers: plain ASCII as it is, anything else in encoded words of whole characters
        assert_eq!(encode_header("Hello"), "Hello");
        let long = "确认".repeat(20);
        let encoded = encode_header(&long);
        let words: Vec<&str> = encoded.split("\r\n ").collect();
        assert!(words.len() > 1 && words.iter().all(|w| w.starts_with("=?UTF-8?B?") && w.ends_with("?=") && w.len() <= 75), "{encoded}");
        let back: String = words.iter().map(|w| {
            use base64::Engine;
            String::from_utf8(base64::engine::general_purpose::STANDARD.decode(&w[10..w.len() - 2]).unwrap()).unwrap()
        }).collect();
        assert_eq!(back, long);
        assert_eq!(mailbox_with_name("", "a@b.example"), "<a@b.example>");
        assert_eq!(mailbox_with_name("A \"B\"\r\n", "a@b.example"), "\"A \\\"B\\\"\" <a@b.example>");
        assert!(mailbox_with_name("中文", "a@b.example").starts_with("=?UTF-8?B?"));
    }

    #[tokio::test]
    async fn what_a_worker_may_send_and_to_whom() {
        let (store, zone) = keyed_store();
        let now = chrono::Utc::now();
        let raw = b"From: Shop <hello@example.com>\nTo: x@dest.example\nSubject: hi\n\nhello\n";
        let to = |a: &str| vec![a.to_string()];
        let open = crate::items::SendEmailBinding::default();
        let admins = Sending::Binding { owner: None, binding: &open };
        // a zone without a key sends nothing: the signature is what makes it the zone's
        let e = worker_mail(&store, Sending::Binding { owner: None, binding: &open }, "hello@example.com", &to("x@dest.example"), raw, now).unwrap_err();
        assert!(e.contains("DKIM"), "{e}");
        with_key(&store, &zone).await;
        let m = worker_mail(&store, admins, "Hello@Example.com", &to("X@dest.example"), raw, now).unwrap();
        assert_eq!((m.zone.as_str(), m.from.as_str(), m.to.clone(), m.allowance.clone()), ("example.com", "hello@example.com", to("x@dest.example"), Allowance::Account(None)));
        let data = String::from_utf8(m.data.clone()).unwrap();
        assert!(data.starts_with("Date: ") && data.contains(&format!("\r\nMessage-ID: <{}>\r\n", m.message_id)), "{data}");
        assert!(data.ends_with("From: Shop <hello@example.com>\r\nTo: x@dest.example\r\nSubject: hi\r\n\r\nhello\r\n"), "CRLF throughout: {data:?}");
        // a sender outside the fleet's zones, a From that is not the sender, two Froms, no header
        for (from, raw) in [
            ("a@elsewhere.example", &raw[..]),
            ("other@example.com", &raw[..]),
            ("hello@example.com", &b"From: hello@example.com\r\nFrom: x@y.example\r\n\r\nhi\r\n"[..]),
            ("hello@example.com", &b"no header at all"[..]),
        ] {
            assert!(worker_mail(&store, Sending::Binding { owner: None, binding: &open }, from, &to("x@dest.example"), raw, now).is_err(), "{from}");
        }
        assert!(worker_mail(&store, Sending::Binding { owner: None, binding: &open }, "hello@example.com", &[], raw, now).is_err());
        // the binding's own limits
        let only = crate::items::SendEmailBinding { destination_address: Some("boss@dest.example".into()), ..Default::default() };
        assert!(worker_mail(&store, Sending::Binding { owner: None, binding: &only }, "hello@example.com", &to("x@dest.example"), raw, now).is_err());
        assert!(worker_mail(&store, Sending::Binding { owner: None, binding: &only }, "hello@example.com", &to("boss@dest.example"), raw, now).is_ok());
        // a user's Worker: only from that user's zones, only to that user's verified addresses
        let user = Sending::Binding { owner: Some("u1"), binding: &open };
        let e = worker_mail(&store, user, "hello@example.com", &to("x@dest.example"), raw, now).unwrap_err();
        assert!(e.contains("account"), "{e}");
        store.set_zone_owner_async(&zone, Some("u1".into()), false).await.unwrap();
        let e = worker_mail(&store, Sending::Binding { owner: Some("u1"), binding: &open }, "hello@example.com", &to("x@dest.example"), raw, now).unwrap_err();
        assert!(e.contains("verified"), "{e}");
        store.add_verified_email_address(Some("u1"), "x@dest.example");
        let m = worker_mail(&store, Sending::Binding { owner: Some("u1"), binding: &open }, "hello@example.com", &to("x@dest.example"), raw, now).unwrap();
        assert_eq!(m.allowance, Allowance::Account(Some("u1".into())));
        // a reply: from the address the mail came to, back to its sender only
        let reply = |sender: &'static str| Sending::Reply { owner: Some("u1"), sender, recipient: "hello@example.com", message_id: Some("orig@sender.example") };
        let answer = b"From: hello@example.com\r\nMessage-ID: <r1@example.com>\r\nIn-Reply-To: <Orig@sender.example>\r\n\r\nthanks\r\n";
        let ok = worker_mail(&store, reply("alice@sender.example"), "hello@example.com", &to("Alice@sender.example"), answer, now).unwrap();
        assert_eq!((ok.allowance.clone(), ok.message_id.as_str()), (Allowance::Reply { to: "alice@sender.example".into(), owner: Some("u1".into()) }, "r1@example.com"));
        let keys: Vec<String> = ok.allowance.quotas().into_iter().map(|q| q.key).collect();
        assert_eq!(keys, ["worker u1", "reply alice@sender.example"], "counted against the account too");
        assert!(worker_mail(&store, reply("alice@sender.example"), "hello@example.com", &to("bob@sender.example"), answer, now).is_err());
        assert!(worker_mail(&store, reply(""), "hello@example.com", &to("x@dest.example"), answer, now).is_err(), "not to a bounce");
        // a reply names what it answers; with nothing to name it is no reply
        let e = worker_mail(&store, reply("alice@sender.example"), "hello@example.com", &to("alice@sender.example"), raw, now).unwrap_err();
        assert!(e.contains("In-Reply-To"), "{e}");
        let unnamed = Sending::Reply { owner: Some("u1"), sender: "alice@sender.example", recipient: "hello@example.com", message_id: None };
        assert!(worker_mail(&store, unnamed, "hello@example.com", &to("alice@sender.example"), answer, now).is_err());
        // another account's Worker does not reply from this zone
        let other = Sending::Reply { owner: Some("u2"), sender: "alice@sender.example", recipient: "hello@example.com", message_id: Some("orig@sender.example") };
        assert!(worker_mail(&store, other, "hello@example.com", &to("alice@sender.example"), answer, now).is_err());
        // a From of several addresses, or one hiding a second
        for from in ["hello@example.com, x@y.example", "\"x\" <hello@example.com>, <x@y.example>", "hello@example.com <x@y.example>"] {
            let raw = format!("From: {from}\r\n\r\nhi\r\n");
            assert!(worker_mail(&store, Sending::Binding { owner: Some("u1"), binding: &open }, "hello@example.com", &to("x@dest.example"), raw.as_bytes(), now).is_err(), "{from}");
        }
        let named = b"From: \"Shop, the <best>\" <hello@example.com>\r\n\r\nhi\r\n";
        assert!(worker_mail(&store, Sending::Binding { owner: Some("u1"), binding: &open }, "hello@example.com", &to("x@dest.example"), named, now).is_ok());
        // a lone CR or a NUL could end the message early further on
        for raw in [&b"From: hello@example.com\r\n\r\nhi\r.\r\nMAIL FROM:<x@y>\r\n"[..], &b"From: hello@example.com\r\n\r\nhi\0\r\n"[..]] {
            assert!(worker_mail(&store, Sending::Binding { owner: Some("u1"), binding: &open }, "hello@example.com", &to("x@dest.example"), raw, now).is_err());
        }
    }

    #[tokio::test]
    async fn worker_mail_goes_out_signed_and_keeps_to_its_allowance() {
        let (store, zone) = keyed_store();
        with_key(&store, &zone).await;
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let out = Arc::new(Outbound::new(store.clone(), vec![], None).unwrap().named("us").sending_to(mx));
        let open = crate::items::SendEmailBinding::default();
        let raw = b"From: hello@example.com\r\nTo: a@one.example\r\nSubject: hi\r\nIn-Reply-To: <o@sender.example>\r\n\r\nhello\r\n";
        let to = vec!["a@one.example".to_string(), "b@two.example".to_string()];
        let m = worker_mail(&store, Sending::Binding { owner: None, binding: &open }, "hello@example.com", &to, raw, chrono::Utc::now()).unwrap();
        out.send_worker_mail(m).await.unwrap();
        let got = taken.lock().unwrap().clone();
        assert_eq!(got.len(), 2, "one delivery per recipient domain");
        for (from, _, data) in &got {
            assert_eq!(from, "hello@example.com");
            assert!(data.starts_with("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com;"), "{data}");
            crate::dkim::verify(data.as_bytes(), &crate::dkim::test_keys::rsa_2048_public()).unwrap();
        }
        // replies to one sender: only a few an hour
        let reply = Sending::Reply { owner: None, sender: "s@sender.example", recipient: "hello@example.com", message_id: Some("o@sender.example") };
        for i in 0..REPLIES_PER_HOUR {
            let m = worker_mail(&store, reply, "hello@example.com", &["s@sender.example".to_string()], raw, chrono::Utc::now()).unwrap();
            assert!(out.send_worker_mail(m).await.is_ok(), "{i}");
        }
        let m = worker_mail(&store, reply, "hello@example.com", &["s@sender.example".to_string()], raw, chrono::Utc::now()).unwrap();
        assert!(out.send_worker_mail(m).await.is_err());
        // some recipients take it and some do not: it says which, and what was
        // not sent is not counted
        taken.lock().unwrap().clear();
        let before = out.allowances.lock().unwrap().0.get("worker administrators").map_or(0, |e| e.1);
        let to = vec!["a@one.example".to_string(), "gone@two.example".to_string()];
        let m = worker_mail(&store, Sending::Binding { owner: None, binding: &open }, "hello@example.com", &to, raw, chrono::Utc::now()).unwrap();
        let e = out.send_worker_mail(m).await.unwrap_err();
        assert!(e.starts_with("sent to the recipients at one.example; not sent to gone@two.example"), "{e}");
        assert_eq!(taken.lock().unwrap().len(), 1);
        let after = out.allowances.lock().unwrap().0.get("worker administrators").map_or(0, |e| e.1);
        assert_eq!(after, before + 1, "only the one that went is counted");
    }

    #[tokio::test]
    async fn a_notice_goes_from_the_administrators_zone_signed() {
        let (store, zone) = keyed_store();
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let out = Outbound::new(store.clone(), vec![], None).unwrap().named("us").sending_to(mx);
        assert!(out.notify(Purpose::Test, "test", "a@dest.example", "s", "t").await.is_err(), "no zone has a key");
        with_key(&store, &zone).await;
        out.notify(Purpose::Test, "test", "a@dest.example", "测试信 / Test", "你好\nhello").await.unwrap();
        let (from, to, data) = taken.lock().unwrap().pop().unwrap();
        assert_eq!((from.as_str(), to), ("test@example.com", vec!["a@dest.example".to_string()]));
        crate::dkim::verify(data.as_bytes(), &crate::dkim::test_keys::rsa_2048_public()).unwrap();
        assert!(data.contains("From: \"fucloudflare\" <test@example.com>"), "the deployment's name: {data}");
        assert_eq!(text_of(&data), "你好\r\nhello");
        out.notify(Purpose::Alert, "alert a1", "a@dest.example", "s", "t").await.unwrap();
        let (from, _, data) = taken.lock().unwrap().pop().unwrap();
        assert_eq!(from, "alerts@example.com", "an alert comes from its own address");
        crate::dkim::verify(data.as_bytes(), &crate::dkim::test_keys::rsa_2048_public()).unwrap();
        let named = format!("From: {} <alerts@example.com>", encode_header("fucloudflare 告警"));
        assert!(data.contains(&named), "named as an alert: {data}");
        for _ in 1..NOTICES_PER_HOUR {
            out.notify(Purpose::Test, "test", "a@dest.example", "s", "t").await.unwrap();
        }
        assert!(out.notify(Purpose::Test, "test", "a@dest.example", "s", "t").await.is_err());
        assert!(out.notify(Purpose::Test, "other", "a@dest.example", "s", "t").await.is_ok(), "each kind has its own allowance");
    }
}
