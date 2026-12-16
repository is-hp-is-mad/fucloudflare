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
//! one domain. Every node also looks now and then whether port 25 gets out
//! from where it is, which the panel shows next to the node.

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
/// How long a sending node gets to deliver what another node handed it
/// (it tries up to three exchangers, each with the SMTP idle timeout).
const HOP_TIMEOUT: Duration = Duration::from_secs(200);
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
    /// What was used of an hourly allowance: key -> (start of the hour, count).
    allowances: Mutex<HashMap<String, (Instant, u32)>>,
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

    /// Use `n` of the hourly allowance `limit` under `key`; false (and
    /// nothing used) when that would go over it.
    pub fn allow(&self, key: &str, n: u32, limit: u32) -> bool {
        let mut used = self.allowances.lock().unwrap();
        if used.len() > 10_000 {
            used.retain(|_, (since, _)| since.elapsed() < Duration::from_secs(3600));
        }
        let entry = used.entry(key.to_string()).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= Duration::from_secs(3600) {
            *entry = (Instant::now(), 0);
        }
        if entry.1.saturating_add(n) > limit {
            return false;
        }
        entry.1 += n;
        true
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
        let result = match self.way() {
            Way::Relay | Way::Direct => self.send_here(domain, from, to, data).await,
            Way::Senders(names) => self.hand_to_senders(&names, domain, from, to, data).await,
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
    async fn send_here(&self, domain: &str, from: &str, to: &[String], data: &[u8]) -> Result<(), Failure> {
        if let Some(node) = self.own_record().filter(|n| n.mail_send) {
            let limit = node.mail_send_per_hour.unwrap_or(SEND_PER_HOUR);
            if !self.allow("send out", to.len() as u32, limit) {
                return Err(Failure::temporary("the sending node sent all it may this hour"));
            }
        }
        let result = self.deliver(domain, from, to, data).await;
        if result.is_ok() {
            self.counts.lock().unwrap().sent += 1;
        }
        result
    }

    async fn deliver(&self, domain: &str, from: &str, to: &[String], data: &[u8]) -> Result<(), Failure> {
        let helo = self.helo();
        if let Some(relay) = &self.relay {
            let stream = connect((&relay.host, relay.port)).await?;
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
            return tokio::time::timeout(crate::mail::IDLE, crate::mail::submit(&mut conn, &helo, hop, from, to, data))
                .await
                .unwrap_or_else(|_| Err(Failure::temporary("the relay timed out")));
        }
        if let Some(addr) = self.exchanger {
            let mut conn = Conn::new(connect((&addr.ip().to_string(), addr.port())).await?);
            return crate::mail::submit(&mut conn, &helo, Hop { name: domain, tls: None, require_tls: false, login: None }, from, to, data).await;
        }
        let mut last = Failure::temporary("the destination has no mail exchanger");
        let resolver = *self.resolver.get_or_init(crate::mail::system_resolver).await;
        for host in crate::mail::mail_exchangers(resolver, domain).await?.into_iter().take(3) {
            let attempt = async {
                let mut conn = Conn::new(connect_public(&host, 25).await?);
                // encrypted if the other side can, whatever its certificate: better than in the clear
                let hop = Hop { name: &host, tls: Some(self.unverified.clone()), require_tls: false, login: None };
                crate::mail::submit(&mut conn, &helo, hop, from, to, data).await
            };
            match tokio::time::timeout(crate::mail::IDLE, attempt).await.unwrap_or_else(|_| Err(Failure::temporary("the next server timed out"))) {
                Ok(()) => return Ok(()),
                Err(e) if e.permanent => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Hand the message to the sending nodes in turn, until one takes it
    /// (or says that it will never go). What fails between the nodes is
    /// logged here; the failure says only what kind it was, since it may
    /// reach whoever sent the message.
    async fn hand_to_senders(&self, names: &[String], domain: &str, from: &str, to: &[String], data: &[u8]) -> Result<(), Failure> {
        let Some(link) = self.link.get() else {
            return Err(Failure::temporary("no sending node can be reached from here right now"));
        };
        let snap = self.store.snapshot();
        let mut last = Failure::temporary("no sending node could take the message right now");
        for name in names.iter().take(HOPS) {
            let Some(node) = snap.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(name)) else { continue };
            match tokio::time::timeout(HOP_TIMEOUT, hand_to(link, node, domain, from, to, data)).await.unwrap_or(Err(Hand::Unreachable("timed out".into()))) {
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
    pub async fn take(&self, from: &str, to: &[String], data: &[u8]) -> Result<Result<(), Failure>, String> {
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
            let checked = crate::items::check_mailbox("to", address).map_err(|e| match e {
                crate::store::StoreError::Invalid(why) => why,
                _ => "not an e-mail address".to_string(),
            })?;
            let d = checked.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
            match &domain {
                None => domain = Some(d),
                Some(first) if *first == d => {}
                Some(_) => return Err("a handed message goes to mailboxes of one domain".into()),
            }
        }
        // only mail of the fleet: from an address of one of its zones, or a bounce (from nobody)
        if !from.is_empty() {
            let zone = from.rsplit_once('@').map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
            if zone.is_empty() || self.store.snapshot().find_zone(&zone).is_none() {
                return Err("the sender is not an address of a zone of the fleet".into());
            }
        }
        let result = self.send_here(&domain.unwrap_or_default(), from, to, data).await;
        if result.is_ok() {
            self.counts.lock().unwrap().taken += 1;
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
        if !self.allow(&format!("verify {account}"), 1, crate::mail_addresses::SENDS_PER_HOUR) {
            return Err("too many verification mails were sent for this account this hour: try again later".into());
        }
        let brand = self.store.deployment().brand().to_string();
        let (subject, text) = crate::mail_addresses::verification_text(&brand, to, link);
        self.send_notice(zone, Purpose::Verify, &brand, to, &subject, &text).await
    }

    /// Send a short notice of the fleet's own (a verification link, an
    /// alert, a test) from the zone's address for its purpose, under the
    /// deployment's name, signed by the zone's key: plain text in UTF-8.
    pub async fn send_notice(&self, zone: &str, purpose: Purpose, brand: &str, to: &str, subject: &str, text: &str) -> Result<(), String> {
        let from = purpose.from(zone);
        let message = compose(&purpose.sender_name(brand), &from, to, subject, text, chrono::Utc::now());
        let data = crate::dkim::sign_forwarded(&self.store.snapshot(), zone, &message, chrono::Utc::now().timestamp().max(0) as u64);
        let domain = to.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
        self.send(&domain, &from, &[to.to_string()], &data).await.map_err(|e| e.message)
    }

    /// A notice to an administrator (an alert, a test): from the zone
    /// verification mails come from, at the address for its purpose. `key`
    /// names whose allowance of such mails it uses. Err when no zone can sign it.
    pub async fn notify(&self, purpose: Purpose, key: &str, to: &str, subject: &str, text: &str) -> Result<(), String> {
        let zone = self.sending_zone(self.link.get().map(|l| l.panel_host.as_str())).ok_or("no zone of the administrators has a DKIM key to sign the mail with")?;
        if !self.allow(&format!("notice {key}"), 1, NOTICES_PER_HOUR) {
            return Err("too many of these mails were sent this hour: try again later".into());
        }
        let brand = self.store.deployment().brand().to_string();
        self.send_notice(&zone, purpose, &brand, to, subject, text).await
    }

    /// A message a Worker sends (its `send_email` binding, or `message.reply()`
    /// in an email handler), checked by [`worker_mail`]: signed by the
    /// sender's zone and sent to each recipient domain in turn.
    pub async fn send_worker_mail(&self, mail: WorkerMail) -> Result<(), String> {
        let key = match &mail.allowance {
            Allowance::Reply(to) => (format!("reply {to}"), REPLIES_PER_HOUR),
            Allowance::Account(Some(owner)) => (format!("worker {owner}"), USER_WORKER_MAILS_PER_HOUR),
            Allowance::Account(None) => ("worker administrators".to_string(), ADMIN_WORKER_MAILS_PER_HOUR),
        };
        if !self.allow(&key.0, mail.to.len() as u32, key.1) {
            return Err("too many messages were sent this hour: try again later".into());
        }
        let data = crate::dkim::sign_forwarded(&self.store.snapshot(), &mail.zone, &mail.data, chrono::Utc::now().timestamp().max(0) as u64);
        let mut by_domain: Vec<(String, Vec<String>)> = Vec::new();
        for t in &mail.to {
            let d = t.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
            match by_domain.iter_mut().find(|(x, _)| *x == d) {
                Some((_, list)) => list.push(t.clone()),
                None => by_domain.push((d, vec![t.clone()])),
            }
        }
        for (domain, to) in by_domain {
            self.send(&domain, &mail.from, &to, &data).await.map_err(|e| e.message)?;
        }
        Ok(())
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

    /// Look now and then whether port 25 gets out from here: an exchanger
    /// of a big mail provider is greeted and left at once.
    pub fn spawn_probe(self: Arc<Self>) {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(90)).await;
            loop {
                let state = tokio::time::timeout(Duration::from_secs(45), self.probe()).await.unwrap_or("blocked");
                tracing::info!("port 25 out from this node: {state}");
                self.counts.lock().unwrap().port25 = Some((state, crate::store::now()));
                tokio::time::sleep(PROBE_EVERY).await;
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

/// A plain-text message, UTF-8 in base64, with every header field a mail
/// provider looks for (Date, Message-ID of the sender's domain, MIME).
pub fn compose(name: &str, from: &str, to: &str, subject: &str, text: &str, now: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    use base64::Engine;
    let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let body: String = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let encoded = base64::engine::general_purpose::STANDARD.encode(body.as_bytes());
    let mut lines = String::new();
    for chunk in encoded.as_bytes().chunks(76) {
        lines.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        lines.push_str("\r\n");
    }
    format!(
        "From: {from_field}\r\n\
         To: <{to}>\r\n\
         Subject: {subject}\r\n\
         Date: {date}\r\n\
         Message-ID: <{id}@{domain}>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Auto-Submitted: auto-generated\r\n\
         \r\n\
         {lines}",
        from_field = mailbox_with_name(name, from),
        subject = encode_header(subject),
        date = now.to_rfc2822(),
        id = uuid::Uuid::new_v4().simple(),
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
    /// A reply to this sender, from an email Worker.
    Reply(String),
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
pub enum Sending<'a> {
    /// Through its `send_email` binding.
    Binding { owner: Option<&'a str>, binding: &'a crate::items::SendEmailBinding },
    /// `message.reply()` to mail that came from `sender` to `recipient`.
    Reply { sender: &'a str, recipient: &'a str },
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

/// The address in a From field: what is between `<` and `>`, else the whole.
fn address_in(field: &str) -> String {
    let inner = match (field.rfind('<'), field.rfind('>')) {
        (Some(a), Some(b)) if a < b => &field[a + 1..b],
        _ => field,
    };
    inner.trim().to_ascii_lowercase()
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
        Sending::Reply { sender, recipient } => {
            if sender.is_empty() {
                return Err("a bounce is not replied to".into());
            }
            if !from.eq_ignore_ascii_case(recipient) {
                return Err(format!("a reply comes from the address the mail came to ({recipient})"));
            }
            if checked.len() != 1 || !checked[0].eq_ignore_ascii_case(sender) {
                return Err(format!("a reply goes only to the sender ({sender})"));
            }
            Allowance::Reply(sender.to_ascii_lowercase())
        }
    };
    if raw.len() > crate::mail::MAX_MESSAGE {
        return Err("the message is too big".into());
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
    if froms.len() != 1 || address_in(froms[0]) != from {
        return Err(format!("the message needs one From header field naming {from}"));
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

async fn connect(addr: (&str, u16)) -> Result<TcpStream, Failure> {
    match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(Failure::temporary(format!("cannot connect to {}:{}: {e}", addr.0, addr.1))),
        Err(_) => Err(Failure::temporary(format!("cannot connect to {}:{}: timed out", addr.0, addr.1))),
    }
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

async fn connect_public(host: &str, port: u16) -> Result<TcpStream, Failure> {
    let lookup = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| Failure::temporary(format!("cannot resolve {host}: timed out")))?
        .map_err(|e| Failure::temporary(format!("cannot resolve {host}: {e}")))?;
    let addrs = sending_order(lookup.filter(|a| crate::mail::is_public_ip(a.ip())).collect());
    if addrs.is_empty() {
        return Err(Failure::permanent(format!("mail exchanger {host} has no public address")));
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
/// for), with the fleet's token, as nodes speak to each other for sync.
/// Ok(its answer: sent, or what the destination said).
async fn hand_to(link: &PeerLink, node: &crate::items::EdgeNode, domain: &str, from: &str, to: &[String], data: &[u8]) -> Result<Result<(), Failure>, Hand> {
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
    let uri = format!("/client/v4/replication/mail?{query}");
    let seal = crate::fleetkey::direct_seal(&link.token);
    let mut miss = Hand::Unreachable("no address answered".into());
    for ip in addrs {
        let mut target = template.clone();
        (target.host, target.alternates) = (ip.to_string(), Vec::new());
        let req = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(uri.as_str())
            .header("authorization", format!("Bearer {}", link.token))
            .header("x-fucf-node-role", "peer")
            .header("content-type", "message/rfc822")
            .header(crate::edge::SYNC_DIRECT, seal.as_str())
            .body(crate::edge::full(data.to_vec()))
            .map_err(|e| Hand::Refused(e.to_string()))?;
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

/// Tests: the text of a message made by [`compose`] (after any field put
/// in front, such as a DKIM-Signature), its base64 body decoded.
#[cfg(test)]
pub(crate) fn text_of(data: &str) -> String {
    use base64::Engine;
    let body = data.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let squeezed: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(squeezed).unwrap()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testutil::temp_store;

    fn fleet(store: &Store, nodes: &[(&str, bool)]) {
        for (i, (name, sends)) in nodes.iter().enumerate() {
            store.save_node(None, json!({ "name": name, "ipv4": format!("192.0.2.{}", i + 1), "mail_send": sends })).unwrap();
        }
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
        assert!(jp.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n").await.is_err(), "not a sending node");
        let us = Outbound::new(store.clone(), vec![], None).unwrap().named("us").sending_to(mx);
        for (from, to) in [
            ("x@elsewhere.example", vec!["a@dest.example".to_string()]),
            ("x@example.com", vec![]),
            ("x@example.com", vec!["a@dest.example".to_string(), "b@other.example".to_string()]),
            ("x@example.com", vec!["not an address".to_string()]),
        ] {
            assert!(us.take(from, &to, b"Subject: hi\r\n\r\nhi\r\n").await.is_err(), "{from} {to:?}");
        }
        assert!(taken.lock().unwrap().is_empty());
        assert_eq!(us.take("srs0=x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n").await, Ok(Ok(())));
        assert_eq!(us.take("", &to, b"Subject: bounce\r\n\r\nhi\r\n").await, Ok(Ok(())), "a bounce, from nobody");
        assert_eq!(taken.lock().unwrap().len(), 2);
        // past its hourly allowance it takes no more, for now
        let id = store.list_nodes().into_iter().find(|n| n.name == "us").unwrap().id;
        store.save_node(Some(&id), json!({ "mail_send_per_hour": 3 })).unwrap();
        assert_eq!(us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n").await, Ok(Ok(())));
        let over = us.take("x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n").await.unwrap().unwrap_err();
        assert!(!over.permanent);
        assert_eq!(us.status()["taken_for_others"], 3);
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
        assert!(head.contains("@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"), "{head}");
        assert!(data.lines().all(|l| l.len() <= 78), "short lines");
        assert_eq!(text_of(&data), "第一行\r\nline two\r\n");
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
        let reply = |sender: &'static str| Sending::Reply { sender, recipient: "hello@example.com" };
        let ok = worker_mail(&store, reply("alice@sender.example"), "hello@example.com", &to("Alice@sender.example"), b"From: hello@example.com\r\nMessage-ID: <r1@example.com>\r\n\r\nthanks\r\n", now).unwrap();
        assert_eq!((ok.allowance, ok.message_id.as_str()), (Allowance::Reply("alice@sender.example".into()), "r1@example.com"));
        assert!(worker_mail(&store, reply("alice@sender.example"), "hello@example.com", &to("bob@sender.example"), raw, now).is_err());
        assert!(worker_mail(&store, reply(""), "hello@example.com", &to("x@dest.example"), raw, now).is_err(), "not to a bounce");
    }

    #[tokio::test]
    async fn worker_mail_goes_out_signed_and_keeps_to_its_allowance() {
        let (store, zone) = keyed_store();
        with_key(&store, &zone).await;
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let out = Outbound::new(store.clone(), vec![], None).unwrap().named("us").sending_to(mx);
        let open = crate::items::SendEmailBinding::default();
        let raw = b"From: hello@example.com\r\nTo: a@one.example\r\nSubject: hi\r\n\r\nhello\r\n";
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
        for i in 0..REPLIES_PER_HOUR {
            let m = worker_mail(&store, Sending::Reply { sender: "s@sender.example", recipient: "hello@example.com" }, "hello@example.com", &["s@sender.example".to_string()], raw, chrono::Utc::now()).unwrap();
            assert!(out.send_worker_mail(m).await.is_ok(), "{i}");
        }
        let m = worker_mail(&store, Sending::Reply { sender: "s@sender.example", recipient: "hello@example.com" }, "hello@example.com", &["s@sender.example".to_string()], raw, chrono::Utc::now()).unwrap();
        assert!(out.send_worker_mail(m).await.is_err());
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
