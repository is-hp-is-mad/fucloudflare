//! Asking the parent of a domain which name servers it names for it: from
//! the root servers down, one referral after the other, without a recursive
//! resolver (whose cache may be a day behind) and without ever asking a
//! server of the fleet, which would answer for any zone added here.

use crate::dns::wire::rtype;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What the parent says. Only whole answers make one: whatever could not be
/// asked, or was not understood, is an error and says nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum Seen {
    Names {
        /// The name servers it names, in order; none: the domain is not delegated.
        names: Vec<String>,
        /// Those that are the fleet's, by name or by address.
        ours: Vec<String>,
        /// A domain above whose delegation leads to the fleet: nobody but the
        /// fleet could be asked further.
        above: Option<String>,
        /// The domain does not exist at all.
        missing: bool,
        /// The address of one of the names could not be looked up: it may be
        /// a name of the fleet's all the same.
        unsure: bool,
    },
    /// The TXT records at a name.
    Txt(Vec<String>),
}

pub type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Parent: Send + Sync {
    /// `ours`: the names of the fleet's name servers.
    fn names<'a>(&'a self, domain: &'a str, ours: &'a [String]) -> Boxed<'a, Result<Seen, String>>;
    fn txt<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Seen, String>>;
}

/// The root servers (IANA's root hints).
const ROOTS: [&str; 18] = [
    "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17",
    "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33", "2001:503:ba3e::2:30", "2001:500:2f::f", "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35",
];
/// The whole way down may take so long.
const WITHIN: Duration = Duration::from_secs(12);
/// One server's answer.
const ANSWER_WITHIN: Duration = Duration::from_millis(1500);
/// Referrals followed.
const MAX_STEPS: usize = 12;
/// Servers of one zone asked before giving up.
const MAX_SERVERS: usize = 5;
/// More name servers than any domain has: an answer made to fill the store.
const MAX_NAMES: usize = 32;
/// A server that failed sooner than this was not reached at all (no route for
/// its address family): another is asked in its place.
const NO_ROUTE: Duration = Duration::from_millis(30);
/// Name servers whose addresses are looked up (a referral without glue).
const MAX_LOOKUPS: usize = 4;

// ---------------------------------------------------------- the messages ----

#[derive(Debug, Clone, PartialEq)]
pub enum Data {
    Ns(String),
    Addr(IpAddr),
    Txt(String),
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rr {
    pub name: String,
    pub data: Data,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Msg {
    pub rcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub answers: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
}

pub fn query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = vec![(id >> 8) as u8, id as u8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
    // EDNS: answers of up to 1232 bytes over UDP
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    Some(q)
}

/// A name in a message, lower case, and where it ends. A dot inside a label
/// is written `\.`, so that no name can pass for another.
fn name_at(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut labels, mut jumps, mut len_all, mut end) = (Vec::<String>::new(), 0, 0, None);
    loop {
        let len = *msg.get(at)? as usize;
        match len & 0xc0 {
            0xc0 => {
                end.get_or_insert(at + 2);
                at = (len & 0x3f) << 8 | *msg.get(at + 1)? as usize;
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
            }
            0 if len == 0 => return Some((labels.join("."), end.unwrap_or(at + 1))),
            0 => {
                len_all += len + 1;
                if len_all > 255 {
                    return None;
                }
                let label = msg.get(at + 1..at + 1 + len)?;
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase().replace('\\', "\\\\").replace('.', "\\."));
                at += 1 + len;
            }
            _ => return None,
        }
    }
}

/// Read the answer to `query(id, name, qtype)`; `None` when it is not that.
pub fn parse(msg: &[u8], id: u16, name: &str, qtype: u16) -> Option<Msg> {
    if msg.len() < 12 || msg[..2] != id.to_be_bytes() || msg[2] & 0x80 == 0 {
        return None;
    }
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
    if count(4) != 1 {
        return None;
    }
    let (asked, mut at) = name_at(msg, 12)?;
    if asked != name.trim_end_matches('.').to_ascii_lowercase() || msg.get(at..at + 4)? != [(qtype >> 8) as u8, qtype as u8, 0, 1] {
        return None;
    }
    at += 4;
    let mut out = Msg { rcode: msg[3] & 0x0f, authoritative: msg[2] & 0x04 != 0, truncated: msg[2] & 0x02 != 0, ..Default::default() };
    if out.truncated {
        return Some(out);
    }
    for (section, n) in [(0, count(6)), (1, count(8)), (2, count(10))] {
        for _ in 0..n {
            let (name, after) = name_at(msg, at)?;
            let head = msg.get(after..after + 10)?;
            let (kind, len) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[8], head[9]]) as usize);
            let from = after + 10;
            let raw = msg.get(from..from + len)?;
            let data = match (kind, len) {
                (rtype::NS, _) => Data::Ns(name_at(msg, from)?.0),
                (rtype::A, 4) => Data::Addr(IpAddr::from(<[u8; 4]>::try_from(raw).ok()?)),
                (rtype::AAAA, 16) => Data::Addr(IpAddr::from(<[u8; 16]>::try_from(raw).ok()?)),
                (rtype::TXT, _) => {
                    let (mut text, mut i) = (Vec::new(), 0);
                    while i < raw.len() {
                        let n = raw[i] as usize;
                        text.extend_from_slice(raw.get(i + 1..i + 1 + n)?);
                        i += 1 + n;
                    }
                    Data::Txt(String::from_utf8_lossy(&text).into_owned())
                }
                _ => Data::Other,
            };
            let list = match section {
                0 => &mut out.answers,
                1 => &mut out.authority,
                _ => &mut out.additional,
            };
            list.push(Rr { name, data });
            at = from + len;
        }
    }
    Some(out)
}

// ---------------------------------------------------------- the network ----

pub trait Net: Send + Sync {
    /// One server's answer; `None`: none that can be used.
    fn ask<'a>(&'a self, server: SocketAddr, name: &'a str, qtype: u16) -> Boxed<'a, Option<Msg>>;
    /// The addresses of a host, as this machine resolves them.
    fn addrs<'a>(&'a self, host: &'a str) -> Boxed<'a, Vec<IpAddr>>;
}

pub struct Internet;

fn random() -> [u8; 4] {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 4];
    let _ = ring::rand::SystemRandom::new().fill(&mut bytes);
    bytes
}

async fn over_udp(server: SocketAddr, name: &str, qtype: u16) -> Option<Msg> {
    let id = u16::from_be_bytes([random()[0], random()[1]]);
    let q = query(id, name, qtype)?;
    // (connected: only this server's datagrams arrive, on a port the kernel picks at random)
    let bind: SocketAddr = if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = tokio::net::UdpSocket::bind(bind).await.ok()?;
    socket.connect(server).await.ok()?;
    socket.send(&q).await.ok()?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = socket.recv(&mut buf).await.ok()?;
        if let Some(msg) = parse(&buf[..n], id, name, qtype) {
            return Some(msg);
        }
    }
}

async fn over_tcp(server: SocketAddr, name: &str, qtype: u16) -> Option<Msg> {
    let id = u16::from_be_bytes([random()[0], random()[1]]);
    let q = query(id, name, qtype)?;
    let mut tcp = tokio::net::TcpStream::connect(server).await.ok()?;
    tcp.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await.ok()?;
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len).await.ok()?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut buf).await.ok()?;
    parse(&buf, id, name, qtype).filter(|m| !m.truncated)
}

impl Net for Internet {
    fn ask<'a>(&'a self, server: SocketAddr, name: &'a str, qtype: u16) -> Boxed<'a, Option<Msg>> {
        Box::pin(async move {
            match tokio::time::timeout(ANSWER_WITHIN, over_udp(server, name, qtype)).await {
                Ok(Some(msg)) if !msg.truncated => Some(msg),
                // cut short, or UDP does not get through
                _ => tokio::time::timeout(ANSWER_WITHIN, over_tcp(server, name, qtype)).await.ok().flatten(),
            }
        })
    }

    fn addrs<'a>(&'a self, host: &'a str) -> Boxed<'a, Vec<IpAddr>> {
        Box::pin(async move {
            // (the final dot: no search domain of this machine is tried)
            match tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((format!("{host}."), 53))).await {
                Ok(Ok(found)) => found.map(|a| a.ip().to_canonical()).collect(),
                _ => Vec::new(),
            }
        })
    }
}

// ------------------------------------------------------------- the walk ----

pub struct Walk {
    net: Arc<dyn Net>,
    roots: Vec<SocketAddr>,
    /// Private addresses may be asked (a network with a root of its own).
    private: bool,
    /// The addresses of the fleet's nodes.
    fleet: Box<dyn Fn() -> HashSet<IpAddr> + Send + Sync>,
}

/// Where the way down ended.
enum End {
    /// An answer of a server responsible for the name.
    Answer(Msg),
    /// The parent names these for `domain` itself.
    Delegated(Vec<String>, Vec<Rr>),
    /// The delegation of this domain above leads to the fleet.
    Fleet(String),
}

fn below(name: &str, parent: &str) -> bool {
    parent.is_empty() && !name.is_empty() || name.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.'))
}

fn ns_of(rrs: &[Rr], owner: &str) -> Vec<String> {
    let mut names: Vec<String> = rrs.iter().filter(|r| r.name == owner).filter_map(|r| if let Data::Ns(n) = &r.data { Some(n.clone()) } else { None }).collect();
    names.sort();
    names.dedup();
    names
}

fn addrs_in(rrs: &[Rr], host: &str) -> Vec<IpAddr> {
    rrs.iter().filter(|r| r.name == host).filter_map(|r| if let Data::Addr(ip) = r.data { Some(ip.to_canonical()) } else { None }).collect()
}

impl Walk {
    /// `roots`: other root servers than the internet's (a network of its
    /// own); then every server is asked on the port of the first of them.
    pub fn new(net: Arc<dyn Net>, roots: Vec<SocketAddr>, fleet: impl Fn() -> HashSet<IpAddr> + Send + Sync + 'static) -> Walk {
        let private = !roots.is_empty();
        let roots = if private { roots } else { ROOTS.iter().filter_map(|ip| Some(SocketAddr::new(ip.parse().ok()?, 53))).collect() };
        Walk { net, roots, private, fleet: Box::new(fleet) }
    }

    fn port(&self) -> u16 {
        self.roots.first().map_or(53, |r| r.port())
    }

    /// The addresses of the name servers `names`, from the referral's own
    /// (`glue`) or looked up; none of the fleet's.
    async fn servers(&self, names: &[String], glue: &[Rr], ours: &[String], fleet: &HashSet<IpAddr>) -> (Vec<SocketAddr>, bool) {
        let (mut found, mut led_here, mut lookups) = (Vec::new(), false, 0);
        for name in names {
            if ours.contains(name) {
                led_here = true;
                continue;
            }
            let mut addrs = addrs_in(glue, name);
            if addrs.is_empty() && lookups < MAX_LOOKUPS && found.len() < MAX_SERVERS {
                lookups += 1;
                addrs = self.net.addrs(name).await;
            }
            if addrs.iter().any(|ip| fleet.contains(ip)) {
                led_here = true;
                continue;
            }
            found.extend(addrs.into_iter().filter(|ip| self.private || !crate::edge::upstream::is_private_or_reserved_ip(*ip)).map(|ip| SocketAddr::new(ip, self.port())));
        }
        found.sort_by_key(|a| a.is_ipv6());
        (found, led_here)
    }

    /// Go down from the root to whoever answers for `name`. With `stop`, the
    /// referral for `name` itself is the end.
    async fn down(&self, name: &str, qtype: u16, ours: &[String], stop: bool) -> Result<End, String> {
        let fleet = (self.fleet)();
        let mut servers = self.roots.clone();
        // (not always the same root server first)
        let v4 = servers.iter().filter(|s| s.is_ipv4()).count();
        if v4 > 1 {
            servers[..v4].rotate_left(u32::from_be_bytes(random()) as usize % v4);
        }
        let mut cut = String::new();
        for _ in 0..MAX_STEPS {
            let mut next = None;
            let mut asked = 0;
            for server in servers.iter().take(MAX_SERVERS + ROOTS.len()) {
                if asked == MAX_SERVERS {
                    break;
                }
                let started = tokio::time::Instant::now();
                let answer = self.net.ask(*server, name, qtype).await;
                if answer.is_some() || started.elapsed() >= NO_ROUTE {
                    asked += 1;
                }
                let Some(msg) = answer else { continue };
                if stop && !ns_of(&msg.answers, name).is_empty() && msg.authoritative {
                    // (it answers for the domain as well as for its parent)
                    return Ok(End::Delegated(ns_of(&msg.answers, name), msg.additional));
                }
                // a referral: name servers of a domain between where we are and the name
                let owner = msg.authority.iter().find(|r| matches!(r.data, Data::Ns(_)) && below(&r.name, &cut) && (r.name == name || below(name, &r.name))).map(|r| r.name.clone());
                match owner {
                    Some(owner) if msg.rcode == 0 && !msg.authoritative || owner_is_name(&msg, name) => {
                        next = Some((owner.clone(), ns_of(&msg.authority, &owner), msg.additional));
                        break;
                    }
                    _ if msg.authoritative && matches!(msg.rcode, 0 | 3) => return Ok(End::Answer(msg)),
                    // refused, broken or not responsible: another server
                    _ => continue,
                }
            }
            let Some((owner, names, glue)) = next else {
                let of = if cut.is_empty() { "the root".to_string() } else { format!("'{cut}'") };
                return Err(format!("no name server of {of} gave a usable answer"));
            };
            if stop && owner == name {
                return Ok(End::Delegated(names, glue));
            }
            let (found, led_here) = self.servers(&names, &glue, ours, &fleet).await;
            if found.is_empty() {
                return if led_here { Ok(End::Fleet(owner)) } else { Err(format!("the name servers of '{owner}' have no address")) };
            }
            (cut, servers) = (owner, found);
        }
        Err("too many referrals".into())
    }
}

/// Some servers set the authoritative bit on a referral: it is one when it
/// names servers for the very name asked about and answers nothing.
fn owner_is_name(msg: &Msg, name: &str) -> bool {
    msg.rcode == 0 && msg.answers.is_empty() && !ns_of(&msg.authority, name).is_empty()
}

impl Parent for Walk {
    fn names<'a>(&'a self, domain: &'a str, ours: &'a [String]) -> Boxed<'a, Result<Seen, String>> {
        Box::pin(async move {
            let look = async {
                Ok(match self.down(domain, rtype::NS, ours, true).await? {
                    End::Fleet(above) => Seen::Names { names: Vec::new(), ours: Vec::new(), above: Some(above), missing: false, unsure: false },
                    End::Answer(msg) => Seen::Names { names: Vec::new(), ours: Vec::new(), above: None, missing: msg.rcode == 3, unsure: false },
                    End::Delegated(names, _) if names.len() > MAX_NAMES => return Err(format!("the registry names {} name servers", names.len())),
                    End::Delegated(names, glue) => {
                        let mut unsure = false;
                        let mut mine: Vec<String> = names.iter().filter(|n| ours.contains(n)).cloned().collect();
                        if mine.len() < super::need(ours) {
                            // name servers of another name at the fleet's addresses are the fleet's too
                            let fleet = (self.fleet)();
                            for name in names.iter().filter(|n| !ours.contains(n)).take(MAX_LOOKUPS) {
                                let mut addrs = addrs_in(&glue, name);
                                if addrs.is_empty() {
                                    addrs = self.net.addrs(name).await;
                                }
                                unsure |= addrs.is_empty();
                                if !addrs.is_empty() && addrs.iter().all(|ip| fleet.contains(ip)) {
                                    mine.push(name.clone());
                                }
                            }
                            mine.sort();
                        }
                        Seen::Names { names, ours: mine, above: None, missing: false, unsure }
                    }
                })
            };
            tokio::time::timeout(WITHIN, look).await.map_err(|_| "the registry did not answer in time".to_string())?
        })
    }

    fn txt<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Seen, String>> {
        Box::pin(async move {
            let look = async {
                Ok(match self.down(name, rtype::TXT, &[], false).await? {
                    End::Answer(msg) => Seen::Txt(msg.answers.iter().filter(|r| r.name == name).filter_map(|r| if let Data::Txt(t) = &r.data { Some(t.clone()) } else { None }).collect()),
                    _ => Seen::Txt(Vec::new()),
                })
            };
            tokio::time::timeout(WITHIN, look).await.map_err(|_| "the domain's name servers did not answer in time".to_string())?
        })
    }
}
