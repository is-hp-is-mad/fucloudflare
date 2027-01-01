//! E-mail routing: mail for addresses of a zone is taken over SMTP and
//! passed on to mailboxes elsewhere, as the zone's rules say.
//!
//! Nothing is stored. A message is handed to its destinations while the
//! sender still waits for the answer to its DATA: it hears "250" only once
//! every destination has taken the message, a temporary error when one of
//! them could not right now (it will try again; destinations that already
//! have the message are not given it twice), and a permanent one when none
//! of them wants it. A sender is never told "accepted" for a message that
//! then gets lost, and no bounces are made up here.
//!
//! The envelope sender is rewritten (SRS) to an address of the zone, so
//! that the destination's SPF check sees a sender we may speak for; a
//! bounce to such an address finds its way back to the original sender.
//!
//! Outgoing mail goes straight to the destination's mail exchangers, or --
//! where the network does not let port 25 out -- through a relay.

use crate::auth::base32;
use crate::store::{Snapshot, Store};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Largest message taken, in bytes.
pub(crate) const MAX_MESSAGE: usize = 25 << 20;
/// Concurrent SMTP sessions (keeps memory bounded on small nodes).
const MAX_SESSIONS: usize = 64;
/// What a message may hold before it counts as large. Every session may hold
/// that much, so that ordinary mail waits for nobody.
const SMALL_MESSAGE: usize = 256 << 10;
/// Large messages in flight at once (avoids OOM under large-message floods),
/// and of those from one address (an IPv6 /64), which may send them slowly.
const MAX_INFLIGHT_DATA: usize = 4;
const MAX_LARGE_PER_PEER: u32 = 2;
/// Sessions at once from one address (an IPv6 /64): one sender cannot hold all of them.
const MAX_SESSIONS_PER_PEER: u32 = 8;
/// The longest a message may take to arrive after DATA, however it trickles in.
const DATA_DEADLINE: Duration = Duration::from_secs(600);
/// Commands in one session (NOOP and RSET included) before it is closed.
const MAX_COMMANDS: usize = 1000;
const MAX_DELIVERED: usize = 10_000;
const MAX_REPLY_LINES: usize = 100;
/// Characters of a server's reply kept (its lines joined).
const MAX_REPLY_TEXT: usize = 600;
pub(crate) const MAX_RECIPIENTS: usize = 50;
const MAX_LINE: usize = 4096;
/// A message that passed through this many servers is going in circles.
const MAX_HOPS: usize = 30;
/// Header fields one message may have. Real mail has a few dozen; tens of
/// thousands only make work (each is parsed, and signed when forwarded).
const MAX_FIELDS: usize = 1000;

/// The number of header fields at the top of a message (continuation lines
/// belong to the field above them).
fn header_fields(message: &[u8]) -> usize {
    message
        .split(|b| *b == b'\n')
        .take_while(|l| !l.is_empty() && *l != b"\r")
        .filter(|l| !matches!(l.first(), Some(b' ' | b'\t')))
        .count()
}
pub(crate) const IDLE: Duration = Duration::from_secs(120);
const ACTIVITY_KEPT: usize = 200;
/// How long a rewritten sender address takes bounces.
const SRS_DAYS: i64 = 21;
/// The day (since 1970) from which rewritten addresses are signed for their
/// zone too: one made before then (signed without it) still takes bounces
/// at any zone of the fleet, until it is too old (21 days later, none is).
const SRS_ZONE_BOUND_FROM: i64 = 20_806; // 2026-12-19
/// Largest bounce passed back to an original sender: a bounce is a short
/// report, and anything a stranger sends to a rewritten address with an
/// empty sender goes on to that sender, so it must not carry much.
const MAX_BOUNCE: usize = 1 << 20;
/// Bounces passed back to one original sender per hour (on each node).
const BOUNCES_PER_HOUR: u32 = 10;
/// Copies of forwarded mail a zone of a non-administrator may send out per
/// hour (on each node): its rules name destinations nobody confirmed, so a
/// catch-all to strangers must not make the fleet a spam cannon.
const USER_ZONE_COPIES_PER_HOUR: u32 = 500;

/// What becomes of mail for an address.
#[derive(Debug, Clone, PartialEq)]
pub enum Route {
    /// Pass it on to these mailboxes; the sender is rewritten to an address of this zone.
    Forward { to: Vec<String>, zone: String },
    /// Hand the message to a Worker script's `email(message, env, ctx)` handler.
    Worker { script: String, zone: String },
    /// A bounce for a sender we rewrote: back to the original sender, as it is.
    Bounce { to: String },
    /// Take it and throw it away.
    Drop,
    /// Not ours, or nobody there: the SMTP reply to give.
    Reject(&'static str),
}

/// Where mail for this recipient goes, by the rules of its zone.
pub fn route(snap: &Snapshot, secret: &[u8], recipient: &str, today: i64) -> Route {
    let Some((local, domain)) = recipient.rsplit_once('@') else { return Route::Reject("501 5.1.3 that is not an address") };
    // (the real sender inside a rewritten address keeps its spelling)
    let as_written = local;
    let (local, domain) = (local.to_ascii_lowercase(), domain.trim_end_matches('.').to_ascii_lowercase());
    let Some(zone) = snap.find_zone(&domain).filter(|z| z.zone.settings.email_routing && !z.zone.paused) else {
        // (a domain on its way here, not seen handed over yet: its mail is to come again, not to bounce)
        if snap.find_zone(&domain).is_none() && snap.waiting_zone(&domain).is_some_and(|z| z.zone.settings.email_routing) {
            return Route::Reject("451 4.7.1 that domain is not active here yet, try again later");
        }
        return Route::Reject("550 5.7.1 mail for that domain is not handled here");
    };
    if local.starts_with("srs0=") {
        return match srs_reverse(secret, as_written, &zone.zone.name, today) {
            Some(original) => Route::Bounce { to: original },
            None => Route::Reject("550 5.1.1 that return address is not valid (any more)"),
        };
    }
    let address = format!("{local}@{domain}");
    // "name+tag@" is "name@" unless there is a rule for the tagged address itself
    let plain = local.split_once('+').map(|(name, _)| format!("{name}@{domain}"));
    let rule = zone
        .email_rules
        .iter()
        .find(|r| r.address == address)
        .or_else(|| zone.email_rules.iter().find(|r| Some(&r.address) == plain.as_ref()))
        .or_else(|| zone.email_rules.iter().find(|r| r.address == "*"));
    match rule {
        Some(rule) if rule.action == "drop" => Route::Drop,
        Some(rule) if rule.action == "worker" => match &rule.worker {
            // a user's Worker takes mail only for that user's zones (crate::tenancy::may_reference)
            Some(script) if snap.workers.get(script).is_some_and(|w| !crate::tenancy::may_reference(w.owner.as_deref(), zone.zone.owner.as_deref())) => {
                Route::Reject("550 5.1.1 email worker not configured")
            }
            Some(script) => Route::Worker { script: script.clone(), zone: zone.zone.name.clone() },
            None => Route::Reject("550 5.1.1 email worker not configured"),
        },
        Some(rule) => Route::Forward { to: rule.destinations.clone(), zone: zone.zone.name.clone() },
        None => Route::Reject("550 5.1.1 no such address here"),
    }
}

// ------------------------------------------------------------------ SRS ----

/// The hash in a rewritten address: over the day, the real sender and the
/// zone it was rewritten to (`None`: the hash of addresses made before
/// [`SRS_ZONE_BOUND_FROM`], which did not cover the zone).
fn srs_hash(secret: &[u8], stamp: &str, domain: &str, local: &str, zone: Option<&str>) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let text = match zone {
        Some(zone) => format!("srs {stamp} {domain} {local} {}", zone.trim_end_matches('.')),
        None => format!("srs {stamp} {domain} {local}"),
    }
    .to_ascii_lowercase();
    base32(&ring::hmac::sign(&key, text.as_bytes()).as_ref()[..5])[..6].to_ascii_lowercase()
}

/// The day as two base32 characters (it wraps after 1024 days).
fn srs_stamp(day: i64) -> String {
    let day = day.rem_euclid(1024) as u16;
    base32(&[(day >> 2) as u8, ((day & 3) << 6) as u8])[..2].to_ascii_lowercase()
}

/// The sender to pass a forwarded message on with: an address of ours that
/// leads back to the real one. The empty sender (a bounce) stays empty.
pub fn srs_forward(secret: &[u8], sender: &str, zone: &str, today: i64) -> String {
    let Some((local, domain)) = sender.rsplit_once('@') else { return String::new() };
    let stamp = srs_stamp(today);
    format!("srs0={}={stamp}={}={local}@{zone}", srs_hash(secret, &stamp, domain, local, Some(zone)), domain.to_ascii_lowercase())
}

/// The real sender behind a rewritten address of `zone` (its local part),
/// if we made it for that zone and not too long ago.
fn srs_reverse(secret: &[u8], local: &str, zone: &str, today: i64) -> Option<String> {
    let mut parts = local.splitn(5, '=');
    let (_, hash, stamp, domain, original) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let (hash, stamp, domain) = (hash.to_ascii_lowercase(), stamp.to_ascii_lowercase(), domain.to_ascii_lowercase());
    let made = (0..=SRS_DAYS).map(|age| today - age).find(|day| srs_stamp(*day) == stamp)?;
    let signed = |zone: Option<&str>| crate::auth::ct_eq(hash.as_bytes(), srs_hash(secret, &stamp, &domain, original, zone).as_bytes());
    // (one made before the hash covered the zone: by the hash without it)
    if !signed(Some(zone)) && !(made < SRS_ZONE_BOUND_FROM && signed(None)) {
        return None;
    }
    (!domain.is_empty() && !original.is_empty()).then(|| format!("{original}@{domain}"))
}

// ------------------------------------------------- mail exchangers (DNS) ----

/// Skip a (possibly compressed) name; returns the offset after it.
pub(crate) fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)? as usize;
        if len & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        if len == 0 {
            return Some(at + 1);
        }
        at += 1 + len;
    }
}

/// Read a (possibly compressed) name.
pub(crate) fn read_name(msg: &[u8], mut at: usize) -> Option<String> {
    let (mut labels, mut jumps) = (Vec::new(), 0);
    loop {
        let len = *msg.get(at)? as usize;
        if len & 0xc0 == 0xc0 {
            at = (len & 0x3f) << 8 | *msg.get(at + 1)? as usize;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
        } else if len == 0 {
            return Some(labels.join("."));
        } else {
            labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).to_ascii_lowercase());
            at += 1 + len;
        }
    }
}

fn mx_query(id: u16, domain: &str) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in domain.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    q.extend_from_slice(&[0, 0, 15, 0, 1]);
    q
}

/// The mail exchangers in an answer, best first. Ok(empty): the domain has
/// none (mail then goes to the domain itself). Err: it takes no mail at
/// all, or does not exist (permanent), or the answer is no good (temporary).
fn mx_answer(msg: &[u8], id: u16) -> Result<Vec<String>, Failure> {
    let short = || Failure::temporary("the DNS answer about the mail exchangers is malformed");
    if msg.len() < 12 || msg[0] != (id >> 8) as u8 || msg[1] != id as u8 {
        return Err(short());
    }
    match msg[3] & 0x0f {
        0 => {}
        3 => return Err(Failure::permanent("the destination's domain does not exist")),
        _ => return Err(Failure::temporary("the DNS lookup of the mail exchangers failed")),
    }
    let (questions, answers) = (u16::from_be_bytes([msg[4], msg[5]]), u16::from_be_bytes([msg[6], msg[7]]));
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(msg, at).ok_or_else(short)? + 4;
    }
    let mut found: Vec<(u16, String)> = Vec::new();
    for _ in 0..answers {
        at = skip_name(msg, at).ok_or_else(short)?;
        let head = msg.get(at..at + 10).ok_or_else(short)?;
        let (rtype, len) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[8], head[9]]) as usize);
        at += 10;
        if at + len > msg.len() {
            return Err(short());
        }
        if rtype == 15 {
            if len < 2 {
                return Err(short());
            }
            let preference = u16::from_be_bytes([*msg.get(at).ok_or_else(short)?, *msg.get(at + 1).ok_or_else(short)?]);
            found.push((preference, read_name(msg, at + 2).ok_or_else(short)?));
        }
        at += len;
    }
    if found.iter().any(|(_, host)| host.is_empty()) {
        return Err(Failure::permanent("the destination's domain says that it takes no mail"));
    }
    found.sort();
    Ok(found.into_iter().map(|(_, host)| host).collect())
}

/// The DNS server this host asks (the first one in /etc/resolv.conf).
pub(crate) async fn system_resolver() -> SocketAddr {
    tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .ok()
        .and_then(|text| text.lines().find_map(|l| l.strip_prefix("nameserver")?.trim().parse::<IpAddr>().ok()))
        .map_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)), |ip| SocketAddr::new(ip, 53))
}

/// The hosts to hand mail for a domain to, best first.
pub(crate) async fn mail_exchangers(resolver: SocketAddr, domain: &str) -> Result<Vec<String>, Failure> {
    let down = || Failure::temporary("the DNS server could not be asked about the mail exchangers");
    let id = u16::from_be_bytes([ring_random()[0], ring_random()[1]]);
    let query = mx_query(id, domain);
    let asked = async {
        let bind: SocketAddr = if resolver.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
        let socket = UdpSocket::bind(bind).await?;
        socket.send_to(&query, resolver).await?;
        let mut buf = vec![0u8; 4096];
        // only the resolver's answer counts (another sender guessing the id could name other exchangers)
        let n = loop {
            let (n, from) = socket.recv_from(&mut buf).await?;
            if from == resolver {
                break n;
            }
        };
        buf.truncate(n);
        if n > 2 && buf[2] & 0x02 != 0 {
            // cut short: the same question over TCP
            let mut tcp = TcpStream::connect(resolver).await?;
            tcp.write_all(&(query.len() as u16).to_be_bytes()).await?;
            tcp.write_all(&query).await?;
            let mut len = [0u8; 2];
            tcp.read_exact(&mut len).await?;
            buf = vec![0u8; u16::from_be_bytes(len) as usize];
            tcp.read_exact(&mut buf).await?;
        }
        std::io::Result::Ok(buf)
    };
    let answer = tokio::time::timeout(Duration::from_secs(8), asked).await.map_err(|_| down())?.map_err(|_| down())?;
    let hosts = mx_answer(&answer, id)?;
    Ok(if hosts.is_empty() { vec![domain.to_string()] } else { hosts })
}

fn ring_random() -> [u8; 2] {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 2];
    let _ = ring::rand::SystemRandom::new().fill(&mut bytes);
    bytes
}

/// Why a message could not be handed on.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    /// Trying again will not help.
    pub permanent: bool,
    pub message: String,
}

impl Failure {
    pub(crate) fn temporary(message: impl Into<String>) -> Failure {
        Failure { permanent: false, message: message.into() }
    }
    pub(crate) fn permanent(message: impl Into<String>) -> Failure {
        Failure { permanent: true, message: message.into() }
    }
}

// ------------------------------------------------------------ SMTP out ----

/// A server that takes our outgoing mail for everybody (a "smarthost"),
/// for networks that do not let port 25 out.
#[derive(Debug, Clone, PartialEq)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    /// TLS from the first byte (smtps://) instead of STARTTLS.
    pub implicit_tls: bool,
    pub login: Option<(String, String)>,
}

impl Relay {
    /// smtp://[user:password@]host[:587] (STARTTLS, which is then required)
    /// or smtps://[user:password@]host[:465].
    pub fn parse(url: &str) -> Result<Relay, String> {
        let decode = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned();
        let (implicit_tls, rest) = match url.trim().split_once("://") {
            Some(("smtp", rest)) => (false, rest),
            Some(("smtps", rest)) => (true, rest),
            _ => return Err(format!("'{url}' is not an smtp:// or smtps:// URL")),
        };
        let rest = rest.trim_end_matches('/');
        let (login, server) = match rest.rsplit_once('@') {
            Some((login, server)) => {
                let (user, password) = login.split_once(':').unwrap_or((login, ""));
                (Some((decode(user), decode(password))), server)
            }
            None => (None, rest),
        };
        let (host, port) = match server.rsplit_once(':') {
            Some((host, port)) if !host.ends_with(']') || port.bytes().all(|b| b.is_ascii_digit()) => {
                (host, port.parse::<u16>().map_err(|_| format!("'{port}' is not a port"))?)
            }
            _ => (server, if implicit_tls { 465 } else { 587 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        if host.is_empty() {
            return Err(format!("'{url}' names no server"));
        }
        Ok(Relay { host, port, implicit_tls, login })
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// One SMTP connection, either way round: lines in, lines out.
pub(crate) struct Conn {
    io: Option<Box<dyn Io>>,
    buf: Vec<u8>,
}

impl Conn {
    pub(crate) fn new(io: impl Io + 'static) -> Conn {
        Conn { io: Some(Box::new(io)), buf: Vec::new() }
    }

    fn io(&mut self) -> std::io::Result<&mut Box<dyn Io>> {
        self.io.as_mut().ok_or_else(|| std::io::Error::other("the connection is gone"))
    }

    async fn fill(&mut self) -> std::io::Result<()> {
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(IDLE, self.io()?.read(&mut chunk)).await.map_err(|_| std::io::Error::other("timed out"))??;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    /// The next line, without its line end. Ok(None): it is longer than a line may be.
    async fn line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(end) = self.buf.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=end).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if self.buf.len() > MAX_LINE {
                self.buf.clear();
                return Ok(None);
            }
            self.fill().await?;
        }
    }

    pub(crate) async fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let io = self.io()?;
        tokio::time::timeout(IDLE, async {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await
        .map_err(|_| std::io::Error::other("timed out"))?
    }

    /// A server's reply: its code and the text of all its lines, joined
    /// with spaces (a refusal often says why only on its first lines, as
    /// Gmail's do), at most [`MAX_REPLY_TEXT`] characters.
    pub(crate) async fn reply(&mut self) -> Result<(u16, String), Failure> {
        let lost = |e: std::io::Error| Failure::temporary(format!("the connection to the next server broke: {e}"));
        let mut said: Vec<String> = Vec::new();
        for _ in 0..MAX_REPLY_LINES {
            let line = self.line().await.map_err(lost)?.unwrap_or_default();
            let text = String::from_utf8_lossy(&line).into_owned();
            let code = text.get(..3).and_then(|c| c.parse::<u16>().ok()).ok_or_else(|| Failure::temporary("the next server does not speak SMTP"))?;
            let words = text.get(4..).unwrap_or_default().trim();
            if !words.is_empty() {
                said.push(words.to_string());
            }
            if text.as_bytes().get(3) != Some(&b'-') {
                let mut joined = said.join(" ");
                if let Some((cut, _)) = joined.char_indices().nth(MAX_REPLY_TEXT) {
                    joined.truncate(cut);
                    joined.push('…');
                }
                return Ok((code, joined));
            }
        }
        Err(Failure::temporary("the next server sent too many reply lines"))
    }

    /// Say something and expect a reply of a class (2 for 2xx ...); a
    /// refusal is the failure the server makes it: 4xx for now, 5xx for good.
    async fn command(&mut self, line: &str, class: u16) -> Result<String, Failure> {
        let lost = |e: std::io::Error| Failure::temporary(format!("the connection to the next server broke: {e}"));
        self.send(format!("{line}\r\n").as_bytes()).await.map_err(lost)?;
        self.expect(class).await
    }

    async fn expect(&mut self, class: u16) -> Result<String, Failure> {
        let (code, text) = self.reply().await?;
        if code / 100 == class {
            return Ok(text);
        }
        Err(Failure { permanent: code / 100 == 5, message: format!("the next server said: {code} {text}") })
    }

    /// EHLO, and what the server offers (upper case, one keyword per line).
    async fn ehlo(&mut self, name: &str) -> Result<Vec<String>, Failure> {
        let lost = |e: std::io::Error| Failure::temporary(format!("the connection to the next server broke: {e}"));
        self.send(format!("EHLO {name}\r\n").as_bytes()).await.map_err(lost)?;
        let mut offers = Vec::new();
        for _ in 0..MAX_REPLY_LINES {
            let line = self.line().await.map_err(lost)?.unwrap_or_default();
            let text = String::from_utf8_lossy(&line).into_owned();
            if !text.starts_with("250") {
                return Err(Failure { permanent: text.starts_with('5'), message: format!("the next server said: {text}") });
            }
            offers.push(text.get(4..).unwrap_or_default().to_ascii_uppercase());
            if text.as_bytes().get(3) != Some(&b'-') {
                return Ok(offers);
            }
        }
        Err(Failure::temporary("the next server sent too many EHLO lines"))
    }

    pub(crate) async fn start_tls(&mut self, config: Arc<rustls::ClientConfig>, name: &str) -> Result<(), Failure> {
        let io = self.io.take().ok_or_else(|| Failure::temporary("the connection is gone"))?;
        let name = rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|_| Failure::temporary("the next server has no usable name for TLS"))?;
        let tls = tokio::time::timeout(Duration::from_secs(20), tokio_rustls::TlsConnector::from(config).connect(name, io)).await;
        match tls {
            Ok(Ok(stream)) => {
                let stream: Box<dyn Io> = Box::new(stream);
                (self.io, self.buf) = (Some(stream), Vec::new());
                Ok(())
            }
            Ok(Err(e)) => Err(Failure::temporary(format!("TLS with the next server failed: {e}"))),
            Err(_) => Err(Failure::temporary("TLS with the next server timed out")),
        }
    }
}

/// The address a sender's sessions are counted under: an IPv6 address by
/// its /64, which one sender usually holds whole.
pub(crate) fn peer_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut s = v6.segments();
            s[4..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(s))
        }
        v4 => v4,
    }
}

/// Every line end as CRLF: a bare CR or a bare LF, which a server further
/// on may read as a line end where this one did not (SMTP smuggling: a
/// message ended early, and one of the sender's own made up behind it),
/// becomes one.
pub(crate) fn crlf_lines(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\r' if data.get(i + 1) == Some(&b'\n') => {
                out.extend_from_slice(b"\r\n");
                i += 1;
            }
            b'\r' | b'\n' => out.extend_from_slice(b"\r\n"),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// A message as it goes over the wire after DATA: lines that start with a
/// dot get another one, and a line with a single dot ends it.
fn wire_form(data: &[u8]) -> Vec<u8> {
    let data = crlf_lines(data);
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut at_line_start = true;
    for b in &data {
        if at_line_start && *b == b'.' {
            out.push(b'.');
        }
        out.push(*b);
        at_line_start = *b == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// How to talk to the server a message is handed to.
pub(crate) struct Hop<'a> {
    /// Name to verify (or just to name) in TLS.
    pub(crate) name: &'a str,
    /// The TLS configuration to use for STARTTLS, if any.
    pub(crate) tls: Option<Arc<rustls::ClientConfig>>,
    /// Without TLS nothing is sent (relays: the password would go in the clear).
    pub(crate) require_tls: bool,
    pub(crate) login: Option<&'a (String, String)>,
}

/// One SMTP transaction: this message, from this sender, to these mailboxes.
pub(crate) async fn submit(conn: &mut Conn, helo: &str, hop: Hop<'_>, from: &str, to: &[String], data: &[u8]) -> Result<(), Failure> {
    submit_within(conn, helo, hop, from, to, data, Duration::from_secs(86_400)).await.map_err(|(e, _)| e)
}

/// How long the message itself may take to go over, and the server to say
/// it took it, once DATA was accepted (RFC 5321 gives the final reply ten
/// minutes; the node that handed the message over waits less).
pub(crate) const BODY_WAIT: Duration = Duration::from_secs(300);

/// [`submit`], with `head` for everything up to the go-ahead for the
/// message, and [`BODY_WAIT`] after it. The flag says whether the message
/// was on its way when it failed: the server may have it, so it is not
/// to be sent to another one now. A server that answers the message with a
/// refusal (4xx, 5xx) does not have it.
pub(crate) async fn submit_within(conn: &mut Conn, helo: &str, hop: Hop<'_>, from: &str, to: &[String], data: &[u8], head: Duration) -> Result<(), (Failure, bool)> {
    match tokio::time::timeout(head, submit_head(conn, helo, hop, from, to)).await {
        Err(_) => return Err((Failure::temporary("the next server timed out"), false)),
        Ok(Err(e)) => return Err((e, false)),
        Ok(Ok(())) => {}
    }
    let lost = |e: std::io::Error| Failure::temporary(format!("the connection to the next server broke: {e}"));
    let body = async {
        conn.send(&wire_form(data)).await.map_err(|e| (lost(e), true))?;
        // a reply that refuses the message says the server does not have it;
        // no reply (the connection broke) leaves that open
        let (code, text) = conn.reply().await.map_err(|e| (e, true))?;
        if code / 100 == 2 {
            return Ok(());
        }
        Err((Failure { permanent: code / 100 == 5, message: format!("the next server said: {code} {text}") }, false))
    };
    match tokio::time::timeout(BODY_WAIT, body).await {
        Err(_) => Err((Failure::temporary("the next server did not say whether it took the message"), true)),
        Ok(Err(e)) => Err(e),
        Ok(Ok(())) => {
            let _ = conn.send(b"QUIT\r\n").await;
            Ok(())
        }
    }
}

/// How a failure to start TLS (STARTTLS refused, or the handshake failed)
/// begins: see [`tls_failed`].
const TLS_FAILED: &str = "TLS could not be started with the next server: ";

/// Whether the failure was in starting TLS, before anything of the message
/// went: an exchanger may then be tried again without it, as mail servers
/// do when TLS is only taken if offered.
pub(crate) fn tls_failed(e: &Failure) -> bool {
    e.message.starts_with(TLS_FAILED)
}

/// Greeting, EHLO, STARTTLS, login, the envelope, DATA.
async fn submit_head(conn: &mut Conn, helo: &str, hop: Hop<'_>, from: &str, to: &[String]) -> Result<(), Failure> {
    conn.expect(2).await?;
    let mut offers = conn.ehlo(helo).await?;
    let secured = match &hop.tls {
        Some(config) if offers.iter().any(|o| o == "STARTTLS") => {
            let started = async {
                conn.command("STARTTLS", 2).await?;
                conn.start_tls(config.clone(), hop.name).await
            };
            started.await.map_err(|e| Failure::temporary(format!("{TLS_FAILED}{}", e.message)))?;
            offers = conn.ehlo(helo).await?;
            true
        }
        _ => false,
    };
    if hop.require_tls && !secured {
        return Err(Failure::temporary("the relay does not offer TLS: not sending the password or the mail in the clear"));
    }
    if let Some((user, password)) = hop.login {
        if !offers.iter().any(|o| o.starts_with("AUTH") && o.contains("PLAIN")) {
            return Err(Failure::temporary("the relay does not take a login the way we give it (AUTH PLAIN)"));
        }
        let token = base64_std(format!("\0{user}\0{password}").as_bytes());
        conn.command(&format!("AUTH PLAIN {token}"), 2).await.map_err(|e| {
            // what the relay said may name the account: in the log only
            tracing::warn!("the relay does not accept our login: {}", e.message);
            Failure::temporary("the relay does not accept our login")
        })?;
    }
    conn.command(&format!("MAIL FROM:<{from}>"), 2).await?;
    for recipient in to {
        conn.command(&format!("RCPT TO:<{recipient}>"), 2).await?;
    }
    conn.command("DATA", 3).await?;
    Ok(())
}

/// Base64 with padding (what AUTH wants).
fn base64_std(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (*b as u32) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

// ------------------------------------------------------------- the node ----

/// The delivery report [`Mail::tell_sender`] sends: from the zone's
/// mailer-daemon, naming the addresses that refused the message (as the
/// sender wrote them), not where they lead.
fn refusal_report(zone: &str, sender: &str, refused: &[String], now: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let list: String = refused.iter().map(|r| format!("  {r}\n")).collect();
    let text = format!(
        "Your message could not be delivered to these addresses:\n\n{list}\nIt was refused where it was to be passed on. Trying again will not help.\nThe other addresses you sent it to have it.\n"
    );
    crate::mail_out::compose("Mail Delivery System", &format!("mailer-daemon@{zone}"), sender, "Undelivered mail: not delivered to some addresses", &text, now)
}

fn today() -> i64 {
    chrono::Utc::now().timestamp().div_euclid(86400)
}

/// E-mail routing on this node: the SMTP listener's state.
pub struct Mail {
    store: Arc<Store>,
    /// Signs rewritten sender addresses; the same on every node of a fleet.
    secret: Vec<u8>,
    /// What rewritten senders were signed with before (the fleet's token,
    /// see crate::fleetkey): their bounces are still taken.
    former: Option<Vec<u8>>,
    /// The names this server is known by (MX targets); the first one is how it greets.
    pub hosts: Vec<String>,
    tls: Option<Arc<rustls::ServerConfig>>,
    /// How mail leaves this node (crate::mail_out), shared with the API.
    pub out: Arc<crate::mail_out::Outbound>,
    /// The last messages: who, to whom, what came of it.
    activity: Mutex<VecDeque<Value>>,
    /// Message and destination of what was handed on lately, so that a
    /// sender's retry (after another destination failed) is not a duplicate.
    delivered: Mutex<HashMap<String, Instant>>,
    /// The email Workers that ran lately, by message and recipient, with
    /// what each forwarded to: a sender's retry does not run one again.
    worker_runs: Mutex<HashMap<String, (Instant, Vec<String>)>>,
    /// Caps the large messages buffered in memory.
    large: Large,
    /// Edge handle so Email Routing Workers can execute `fetch()` subrequests.
    pub edge: std::sync::OnceLock<Arc<crate::edge::Edge>>,
    pub listening: Mutex<Option<SocketAddr>>,
}

impl Mail {
    pub fn new(store: Arc<Store>, secret: &[u8], hosts: Vec<String>, relay: Option<Relay>) -> anyhow::Result<Mail> {
        let store_for_out = store.clone();
        Ok(Mail {
            tls: crate::edge::tls::server_config(store.clone()).ok(),
            store,
            secret: secret.to_vec(),
            former: None,
            out: Arc::new(crate::mail_out::Outbound::new(store_for_out, hosts.clone(), relay)?),
            hosts,
            activity: Mutex::default(),
            delivered: Mutex::default(),
            worker_runs: Mutex::default(),
            large: Large { places: tokio::sync::Semaphore::new(MAX_INFLIGHT_DATA), by_peer: Mutex::default() },
            edge: std::sync::OnceLock::new(),
            listening: Mutex::default(),
        })
    }

    /// The same, sending through `out` (the node's one sending side).
    pub fn sending_through(mut self, out: Arc<crate::mail_out::Outbound>) -> Mail {
        self.out = out;
        self
    }

    /// The same, also taking bounces to senders rewritten with `former`.
    pub fn also_taking(mut self, former: Option<Vec<u8>>) -> Mail {
        self.former = former;
        self
    }

    /// Where mail for `recipient` goes (see [`route`]): a bounce to a sender
    /// rewritten with the former secret still finds its way back.
    fn route(&self, recipient: &str) -> Route {
        let snap = self.store.snapshot();
        match (route(&snap, &self.secret, recipient, today()), &self.former) {
            (Route::Reject(_), Some(former)) if recipient.to_ascii_lowercase().starts_with("srs0=") => route(&snap, former, recipient, today()),
            (found, _) => found,
        }
    }

    fn name(&self) -> &str {
        self.hosts.first().map_or("localhost", String::as_str)
    }

    /// Use `n` of the hourly allowance `limit` under `key` (bounces per
    /// original sender, copies per user zone); false (and nothing used)
    /// when that would go over it.
    fn allow(&self, key: &str, n: u32, limit: u32) -> bool {
        self.out.allow(key, n, limit)
    }

    /// How this node handles mail, for the API.
    pub fn status(&self) -> Value {
        json!({
            "listening": self.listening.lock().unwrap().map(|a| a.to_string()),
            "hosts": self.hosts,
            "relay": self.out.relay.as_ref().map(|r| format!("{}:{}", r.host, r.port)),
        })
    }

    /// The last messages, newest first.
    pub fn activity(&self) -> Vec<Value> {
        self.activity.lock().unwrap().iter().rev().cloned().collect()
    }

    /// Tests: a message went through this node.
    #[cfg(test)]
    pub(crate) fn noted_for_test(&self, from: &str, to: &str, result: &str) {
        self.note(from, to, result, "");
    }

    fn note(&self, from: &str, to: &str, result: &str, detail: &str) {
        let mut log = self.activity.lock().unwrap();
        log.push_back(json!({ "at": crate::store::now(), "from": from, "to": to, "result": result, "detail": detail }));
        while log.len() > ACTIVITY_KEPT {
            log.pop_front();
        }
    }

    /// Hand a message to the mailboxes of one domain (or, through a relay, of any).
    async fn send(&self, domain: &str, from: &str, to: &[String], data: &[u8], quotas: &[crate::mail_out::Quota]) -> Result<(), Failure> {
        self.out.send_counted(domain, from, to, data, quotas).await
    }

    /// Tests: all mail goes to this exchanger.
    #[cfg(test)]
    pub(crate) fn sending_to(mut self, exchanger: SocketAddr) -> Self {
        let out = Arc::get_mut(&mut self.out).map(|o| std::mem::replace(o, crate::mail_out::Outbound::new(self.store.clone(), Vec::new(), None).unwrap()));
        self.out = Arc::new(out.expect("sending_to before the sending side is shared").sending_to(exchanger));
        self
    }

    /// Pass a message on along its routes. The SMTP reply for the sender.
    /// `digest` names the message as the sender sent it (without the trace
    /// line we put on top, whose time changes from one attempt to the next),
    /// so a retry is known as the same message.
    async fn hand_on(&self, sender: &str, routes: &[(String, Route)], data: &[u8], digest: &str, client: Option<(std::net::IpAddr, String)>) -> String {
        // (envelope sender, destination domain, zone that signs, the hourly
        // allowance it is counted under) -> destinations, each with the address it was sent to
        let mut batches: Vec<(String, String, Vec<String>, String, Option<String>, Vec<crate::mail_out::Quota>)> = Vec::new();
        let (mut delivered, mut temporary, mut permanent) = (0, None, None);
        // the addresses it was sent to that refused it for good
        let mut refused: Vec<String> = Vec::new();
        for (recipient, route) in routes {
            let mut quota: Vec<crate::mail_out::Quota> = Vec::new();
            let (from, mut to, signer) = match route {
                Route::Forward { to, zone } => (srs_forward(&self.secret, sender, zone, today()), to.clone(), Some(zone.clone())),
                Route::Worker { script, zone } => {
                    let snap = self.store.snapshot();
                    let Some(worker) = snap.workers.get(script).cloned() else {
                        self.note(sender, recipient, "deferred", &format!("worker '{script}' missing"));
                        temporary = Some(format!("worker '{script}' not found"));
                        continue;
                    };
                    let Some(edge) = self.edge.get().cloned() else {
                        self.note(sender, recipient, "deferred", "worker runtime unavailable");
                        temporary = Some("worker runtime unavailable".into());
                        continue;
                    };
                    let run_key = format!("{digest} {recipient}");
                    let earlier = {
                        let mut runs = self.worker_runs.lock().unwrap();
                        runs.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(5 * 86400));
                        runs.get(&run_key).map(|(_, forwards)| forwards.clone())
                    };
                    let ran = match earlier {
                        // it ran at an earlier attempt: only what it forwarded is left to do
                        Some(forwards) => Ok(crate::workers::EmailOutcome { forwards, ..Default::default() }),
                        None => {
                            let ran = crate::workers::run_email(edge, snap, worker, sender, recipient, bytes::Bytes::copy_from_slice(data), client.clone()).await;
                            if let Ok(outcome) = &ran {
                                if outcome.reject.is_none() {
                                    let mut runs = self.worker_runs.lock().unwrap();
                                    if runs.len() >= MAX_DELIVERED {
                                        runs.clear();
                                    }
                                    runs.insert(run_key, (Instant::now(), outcome.forwards.clone()));
                                }
                            }
                            ran
                        }
                    };
                    match ran {
                        Ok(outcome) => {
                            if let Some(reason) = outcome.reject {
                                self.note(sender, recipient, "rejected", &format!("{script}: {reason}"));
                                permanent = Some(reason);
                                refused.push(recipient.clone());
                                continue;
                            }
                            if outcome.forwards.is_empty() {
                                self.note(sender, recipient, "worker", script);
                                delivered += 1;
                                continue;
                            }
                            let mut dests = Vec::new();
                            for f in outcome.forwards {
                                if let Ok(mb) = crate::items::check_mailbox("forward", &f) {
                                    dests.push(mb);
                                }
                            }
                            if dests.is_empty() {
                                self.note(sender, recipient, "worker", script);
                                delivered += 1;
                                continue;
                            }
                            (srs_forward(&self.secret, sender, zone, today()), dests, Some(zone.clone()))
                        }
                        Err(why) => {
                            self.note(sender, recipient, "deferred", &format!("{script}: {why}"));
                            tracing::warn!("email worker {script} for {recipient} failed: {why}");
                            temporary = Some(why);
                            continue;
                        }
                    }
                }
                Route::Bounce { to } => {
                    if data.len() > MAX_BOUNCE + 4096 {
                        self.note(sender, recipient, "rejected", "a bounce that big is not passed on");
                        permanent = Some("a bounce that big is not passed on".into());
                        continue;
                    }
                    let key = format!("bounce {}", to.to_ascii_lowercase());
                    if !self.allow(&key, 1, BOUNCES_PER_HOUR) {
                        self.note(sender, recipient, "deferred", "too many bounces for that sender this hour");
                        temporary = Some("too many bounces for that sender this hour".into());
                        continue;
                    }
                    quota.push(crate::mail_out::Quota::new(key, BOUNCES_PER_HOUR));
                    // a bounce through a user's zone counts against that zone's copies as well
                    let zone = recipient.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
                    let owned = self.store.snapshot().find_zone(&zone).is_some_and(|z| z.zone.owner.is_some());
                    if owned {
                        let key = format!("zone {zone}");
                        if !self.allow(&key, 1, USER_ZONE_COPIES_PER_HOUR) {
                            self.out.refund_all(&quota, 1);
                            self.note(sender, recipient, "deferred", "the zone sent out too much mail this hour");
                            temporary = Some("the zone sent out too much mail this hour".into());
                            continue;
                        }
                        quota.push(crate::mail_out::Quota::new(key, USER_ZONE_COPIES_PER_HOUR));
                    }
                    (String::new(), vec![to.clone()], None)
                }
                Route::Drop => {
                    self.note(sender, recipient, "dropped", "");
                    continue;
                }
                Route::Reject(_) => continue,
            };
            // a zone forwards only to addresses its owner has verified (crate::mail_addresses)
            if let Some(zone) = &signer {
                let owner = self.store.snapshot().find_zone(zone).and_then(|z| z.zone.owner.clone());
                let (verified, not): (Vec<String>, Vec<String>) = to.into_iter().partition(|d| self.store.is_verified_destination(owner.as_deref(), d));
                if !not.is_empty() {
                    // "unverified", not "refused": nobody's server refused it, this node did not pass it to an address the
                    // zone has not verified (the panel tells the two apart)
                    self.note(sender, recipient, "unverified", &format!("{}: not a verified destination address", not.join(", ")));
                    tracing::info!("mail for {recipient} not handed on to {}: not a verified destination address", not.join(", "));
                }
                if verified.is_empty() {
                    permanent = Some("the destination address is not verified".into());
                    refused.push(recipient.clone());
                    continue;
                }
                to = verified;
            }
            // a zone of a non-administrator sends out only so many copies an hour
            if let Some(zone) = &signer {
                let owned = self.store.snapshot().find_zone(zone).is_some_and(|z| z.zone.owner.is_some());
                let key = format!("zone {zone}");
                if owned && !self.allow(&key, to.len() as u32, USER_ZONE_COPIES_PER_HOUR) {
                    self.note(sender, recipient, "deferred", "the zone sent out too much mail this hour");
                    temporary = Some("the zone sent out too much mail this hour".into());
                    continue;
                }
                if owned {
                    quota.push(crate::mail_out::Quota::new(key, USER_ZONE_COPIES_PER_HOUR));
                }
            }
            for destination in to {
                let domain = destination.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
                let key = if self.out.relay.is_some() { String::new() } else { domain };
                // (no more to a batch than a sending node takes in one message)
                match batches.iter_mut().find(|b| b.0 == from && b.1 == key && b.4 == signer && b.5 == quota && b.2.len() < MAX_RECIPIENTS) {
                    Some(batch) if !batch.2.contains(&destination) => batch.2.push(destination),
                    Some(_) => {}
                    None => batches.push((from.clone(), key, vec![destination], recipient.clone(), signer.clone(), quota.clone())),
                }
            }
        }
        // whether the sending server may send for the envelope sender's domain (SPF), once asked
        let mut vouched: Option<bool> = None;
        for (from, domain, to, recipient, signer, quota) in batches {
            let to_len = to.len();
            let fresh: Vec<String> = {
                let mut seen = self.delivered.lock().unwrap();
                seen.retain(|_, at| at.elapsed() < Duration::from_secs(5 * 86400));
                to.into_iter().filter(|d| !seen.contains_key(&format!("{digest} {d}"))).collect()
            };
            // what was counted for destinations already handed on is given back
            let again = (to_len - fresh.len()) as u32;
            if again > 0 {
                self.out.refund_all(&quota, again);
            }
            if fresh.is_empty() {
                delivered += 1; // handed on at an earlier attempt
                continue;
            }
            let domain = if domain.is_empty() { "relay".to_string() } else { domain };
            // signed for the zone it was sent to, just before it goes (a bounce we hand back is not ours to sign)
            let sign = match &signer {
                Some(zone) => self.may_sign_as(zone, sender, data, client.as_ref(), &mut vouched).await,
                None => false,
            };
            let data = match &signer {
                Some(zone) if sign => crate::dkim::sign_forwarded(&self.store.snapshot(), zone, data, chrono::Utc::now().timestamp().max(0) as u64),
                Some(zone) => {
                    tracing::info!("mail for {recipient} goes on unsigned: its From names {zone} and the sender did not show it may send for it");
                    std::borrow::Cow::Borrowed(data)
                }
                None => std::borrow::Cow::Borrowed(data),
            };
            // counted again by a sending node this is handed to (crate::mail_out::Quota)
            match self.send(&domain, &from, &fresh, &data, &quota).await {
                Ok(()) => {
                    delivered += 1;
                    let mut seen = self.delivered.lock().unwrap();
                    if seen.len() >= MAX_DELIVERED {
                        seen.clear();
                    }
                    for destination in &fresh {
                        seen.insert(format!("{digest} {destination}"), Instant::now());
                    }
                    self.note(sender, &recipient, "forwarded", &fresh.join(", "));
                }
                Err(e) => {
                    // not sent: what it was counted for is given back
                    self.out.refund_all(&quota, fresh.len() as u32);
                    self.note(sender, &recipient, if e.permanent { "refused" } else { "deferred" }, &format!("{}: {}", fresh.join(", "), e.message));
                    tracing::warn!("mail for {recipient} not handed on to {}: {}", fresh.join(", "), e.message);
                    // what the destination said may name the address it was passed on to (hidden from the
                    // sender) or our relay: in the log and the activity only
                    if e.permanent {
                        permanent = Some("the destination did not take it".into());
                        refused.push(recipient.clone());
                    } else {
                        temporary = Some(e.message);
                    }
                }
            }
        }
        if temporary.is_none() && delivered > 0 && !refused.is_empty() {
            self.tell_sender(sender, &refused, client);
        }
        match (temporary, permanent, delivered) {
            (Some(_), _, _) => "451 4.4.1 the message could not be passed on right now: try again later".into(),
            (None, Some(why), 0) => format!("550 5.7.1 the message was refused where it was to be passed on: {}", why.chars().filter(|c| !c.is_control()).take(200).collect::<String>()),
            _ => "250 2.0.0 passed on".into(),
        }
    }

    /// Some of the addresses a message was sent to took it and some refused it
    /// for good: the SMTP reply can say only one thing (it took it), so the
    /// sender is told of the others in a delivery report of its own, sent
    /// after the reply. Only to a sender whose domain vouches (SPF) for the
    /// server the message came from, and only so many an hour: a report to
    /// a forged sender would be mail to a stranger who sent nothing.
    fn tell_sender(&self, sender: &str, refused: &[String], client: Option<(IpAddr, String)>) {
        let Some((ip, helo)) = client else { return };
        if sender.is_empty() || sender.to_ascii_lowercase().starts_with("srs0=") {
            return;
        }
        let refused: Vec<String> = refused.iter().take(20).cloned().collect();
        let Some(zone) = refused.iter().find_map(|r| self.store.snapshot().find_zone(r.rsplit_once('@')?.1).map(|z| z.zone.name.clone())) else { return };
        let (out, store, sender) = (self.out.clone(), self.store.clone(), sender.to_string());
        let quota = crate::mail_out::Quota::new(format!("bounce {}", sender.to_ascii_lowercase()), BOUNCES_PER_HOUR);
        tokio::spawn(async move {
            if !out.sender_vouched(ip, &sender, &helo).await || !out.allow_all(std::slice::from_ref(&quota), 1) {
                return;
            }
            let message = refusal_report(&zone, &sender, &refused, chrono::Utc::now());
            let data = crate::dkim::sign_forwarded(&store.snapshot(), &zone, &message, chrono::Utc::now().timestamp().max(0) as u64);
            let domain = sender.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
            if let Err(e) = out.send_counted(&domain, "", &[sender.clone()], &data, std::slice::from_ref(&quota)).await {
                out.refund_all(std::slice::from_ref(&quota), 1);
                tracing::info!("the report of refused addresses did not go to {sender}: {}", e.message);
            }
        });
    }

    /// Whether a message passed on through `zone` may go signed for it. Our
    /// signature makes its From line up with the zone (DMARC), so a message
    /// whose From names the zone (or a domain under it, or above it) is
    /// signed only when the server it came from showed it may send for that
    /// domain: the envelope sender is of it and its SPF lets that server
    /// send. Otherwise anybody could have a forward of the zone make their
    /// forged mail "from" the zone pass. Any other message is signed as
    /// before (it does not claim to be the zone's). `vouched`: what SPF said
    /// for this message, once asked.
    async fn may_sign_as(&self, zone: &str, sender: &str, data: &[u8], client: Option<&(IpAddr, String)>, vouched: &mut Option<bool>) -> bool {
        let claims = crate::mail_out::from_domains(data).is_none_or(|domains| domains.iter().any(|d| crate::mail_out::aligned(d, zone)));
        if !claims {
            return true;
        }
        let of_zone = sender.rsplit_once('@').is_some_and(|(_, d)| crate::mail_out::aligned(d, zone));
        let Some((ip, helo)) = client.filter(|_| of_zone) else { return false };
        if vouched.is_none() {
            *vouched = Some(self.out.sender_vouched(*ip, sender, helo).await);
        }
        vouched.unwrap_or(false)
    }

    /// Accept SMTP connections.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        *self.listening.lock().unwrap() = listener.local_addr().ok();
        let limit = Arc::new(tokio::sync::Semaphore::new(MAX_SESSIONS));
        let per_peer: Arc<Mutex<HashMap<IpAddr, u32>>> = Arc::default();
        loop {
            let Ok(permit) = limit.clone().acquire_owned().await else { return };
            match listener.accept().await {
                Ok((mut stream, peer)) => {
                    let key = peer_key(peer.ip());
                    let admitted = {
                        let mut open = per_peer.lock().unwrap();
                        let n = open.entry(key).or_insert(0);
                        *n += 1;
                        *n <= MAX_SESSIONS_PER_PEER
                    };
                    let (this, per_peer) = (self.clone(), per_peer.clone());
                    tokio::spawn(async move {
                        let _permit = permit;
                        if admitted {
                            let _ = this.session(stream, peer).await;
                        } else {
                            let _ = tokio::time::timeout(Duration::from_secs(5), stream.write_all(b"421 4.7.0 too many connections from your address\r\n")).await;
                        }
                        let mut open = per_peer.lock().unwrap();
                        if let Some(n) = open.get_mut(&key) {
                            *n -= 1;
                            if *n == 0 {
                                open.remove(&key);
                            }
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("smtp accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// One SMTP session with a sender.
    async fn session(&self, stream: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
        let mut conn = Conn::new(stream);
        let (mut helo, mut secured, mut errors) = (String::new(), false, 0);
        let mut sender: Option<String> = None;
        let mut routes: Vec<(String, Route)> = Vec::new();
        conn.send(format!("220 {} ESMTP fucf\r\n", self.name()).as_bytes()).await?;
        let mut commands = 0;
        loop {
            commands += 1;
            if commands > MAX_COMMANDS {
                conn.send(b"421 4.7.0 too many commands in one session\r\n").await?;
                return Ok(());
            }
            let Some(line) = conn.line().await? else {
                conn.send(b"500 5.5.2 line too long\r\n").await?;
                return Ok(());
            };
            let line = String::from_utf8_lossy(&line).into_owned();
            let (verb, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let reply: String = match verb.to_ascii_uppercase().as_str() {
                "EHLO" | "HELO" => {
                    helo = rest.trim().chars().filter(|c| c.is_ascii_graphic()).take(255).collect();
                    (sender, routes) = (None, Vec::new());
                    if verb.eq_ignore_ascii_case("HELO") {
                        format!("250 {}", self.name())
                    } else {
                        let tls = if self.tls.is_some() && !secured { "250-STARTTLS\r\n" } else { "" };
                        format!("250-{}\r\n250-SIZE {MAX_MESSAGE}\r\n250-8BITMIME\r\n{tls}250 ENHANCEDSTATUSCODES", self.name())
                    }
                }
                "STARTTLS" if !secured => {
                    if !conn.buf.is_empty() {
                        conn.send(b"500 5.5.1 pipelining before STARTTLS is not allowed\r\n").await?;
                        return Ok(());
                    }
                    match (&self.tls, conn.io.take()) {
                        (Some(config), Some(io)) => {
                            let mut plain = Conn { io: Some(io), buf: Vec::new() };
                            plain.send(b"220 2.0.0 go ahead\r\n").await?;
                            let io = plain.io.take().expect("just put there");
                            let accepted = tokio::time::timeout(Duration::from_secs(20), tokio_rustls::TlsAcceptor::from(config.clone()).accept(io)).await;
                            let Ok(Ok(tls)) = accepted else { return Ok(()) };
                            conn = Conn::new(tls);
                            (secured, helo, sender, routes) = (true, String::new(), None, Vec::new());
                            continue;
                        }
                        _ => "454 4.7.0 TLS is not available".into(),
                    }
                }
                "MAIL" => match address_of(rest, "FROM:") {
                    _ if helo.is_empty() => "503 5.5.1 say EHLO first".into(),
                    _ if sender.is_some() => "503 5.5.1 one message at a time".into(),
                    Some((_, params)) if declared_size(params) > MAX_MESSAGE => "552 5.3.4 the message is too big".into(),
                    Some((address, _)) => {
                        sender = Some(address);
                        "250 2.1.0 ok".into()
                    }
                    None => "501 5.5.4 MAIL FROM:<address>".into(),
                },
                "RCPT" => match address_of(rest, "TO:") {
                    _ if sender.is_none() => "503 5.5.1 MAIL first".into(),
                    _ if routes.len() >= MAX_RECIPIENTS => "452 4.5.3 too many recipients".into(),
                    Some((address, _)) => match self.route(&address) {
                        Route::Bounce { .. } if sender.as_deref() != Some("") => {
                            errors += 1;
                            let reply = "550 5.7.1 SRS addresses only accept bounces";
                            self.note(sender.as_deref().unwrap_or_default(), &address, "rejected", &reply[4..]);
                            reply.into()
                        }
                        // a bounce reports on one message: it goes back to one sender
                        Route::Bounce { .. } if !routes.is_empty() => "452 4.5.3 a bounce goes to one return address at a time".into(),
                        Route::Reject(reply) => {
                            errors += 1;
                            self.note(sender.as_deref().unwrap_or_default(), &address, "rejected", &reply[4..]);
                            reply.into()
                        }
                        found => {
                            routes.push((address, found));
                            "250 2.1.5 ok".into()
                        }
                    },
                    None => "501 5.5.4 RCPT TO:<address>".into(),
                },
                "DATA" if routes.is_empty() => "503 5.5.1 no recipients".into(),
                "DATA" => {
                    conn.send(b"354 end with a line that has only a dot\r\n").await?;
                    let from = sender.take().unwrap_or_default();
                    let taken = std::mem::take(&mut routes);
                    // (held until the message is handed on)
                    let mut place = None;
                    let Ok(data) = tokio::time::timeout(DATA_DEADLINE, conn.data_within(MAX_MESSAGE, Some((&self.large, peer_key(peer.ip()), &mut place)))).await else {
                        conn.send(b"451 4.4.2 the message took too long to arrive\r\n").await?;
                        return Ok(());
                    };
                    let data = match data {
                        // (the rest of it is not read: the sender tries again with another connection)
                        Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => {
                            conn.send(b"421 4.3.2 busy with large messages: try again later\r\n").await?;
                            return Ok(());
                        }
                        other => other?,
                    };
                    match data {
                        None => "552 5.3.4 the message is too big".into(),
                        Some(body) if header_fields(&body) > MAX_FIELDS => "552 5.3.4 the message has too many header fields".into(),
                        Some(body) if body.split(|b| *b == b'\n').take_while(|l| !l.is_empty() && *l != b"\r").filter(|l| l.len() >= 9 && l[..9].eq_ignore_ascii_case(b"received:")).count() > MAX_HOPS => {
                            "554 5.4.6 the message goes in circles".into()
                        }
                        Some(body) => {
                            let with = if secured { "ESMTPS" } else { "ESMTP" };
                            let mut message = format!(
                                "Received: from {helo} ([{}])\r\n\tby {} (fucf) with {with};\r\n\t{}\r\n",
                                peer.ip().to_canonical(),
                                self.name(),
                                chrono::Utc::now().to_rfc2822()
                            )
                            .into_bytes();
                            message.extend_from_slice(&body);
                            let client = Some((peer.ip().to_canonical(), helo.clone()));
                            self.hand_on(&from, &taken, &message, &crate::release::sha256_hex(&body), client).await
                        }
                    }
                }
                "RSET" => {
                    (sender, routes) = (None, Vec::new());
                    "250 2.0.0 ok".into()
                }
                "NOOP" => "250 2.0.0 ok".into(),
                "VRFY" => "252 2.1.5 send some mail and see".into(),
                "QUIT" => {
                    conn.send(format!("221 2.0.0 {} closing\r\n", self.name()).as_bytes()).await?;
                    return Ok(());
                }
                _ => {
                    errors += 1;
                    "502 5.5.1 command not recognized".into()
                }
            };
            if errors > 10 {
                conn.send(b"421 4.7.0 too many errors\r\n").await?;
                return Ok(());
            }
            conn.send(format!("{reply}\r\n").as_bytes()).await?;
        }
    }
}

/// The address in "FROM:<a@b> PARAMS" / "TO:<a@b>", and what follows it.
fn address_of<'a>(rest: &'a str, keyword: &str) -> Option<(String, &'a str)> {
    let rest = rest.trim_start();
    let after = rest.get(..keyword.len()).filter(|k| k.eq_ignore_ascii_case(keyword)).map(|_| rest[keyword.len()..].trim_start())?;
    let (address, params) = after.strip_prefix('<')?.split_once('>')?;
    // a source route ("@a,@b:user@c") is ignored, as the standard says
    let address = address.rsplit_once(':').map_or(address, |(_, a)| a);
    let sane = address.len() <= 320 && address.bytes().all(|b| b.is_ascii_graphic()) && !address.contains(['<', '>']) && (address.is_empty() || address.contains('@'));
    sane.then(|| (address.to_string(), params))
}

/// The SIZE a sender declares with MAIL FROM, if any.
fn declared_size(params: &str) -> usize {
    params.split_whitespace().find_map(|p| p.get(..5).filter(|k| k.eq_ignore_ascii_case("SIZE=")).and_then(|_| p[5..].parse().ok())).unwrap_or(0)
}

/// Is `ip` a globally routable address (refuses loopback, private, link-local,
/// multicast and unspecified addresses when connecting to external mail exchangers)?
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && !(a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unspecified()
                && (seg & 0xfe00) != 0xfc00 // fc00::/7 ULA (includes AWS fd00:ec2::254)
                && (seg & 0xffc0) != 0xfe80 // fe80::/10 link-local
        }
    }
}

/// The places for large messages.
struct Large {
    places: tokio::sync::Semaphore,
    by_peer: Mutex<HashMap<IpAddr, u32>>,
}

/// One of them, given back when dropped.
struct LargePlace<'a> {
    of: &'a Large,
    peer: IpAddr,
    place: Option<tokio::sync::SemaphorePermit<'a>>,
}

impl Large {
    async fn place(&self, peer: IpAddr) -> Option<LargePlace<'_>> {
        let mut mine = {
            let mut by_peer = self.by_peer.lock().unwrap();
            let n = by_peer.entry(peer).or_insert(0);
            if *n >= MAX_LARGE_PER_PEER {
                return None;
            }
            *n += 1;
            LargePlace { of: self, peer, place: None }
        };
        mine.place = Some(tokio::time::timeout(Duration::from_secs(10), self.places.acquire()).await.ok()?.ok()?);
        Some(mine)
    }
}

impl Drop for LargePlace<'_> {
    fn drop(&mut self) {
        let mut by_peer = self.of.by_peer.lock().unwrap();
        if let Some(n) = by_peer.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                by_peer.remove(&self.peer);
            }
        }
    }
}

impl Conn {
    /// What follows DATA, up to the line with only a dot (`<CRLF>.<CRLF>`),
    /// with dot-stuffing removed. Only CRLF ends a line here: a bare LF (or
    /// CR) is data, so `<LF>.<CRLF>` does not end DATA (SMTP smuggling: a
    /// second message made up behind the first, as from the server that
    /// passed it on); it becomes CRLF afterwards. None: more than the limit.
    #[cfg(test)]
    async fn data(&mut self, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
        self.data_within(limit, None).await
    }

    /// The same, with a place among the `large` ones once it holds more than
    /// [`SMALL_MESSAGE`] (`ResourceBusy` when there is none for it).
    async fn data_within<'a>(&mut self, limit: usize, mut large: Option<(&'a Large, IpAddr, &mut Option<LargePlace<'a>>)>) -> std::io::Result<Option<Vec<u8>>> {
        let (mut body, mut over) = (Vec::new(), false);
        // how much of the buffer is known to hold no line end: a long line
        // arriving in many reads is searched once, not once per read
        let mut scanned = 0;
        // part of the line was thrown away (a message over the limit): what
        // is left of it is not a line of its own, and cannot end DATA
        let mut cut = false;
        loop {
            let found = self.buf[scanned..].iter().enumerate().find(|(i, b)| **b == b'\n' && scanned + i > 0 && self.buf[scanned + i - 1] == b'\r').map(|(i, _)| scanned + i);
            let Some(end) = found else {
                if self.buf.len() > limit {
                    (over, cut, self.buf) = (true, true, Vec::new());
                } else if over && self.buf.len() > MAX_LINE {
                    // keep only the last byte, a CR whose LF may be in the next read
                    let drain = self.buf.len() - 1;
                    self.buf.drain(..drain);
                    cut = true;
                }
                scanned = self.buf.len();
                if let Some((large, peer, place)) = large.as_mut().filter(|(_, _, place)| !over && place.is_none() && body.len() + self.buf.len() > SMALL_MESSAGE) {
                    **place = Some(large.place(*peer).await.ok_or(std::io::ErrorKind::ResourceBusy)?);
                }
                self.fill().await?;
                continue;
            };
            scanned = 0;
            let line: Vec<u8> = self.buf.drain(..=end).collect();
            if line == b".\r\n" && !cut {
                return Ok((!over).then_some(body));
            }
            let whole = !std::mem::replace(&mut cut, false);
            if !over {
                let slice = if whole && line.starts_with(b".") { &line[1..] } else { &line };
                // a bare LF or CR becomes CRLF, so that no server further on reads a line end this one did not
                body.extend_from_slice(&crlf_lines(slice));
                over = body.len() > limit;
                if over {
                    body = Vec::new();
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::items::EmailRule;
    use crate::store::testutil::temp_store;

    const SECRET: &[u8] = b"fleet token";

    fn routed() -> (Arc<Store>, String) {
        let store = Arc::new(temp_store());
        let zone = store.create_zone("example.com").unwrap().id;
        store.update_setting(&zone, "email_routing", json!(true)).unwrap();
        let rule = |v| store.save_item::<EmailRule>(&zone, None, v, true).unwrap();
        rule(json!({ "address": "Hello", "destinations": ["Owner@Mailbox.example"] }));
        rule(json!({ "address": "team@example.com", "destinations": ["a@one.example", "b@two.example", "full@two.example"] }));
        rule(json!({ "address": "spam", "action": "drop", "destinations": ["x@y.example"] }));
        rule(json!({ "address": "old@example.com", "destinations": ["gone@two.example"] }));
        rule(json!({ "address": "off", "destinations": ["a@one.example"], "enabled": false }));
        // the administrators have verified these (crate::mail_addresses)
        for to in ["owner@mailbox.example", "a@one.example", "b@two.example", "full@two.example", "gone@two.example"] {
            store.add_verified_email_address(None, to);
        }
        (store, zone)
    }

    #[test]
    fn rules_decide_where_mail_goes() {
        let (store, zone) = routed();
        let to = |address: &str| route(&store.snapshot(), SECRET, address, 100);
        let forward = |list: &[&str]| Route::Forward { to: list.iter().map(|s| s.to_string()).collect(), zone: "example.com".into() };
        assert_eq!(to("hello@example.com"), forward(&["Owner@mailbox.example"]));
        assert_eq!(to("HELLO@Example.COM."), forward(&["Owner@mailbox.example"]));
        assert_eq!(to("hello+shop@example.com"), forward(&["Owner@mailbox.example"]), "a tag after + is the same mailbox");
        assert_eq!(to("spam@example.com"), Route::Drop);
        for nobody in ["nobody@example.com", "off@example.com", "hello@sub.example.com", "hello@other.org", "hello"] {
            assert!(matches!(to(nobody), Route::Reject(_)), "{nobody}");
        }
        // what a rule may be
        let bad = |v| store.save_item::<EmailRule>(&zone, None, v, true).is_err();
        assert!(bad(json!({ "address": "hello", "destinations": ["x@y.example"] })), "one rule per address");
        assert!(bad(json!({ "address": "a@other.org", "destinations": ["x@y.example"] })), "an address of another domain");
        assert!(bad(json!({ "address": "b", "destinations": [] })) && bad(json!({ "address": "b", "destinations": ["not an address"] })));
        assert!(bad(json!({ "address": "b", "destinations": ["someone@example.com"] })), "forwarding into the zone itself goes in circles");
        assert!(bad(json!({ "address": "b", "action": "bounce", "destinations": ["x@y.example"] })));
        // a catch-all takes what no other rule is for; addresses below the zone can have rules too
        store.save_item::<EmailRule>(&zone, None, json!({ "address": "*", "destinations": ["all@mailbox.example"] }), true).unwrap();
        store.save_item::<EmailRule>(&zone, None, json!({ "address": "info@shop.example.com", "destinations": ["shop@mailbox.example"] }), true).unwrap();
        assert_eq!(to("nobody@example.com"), forward(&["all@mailbox.example"]));
        assert_eq!(to("info@shop.example.com"), forward(&["shop@mailbox.example"]));
        assert_eq!(to("spam@example.com"), Route::Drop);
        // switched off for the zone, nothing is taken
        store.update_setting(&zone, "email_routing", json!(false)).unwrap();
        assert!(matches!(to("hello@example.com"), Route::Reject(_)));
    }

    #[test]
    fn mail_goes_to_a_users_worker_only_in_that_users_zones() {
        let (store, zone) = routed();
        let user = |name: &str| store.put_worker(name, Some("export default { email() {} }".into()), None).unwrap();
        user("admins");
        let change = crate::store::WorkerChange { script: Some("export default { email() {} }".into()), ..Default::default() };
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(store.change_worker_async(Some("user-1".into()), "theirs", change)).unwrap();
        for (address, worker) in [("a", "admins"), ("u", "theirs")] {
            store.save_item::<EmailRule>(&zone, None, json!({ "address": address, "action": "worker", "worker": worker }), true).unwrap();
        }
        let to = |address: &str| route(&store.snapshot(), SECRET, address, 100);
        let worker = |script: &str| Route::Worker { script: script.into(), zone: "example.com".into() };
        assert_eq!(to("a@example.com"), worker("admins"));
        assert!(matches!(to("u@example.com"), Route::Reject(_)), "not in the administrators' zone");
        rt.block_on(store.set_zone_owner_async(&zone, Some("user-1".into()), false)).unwrap();
        assert_eq!(to("u@example.com"), worker("theirs"));
        assert_eq!(to("a@example.com"), worker("admins"), "the administrators' Workers serve any zone");
    }

    #[test]
    fn rewritten_senders_lead_back() {
        let (store, _) = routed();
        let rewritten = srs_forward(SECRET, "Alice@Sender.example", "example.com", 100);
        assert!(rewritten.starts_with("srs0=") && rewritten.ends_with("=sender.example=Alice@example.com"), "{rewritten}");
        assert_eq!(srs_forward(SECRET, "", "example.com", 100), "", "a bounce stays a bounce");
        let back = |address: &str, day: i64| route(&store.snapshot(), SECRET, address, day);
        assert_eq!(back(&rewritten, 100), Route::Bounce { to: "Alice@sender.example".into() });
        assert_eq!(back(&rewritten.to_ascii_uppercase().replace("ALICE", "Alice"), 100 + SRS_DAYS), Route::Bounce { to: "Alice@sender.example".into() });
        assert!(matches!(back(&rewritten, 100 + SRS_DAYS + 1), Route::Reject(_)), "too old");
        assert!(matches!(back(&rewritten.replace("Alice", "Mallory"), 100), Route::Reject(_)), "not what we signed");
        assert!(matches!(back(&srs_forward(b"another secret", "alice@sender.example", "example.com", 100), 100), Route::Reject(_)));
        assert_ne!(srs_stamp(1023), srs_stamp(1024));
        assert_eq!(srs_stamp(0), srs_stamp(1024));
    }

    #[test]
    fn the_report_of_refused_addresses_names_them_and_comes_from_the_zone() {
        let report = String::from_utf8(refusal_report("example.com", "alice@sender.example", &["gone@example.com".into(), "old@example.com".into()], chrono::Utc::now())).unwrap();
        assert!(report.contains("From: \"Mail Delivery System\" <mailer-daemon@example.com>\r\nTo: <alice@sender.example>\r\n"), "{report}");
        assert!(report.contains("Auto-Submitted: auto-generated"), "{report}");
        let text = crate::mail_out::text_of(&report);
        assert!(text.contains("  gone@example.com\r\n  old@example.com\r\n") && text.contains("other addresses you sent it to have it"), "{text}");
    }

    #[test]
    fn a_rewritten_sender_leads_back_only_through_its_own_zone() {
        let (store, _) = routed();
        let other = store.create_zone("other.example").unwrap().id;
        store.update_setting(&other, "email_routing", json!(true)).unwrap();
        let back = |address: &str, day: i64| route(&store.snapshot(), SECRET, address, day);
        let day = SRS_ZONE_BOUND_FROM + 3;
        let rewritten = srs_forward(SECRET, "alice@sender.example", "example.com", day);
        assert_eq!(back(&rewritten, day), Route::Bounce { to: "alice@sender.example".into() });
        let elsewhere = rewritten.replace("@example.com", "@other.example");
        assert!(matches!(back(&elsewhere, day), Route::Reject(_)), "made for another zone");
        // one made before the hash covered the zone still leads back, wherever it came in, until it is too old
        let made = SRS_ZONE_BOUND_FROM - 1;
        let stamp = srs_stamp(made);
        let before = format!("srs0={}={stamp}=sender.example=alice@other.example", srs_hash(SECRET, &stamp, "sender.example", "alice", None));
        assert_eq!(back(&before, made + 5), Route::Bounce { to: "alice@sender.example".into() });
        assert!(matches!(back(&before, made + SRS_DAYS + 1), Route::Reject(_)), "too old");
        let stamp = srs_stamp(day);
        let unbound = format!("srs0={}={stamp}=sender.example=alice@example.com", srs_hash(SECRET, &stamp, "sender.example", "alice", None));
        assert!(matches!(back(&unbound, day), Route::Reject(_)), "made since then, it has to cover the zone");
    }

    #[test]
    fn bounces_to_senders_rewritten_before_the_upgrade_still_lead_back() {
        let (store, _) = routed();
        let upgraded = Mail::new(store.clone(), b"edge secret's", vec!["mx.cdn.example".into()], None).unwrap().also_taking(Some(SECRET.to_vec()));
        let credential_only = Mail::new(store, b"edge secret's", vec!["mx.cdn.example".into()], None).unwrap();
        let before = srs_forward(SECRET, "alice@sender.example", "example.com", today());
        let after = srs_forward(b"edge secret's", "alice@sender.example", "example.com", today());
        let alice = Route::Bounce { to: "alice@sender.example".into() };
        assert_eq!((upgraded.route(&before), upgraded.route(&after)), (alice.clone(), alice.clone()));
        assert_eq!(credential_only.route(&after), alice);
        assert!(matches!(credential_only.route(&before), Route::Reject(_)));
        assert!(matches!(upgraded.route(&srs_forward(b"another secret", "alice@sender.example", "example.com", today())), Route::Reject(_)));
    }

    #[test]
    fn finds_mail_exchangers_and_reads_relay_addresses() {
        let query = mx_query(0x1234, "example.com");
        assert_eq!(&query[12..], b"\x07example\x03com\x00\x00\x0f\x00\x01");
        // an answer with two exchangers (names compressed against the question), the worse one first
        let mut answer = query.clone();
        (answer[2], answer[3], answer[7]) = (0x81, 0x80, 2);
        answer.extend_from_slice(b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x09\x00\x14\x04mx20\xc0\x0c");
        answer.extend_from_slice(b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x09\x00\x0a\x04MX10\xc0\x0c");
        assert_eq!(mx_answer(&answer, 0x1234).unwrap(), ["mx10.example.com", "mx20.example.com"]);
        assert!(mx_answer(&answer, 0x9999).is_err() && mx_answer(&answer[..20], 0x1234).is_err());
        // none at all: mail goes to the domain itself; a "null MX" or no such domain: no mail, for good
        let mut none = query.clone();
        (none[2], none[3]) = (0x81, 0x80);
        assert_eq!(mx_answer(&none, 0x1234).unwrap(), Vec::<String>::new());
        let mut null = none.clone();
        null[7] = 1;
        null.extend_from_slice(b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x03\x00\x00\x00");
        assert!(mx_answer(&null, 0x1234).unwrap_err().permanent);
        none[3] = 0x83;
        assert!(mx_answer(&none, 0x1234).unwrap_err().permanent);
        none[3] = 0x82;
        assert!(!mx_answer(&none, 0x1234).unwrap_err().permanent);

        let relay = Relay::parse("smtp://user%40example.com:p%3Ass@Smtp.Example.com").unwrap();
        assert_eq!(relay, Relay { host: "smtp.example.com".into(), port: 587, implicit_tls: false, login: Some(("user@example.com".into(), "p:ss".into())) });
        assert_eq!(Relay::parse("smtps://relay.example:2465/").unwrap(), Relay { host: "relay.example".into(), port: 2465, implicit_tls: true, login: None });
        assert_eq!(Relay::parse("smtps://u:p@relay.example").unwrap().port, 465);
        assert!(Relay::parse("relay.example:587").is_err() && Relay::parse("http://relay.example").is_err() && Relay::parse("smtp://").is_err());
        assert_eq!(base64_std(b"\0user\0pass"), "AHVzZXIAcGFzcw==");
        assert_eq!(wire_form(b"a\r\n.b\r\n..\r\nc"), b"a\r\n..b\r\n...\r\nc\r\n.\r\n");
        // a lone CR or LF is a line end on the wire, and a dot after it is doubled: no message ends early further on
        assert_eq!(wire_form(b"a\r.\rMAIL FROM:<x@y>\nb"), b"a\r\n..\r\nMAIL FROM:<x@y>\r\nb\r\n.\r\n");
        assert_eq!(crlf_lines(b"a\r\r\nb\n\rc"), b"a\r\n\r\nb\r\n\r\nc");
        assert_eq!(peer_key("2001:db8:1:2:3:4:5:6".parse().unwrap()), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        assert_eq!(peer_key("::ffff:192.0.2.1".parse().unwrap()), "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(address_of(" from:<a@b.example> SIZE=12", "FROM:"), Some(("a@b.example".into(), " SIZE=12")));
        assert_eq!((address_of("FROM:<>", "FROM:"), declared_size(" BODY=8BITMIME size=99")), (Some((String::new(), "")), 99));
        assert_eq!((address_of("TO:<@relay.example:a@b.example>", "TO:").unwrap().0.as_str(), address_of("TO:a@b.example", "TO:"), address_of("TO:<nobody>", "TO:")), ("a@b.example", None, None));
    }

    pub(crate) type Taken = Arc<Mutex<Vec<(String, Vec<String>, String)>>>;

    /// A mail exchanger that takes everything -- except for "full@" (not
    /// now) and "gone@" (never) -- and remembers what it got.
    pub(crate) async fn exchanger() -> (SocketAddr, Taken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, taken) = (listener.local_addr().unwrap(), Taken::default());
        let seen = taken.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut conn = Conn::new(stream);
                    let (mut from, mut to) = (String::new(), Vec::new());
                    conn.send(b"220 mx.test ESMTP\r\n").await.ok()?;
                    loop {
                        let line = String::from_utf8(conn.line().await.ok()??).ok()?;
                        let reply = match line.split(':').next().unwrap_or_default().to_ascii_uppercase().as_str() {
                            "MAIL FROM" => {
                                from = address_of(&line[5..], "FROM:")?.0;
                                "250 ok"
                            }
                            "RCPT TO" if line.contains("full@") => "452 4.2.2 the mailbox is full",
                            "RCPT TO" if line.contains("gone@") => "550 5.1.1 no such user",
                            "RCPT TO" => {
                                to.push(address_of(&line[5..], "TO:")?.0);
                                "250 ok"
                            }
                            "DATA" => {
                                conn.send(b"354 go on\r\n").await.ok()?;
                                let body = conn.data(1 << 20).await.ok()??;
                                seen.lock().unwrap().push((std::mem::take(&mut from), std::mem::take(&mut to), String::from_utf8_lossy(&body).into_owned()));
                                "250 taken"
                            }
                            "QUIT" => return Some(()),
                            _ => "250-mx.test\r\n250 8BITMIME",
                        };
                        conn.send(format!("{reply}\r\n").as_bytes()).await.ok()?;
                    }
                });
            }
        });
        (addr, taken)
    }

    /// A server that takes the envelope and refuses the message after it
    /// is sent, in a reply of several lines, as Gmail refuses by reputation.
    async fn refuses_after_the_message() -> SocketAddr {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            write.write_all(b"220 mx.example ESMTP\r\n").await.unwrap();
            let mut in_data = false;
            while let Ok(Some(line)) = lines.next_line().await {
                if in_data {
                    if line == "." {
                        in_data = false;
                        write.write_all(b"550-5.7.28 [192.0.2.1] There is an unusual rate of unsolicited\r\n550-5.7.28 email originating from your IP address.\r\n550 5.7.28 Bulk Email Senders Guidelines. x - gsmtp\r\n").await.unwrap();
                    }
                    continue;
                }
                let verb = line.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
                let answer: &[u8] = match verb.as_str() {
                    "EHLO" => b"250-mx.example\r\n250 8BITMIME\r\n",
                    "DATA" => {
                        in_data = true;
                        b"354 go ahead\r\n"
                    }
                    "QUIT" => b"221 bye\r\n",
                    _ => b"250 ok\r\n",
                };
                write.write_all(answer).await.unwrap();
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_message_refused_after_it_was_sent_is_not_on_its_way_and_the_whole_reason_is_kept() {
        let server = refuses_after_the_message().await;
        let mut conn = Conn::new(TcpStream::connect(server).await.unwrap());
        let hop = Hop { name: "mx.example", tls: None, require_tls: false, login: None };
        let to = vec!["a@dest.example".to_string()];
        let (e, on_its_way) = submit_within(&mut conn, "mail.example", hop, "x@example.com", &to, b"Subject: hi\r\n\r\nhi\r\n", IDLE).await.unwrap_err();
        assert!(!on_its_way, "the server answered with a refusal: it does not have the message");
        assert!(e.permanent, "{e:?}");
        assert!(e.message.contains("unusual rate of unsolicited") && e.message.contains("Bulk Email Senders Guidelines"), "every line of the reply: {}", e.message);
    }

    /// Say these lines to the server one after the other; its replies.
    async fn talk(server: SocketAddr, lines: &[&str]) -> Vec<String> {
        let mut conn = Conn::new(TcpStream::connect(server).await.unwrap());
        let mut replies = vec![conn.reply().await.map(|(code, text)| format!("{code} {text}")).unwrap()];
        for line in lines {
            conn.send(format!("{line}\r\n").as_bytes()).await.unwrap();
            if !line.ends_with("\r\n.") && replies.last().is_some_and(|r| r.starts_with("354")) {
                continue;
            }
            replies.push(conn.reply().await.map(|(code, text)| format!("{code} {text}")).unwrap_or_else(|e| e.message));
        }
        replies
    }

    #[tokio::test]
    async fn bounces_and_the_mail_of_users_zones_go_out_only_in_small_amounts() {
        let (store, zone) = routed();
        let (mx, taken) = exchanger().await;
        let mail = Mail::new(store.clone(), SECRET, vec!["mx.cdn.example".into()], None).unwrap().sending_to(mx);
        let mail = Arc::new(mail);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(mail.clone().serve(listener));
        let srs = |who: &str| srs_forward(SECRET, who, "example.com", today());
        // (each one another message: the same one again is not sent again)
        let n = std::sync::atomic::AtomicUsize::new(0);
        let bounce = |to: String| {
            let body = format!("Subject: undeliverable {}\r\n\r\n.\r\n.", n.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            async move { talk(server, &["EHLO x", "MAIL FROM:<>", &format!("RCPT TO:<{to}>"), "DATA", &body]).await }
        };

        // one return address per bounce
        let said = talk(server, &["EHLO x", "MAIL FROM:<>", &format!("RCPT TO:<{}>", srs("a@sender.example")), &format!("RCPT TO:<{}>", srs("b@sender.example")), "QUIT"]).await;
        assert!(said[3].starts_with("250") && said[4].starts_with("452"), "{said:?}");
        // a bounce is short: a stranger cannot pass a big message on through one
        let big = format!("Subject: x\r\n\r\n{}\r\n.", vec!["a".repeat(80); MAX_BOUNCE / 80 + 100].join("\r\n"));
        let said = talk(server, &["EHLO x", "MAIL FROM:<>", &format!("RCPT TO:<{}>", srs("big@sender.example")), "DATA", &big]).await;
        assert!(said[5].starts_with("550"), "{}", &said[5]);
        assert!(taken.lock().unwrap().is_empty());
        // and only so many an hour go back to one sender
        for _ in 0..BOUNCES_PER_HOUR {
            assert!(bounce(srs("c@sender.example")).await[5].starts_with("250"));
        }
        assert!(bounce(srs("c@sender.example")).await[5].starts_with("451"));
        assert!(bounce(srs("d@sender.example")).await[5].starts_with("250"), "another sender has its own");
        taken.lock().unwrap().clear();

        // the administrators' zones forward as much as they get ...
        assert!(mail.allow("zone elsewhere", USER_ZONE_COPIES_PER_HOUR, USER_ZONE_COPIES_PER_HOUR) && !mail.allow("zone elsewhere", 1, USER_ZONE_COPIES_PER_HOUR));
        let send = || async { talk(server, &["EHLO x", "MAIL FROM:<a@b.example>", "RCPT TO:<hello@example.com>", "DATA", "Subject: hi\r\n\r\n.\r\n."]).await };
        // ... a user's zone only up to its hourly allowance
        store.set_zone_owner_async(&zone, Some("user-1".into()), false).await.unwrap();
        store.add_verified_email_address(Some("user-1"), "owner@mailbox.example");
        mail.allow("zone example.com", USER_ZONE_COPIES_PER_HOUR - 1, USER_ZONE_COPIES_PER_HOUR);
        assert!(send().await[5].starts_with("250"));
        assert!(send().await[5].starts_with("451"));
        assert_eq!(taken.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn takes_mail_and_passes_it_on() {
        let (store, _) = routed();
        let (mx, taken) = exchanger().await;
        let mail = Mail::new(store, SECRET, vec!["mx.cdn.example".into()], None).unwrap().sending_to(mx);
        let mail = Arc::new(mail);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(mail.clone().serve(listener));
        let message = "Subject: hi\r\n\r\nhello\r\n..a line that starts with a dot\r\n.";

        // one mailbox: the destination gets the message as it was, from an address of ours
        let said = talk(server, &["EHLO sender.example", "MAIL FROM:<alice@sender.example> SIZE=100", "RCPT TO:<Hello@Example.com>", "DATA", message, "QUIT"]).await;
        assert!(said[0].starts_with("220 mx.cdn.example") && said[1].starts_with("250") && said[4].starts_with("354"), "{said:?}");
        assert_eq!((said[5].as_str(), &said[6][..3]), ("250 2.0.0 passed on", "221"), "{said:?}");
        let (from, to, body) = taken.lock().unwrap().pop().unwrap();
        assert!(from.starts_with("srs0=") && from.ends_with("=sender.example=alice@example.com"), "{from}");
        assert_eq!(to, ["Owner@mailbox.example"]);
        assert!(body.starts_with("Received: from sender.example ([127.0.0.1])\r\n\tby mx.cdn.example (fucf) with ESMTP;"), "{body}");
        assert!(body.ends_with("Subject: hi\r\n\r\nhello\r\n.a line that starts with a dot\r\n"), "{body}");
        assert_eq!(mail.activity()[0]["result"], "forwarded");

        // a bounce for that address goes back to the real sender, as a bounce
        let said = talk(server, &["EHLO mailbox.example", "MAIL FROM:<>", &format!("RCPT TO:<{from}>"), "DATA", "Subject: could not deliver\r\n\r\n.\r\n."]).await;
        assert_eq!(said[5], "250 2.0.0 passed on", "{said:?}");
        assert_eq!(taken.lock().unwrap().pop().map(|(from, to, _)| (from, to)), Some((String::new(), vec!["alice@sender.example".to_string()])));
        // a non-bounce sender must not abuse an SRS return address as an open relay
        let said = talk(server, &["EHLO evil.example", "MAIL FROM:<spam@evil.example>", &format!("RCPT TO:<{from}>"), "QUIT"]).await;
        assert!(said[3].starts_with("550"), "{said:?}");
        assert!(taken.lock().unwrap().is_empty());

        // what is not ours, nobody's, or out of order is refused before any data
        let said = talk(server, &["MAIL FROM:<a@b.example>", "EHLO x", "RCPT TO:<hello@example.com>", "MAIL FROM:<a@b.example>", "RCPT TO:<nobody@example.com>", "RCPT TO:<someone@elsewhere.example>", "DATA", "RSET", "MAIL FROM:<a@b.example> SIZE=99999999999", "BOGUS"]).await;
        let codes: Vec<&str> = said.iter().map(|r| &r[..3]).collect();
        assert_eq!(codes, ["220", "503", "250", "503", "250", "550", "550", "503", "250", "552", "502"], "{said:?}");
        assert!(taken.lock().unwrap().is_empty());

        // thrown away: taken, and nobody gets it
        let said = talk(server, &["EHLO x", "MAIL FROM:<a@b.example>", "RCPT TO:<spam@example.com>", "DATA", message]).await;
        assert!(said[5].starts_with("250") && taken.lock().unwrap().is_empty() && mail.activity()[0]["result"] == "dropped", "{said:?}");

        // several destinations, one of which cannot take it now: the sender is to try again ...
        let team = ["EHLO x", "MAIL FROM:<a@b.example>", "RCPT TO:<team@example.com>", "DATA", message];
        let said = talk(server, &team).await;
        assert!(said[5].starts_with("451"), "{said:?}");
        // (two.example refused the whole transaction because of full@; one.example got its copy)
        assert_eq!(taken.lock().unwrap().iter().map(|(_, to, _)| to.join(",")).collect::<Vec<_>>(), ["a@one.example"]);
        // ... and when it does, who already has the message is not given it again
        let said = talk(server, &team).await;
        assert!(said[5].starts_with("451") && taken.lock().unwrap().len() == 1, "{said:?}");
        // a retry comes later, under a trace line with another time: still the same message
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let said = talk(server, &team).await;
        assert!(said[5].starts_with("451") && taken.lock().unwrap().len() == 1, "{said:?}");
        // a destination that never takes it: the sender is told so, for good
        let said = talk(server, &["EHLO x", "MAIL FROM:<a@b.example>", "RCPT TO:<old@example.com>", "DATA", message]).await;
        // (what the destination said stays here: it may name the address the mail was passed on to)
        assert!(said[5].starts_with("550") && !said[5].contains("old@") && !said[5].contains("no such user"), "{said:?}");
        assert_eq!(mail.activity()[0]["result"], "refused");
        assert!(mail.activity()[0]["detail"].as_str().unwrap().contains("no such user"));
        // a message that has been around too long is going in circles
        let looping = format!("{}Subject: x\r\n\r\n.\r\n.", "Received: by somewhere\r\n".repeat(MAX_HOPS + 1));
        let said = talk(server, &["EHLO x", "MAIL FROM:<a@b.example>", "RCPT TO:<hello@example.com>", "DATA", &looping]).await;
        assert!(said[5].starts_with("554"), "{said:?}");
        // as is one with more header fields than any real mail has
        let crowded = format!("{}Subject: x\r\n\r\n.\r\n.", "To: x\r\n".repeat(MAX_FIELDS));
        let said = talk(server, &["EHLO x", "MAIL FROM:<a@b.example>", "RCPT TO:<hello@example.com>", "DATA", &crowded]).await;
        assert!(said[5].starts_with("552"), "{said:?}");
        assert_eq!(mail.status()["hosts"][0], "mx.cdn.example");
    }

    #[test]
    fn counts_header_fields_with_their_continuations() {
        assert_eq!(header_fields(b"A: 1\r\nB: 2\r\n  more\r\n\tand more\r\n\r\nC: body\r\n"), 2);
        assert_eq!(header_fields(b"\r\nbody"), 0);
    }

    /// A long line arriving in small pieces is searched once for its end, not
    /// once per piece (a 25 MB line used to cost minutes of CPU).
    #[tokio::test]
    async fn a_long_line_in_many_pieces_is_read_in_linear_time() {
        let (client, server) = tokio::io::duplex(64 << 10);
        let mut conn = Conn::new(server);
        let sender = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut client = client;
            let piece = vec![b'a'; 4096];
            for _ in 0..(6 << 20) / 4096 {
                if client.write_all(&piece).await.is_err() {
                    return;
                }
            }
            let _ = client.write_all(b"\r\n.\r\n").await;
        });
        let started = std::time::Instant::now();
        let got = conn.data(8 << 20).await.unwrap().unwrap();
        assert_eq!(got.len(), (6 << 20) + 2);
        assert!(started.elapsed() < Duration::from_secs(10), "took {:?}", started.elapsed());
        sender.await.unwrap();
    }

    /// Whoever sends large messages slowly, from one address, holds up neither
    /// ordinary mail nor everybody else's large mail.
    #[tokio::test]
    async fn the_places_for_large_messages_are_not_one_senders() {
        let large = Large { places: tokio::sync::Semaphore::new(MAX_INFLIGHT_DATA), by_peer: Mutex::default() };
        let (one, other): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let (a, b) = (large.place(one).await.unwrap(), large.place(one).await.unwrap());
        assert!(large.place(one).await.is_none());
        let c = large.place(other).await.unwrap();
        drop((a, b));
        assert!(large.place(one).await.is_some() && large.by_peer.lock().unwrap().len() == 1, "given back");
        drop(c);
        assert!(large.by_peer.lock().unwrap().is_empty() && large.places.available_permits() == MAX_INFLIGHT_DATA);

        // (a place is asked for only past what an ordinary message holds)
        let held = [large.place(one).await.unwrap(), large.place(one).await.unwrap()];
        for (size, busy) in [(SMALL_MESSAGE / 2, false), (SMALL_MESSAGE * 2, true)] {
            let (mut client, server) = tokio::io::duplex(64 << 10);
            let mut conn = Conn::new(server);
            let sent = tokio::spawn(async move {
                let _ = client.write_all("a line of it\r\n".repeat(size / 14).as_bytes()).await;
                let _ = client.write_all(b".\r\n").await;
                client
            });
            let mut place = None;
            let got = conn.data_within(MAX_MESSAGE, Some((&large, one, &mut place))).await;
            assert_eq!(got.is_err(), busy, "{size}");
            drop(conn);
            let _ = sent.await;
        }
        drop(held);
    }

    #[tokio::test]
    async fn mail_is_forwarded_only_to_addresses_the_zones_owner_verified() {
        let (store, zone) = routed();
        let (mx, taken) = exchanger().await;
        let mail = Arc::new(Mail::new(store.clone(), SECRET, vec!["mx.cdn.example".into()], None).unwrap().sending_to(mx));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(mail.clone().serve(listener));
        let rule = |v| store.save_item::<EmailRule>(&zone, None, v, true).unwrap();
        rule(json!({ "address": "new", "destinations": ["stranger@else.example"] }));
        rule(json!({ "address": "mixed", "destinations": ["a@one.example", "stranger@else.example"] }));
        let mut n = 0;
        let mut send = |to: &str| {
            n += 1;
            let (to, message) = (to.to_string(), format!("Message-ID: <{n}@sender.example>\r\nSubject: hi\r\n\r\nhello\r\n."));
            async move { talk(server, &["EHLO x", "MAIL FROM:<a@b.example>", &format!("RCPT TO:<{to}>"), "DATA", &message]).await }
        };

        // a stranger's mailbox gets nothing, and the sender hears so for good
        let said = send("new@example.com").await;
        assert!(said[5].starts_with("550") && said[5].contains("not verified"), "{said:?}");
        assert!(taken.lock().unwrap().is_empty());
        assert!(mail.activity().iter().any(|a| a["result"] == "unverified" && a["detail"].as_str().is_some_and(|d| d.contains("stranger@else.example"))), "{:?}", mail.activity());
        // of several, the verified ones get it
        assert!(send("mixed@example.com").await[5].starts_with("250"));
        assert_eq!(taken.lock().unwrap().pop().unwrap().1, ["a@one.example"]);
        // the administrators' addresses are not a user's
        store.set_zone_owner_async(&zone, Some("user-2".into()), false).await.unwrap();
        assert!(send("hello@example.com").await[5].starts_with("550"));
        store.add_verified_email_address(Some("user-2"), "Owner@mailbox.example");
        assert!(send("hello@example.com").await[5].starts_with("250"));
        assert_eq!(taken.lock().unwrap().pop().unwrap().1, ["Owner@mailbox.example"]);
    }

    #[tokio::test]
    async fn the_link_that_verifies_an_address_goes_out_signed_by_an_administrators_zone() {
        let (store, zone) = routed();
        let (mx, taken) = exchanger().await;
        let mail = Mail::new(store.clone(), SECRET, vec!["mx.cdn.example".into()], None).unwrap().sending_to(mx);
        assert_eq!(mail.out.sending_zone(Some("panel.example.com")), None, "no zone has a key");
        let body = json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_2048() });
        crate::dkim::patch(&store, &zone, &body).await.unwrap();
        assert_eq!(mail.out.sending_zone(Some("panel.example.com")).as_deref(), Some("example.com"));
        mail.out.send_verification("u1", "example.com", "new@else.example", "https://panel.example.com/client/v4/email/verify?id=1&token=t").await.unwrap();
        let (from, to, data) = taken.lock().unwrap().pop().unwrap();
        assert_eq!((from.as_str(), to), ("verify@example.com", vec!["new@else.example".to_string()]));
        assert!(data.starts_with("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com;"), "{data}");
        crate::dkim::verify(data.as_bytes(), &crate::dkim::test_keys::rsa_2048_public()).unwrap();
        let text = crate::mail_out::text_of(&data);
        assert!(text.contains("https://panel.example.com/client/v4/email/verify?id=1&token=t") && text.contains("确认"), "{text}");
        assert!(data.contains("From: \"fucloudflare\" <verify@example.com>"), "named as the deployment: {data}");
        // a user's account sends only so many
        for _ in 1..crate::mail_addresses::SENDS_PER_HOUR {
            mail.out.send_verification("u1", "example.com", "new@else.example", "https://x/").await.unwrap();
        }
        assert!(mail.out.send_verification("u1", "example.com", "new@else.example", "https://x/").await.is_err());
        assert!(mail.out.send_verification("u2", "example.com", "new@else.example", "https://x/").await.is_ok());
        // a user's own zone is never the sender
        store.set_zone_owner_async(&zone, Some("user-1".into()), false).await.unwrap();
        assert_eq!(mail.out.sending_zone(None), None);
    }

    #[tokio::test]
    async fn forwarded_mail_is_signed_for_its_zone_and_bounces_are_not() {
        let (store, zone) = routed();
        let (mx, taken) = exchanger().await;
        let mail = Mail::new(store.clone(), SECRET, vec!["mx.cdn.example".into()], None).unwrap().sending_to(mx);
        let mail = Arc::new(mail);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(mail.clone().serve(listener));
        let message = "From: Alice <alice@sender.example>\r\nTo: hello@example.com\r\nSubject: hi\r\nMessage-ID: <1@sender.example>\r\n\r\nhello\r\n.";
        let send = |message: &str| {
            let message = message.to_string();
            async move { talk(server, &["EHLO sender.example", "MAIL FROM:<alice@sender.example>", "RCPT TO:<hello@example.com>", "DATA", &message, "QUIT"]).await }
        };

        // no key: as it came, after our Received
        assert_eq!(send(message).await[5], "250 2.0.0 passed on");
        let (_, _, unsigned) = taken.lock().unwrap().pop().unwrap();
        assert!(unsigned.starts_with("Received: ") && unsigned.ends_with("Subject: hi\r\nMessage-ID: <1@sender.example>\r\n\r\nhello\r\n"), "{unsigned}");

        // with a key: a DKIM-Signature of the zone in front, which verifies
        let body = json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_2048() });
        crate::dkim::patch(&store, &zone, &body).await.unwrap();
        // (another message: the same one again would count as handed on already)
        let message = message.replace("<1@", "<2@");
        assert_eq!(send(&message).await[5], "250 2.0.0 passed on");
        let (from, to, signed) = taken.lock().unwrap().pop().unwrap();
        assert!(from.starts_with("srs0=") && to == ["Owner@mailbox.example"], "{from} {to:?}");
        assert!(signed.starts_with("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=fucf;"), "{signed}");
        crate::dkim::verify(signed.as_bytes(), &crate::dkim::test_keys::rsa_2048_public()).unwrap();
        let received = signed.find("Received: ").unwrap();
        assert!(signed[received..].ends_with("Subject: hi\r\nMessage-ID: <2@sender.example>\r\n\r\nhello\r\n"), "{signed}");

        // what cannot be signed (no From) still goes, unsigned
        assert_eq!(send("Subject: no sender\r\n\r\nhello\r\n.").await[5], "250 2.0.0 passed on");
        let (_, _, unsigned) = taken.lock().unwrap().pop().unwrap();
        assert!(unsigned.starts_with("Received: ") && !unsigned.contains("DKIM-Signature"), "{unsigned}");

        // a stranger's message "from" the zone (or a domain under it) is passed on, but not signed as the zone's
        for forged in ["From: Boss <boss@example.com>", "From: boss@mail.Example.com", "From: a@sender.example, boss@example.com"] {
            let message = format!("{forged}\r\nSubject: pay this\r\nMessage-ID: <{}@sender.example>\r\n\r\nhello\r\n.", forged.len());
            assert_eq!(send(&message).await[5], "250 2.0.0 passed on");
            let (_, _, copy) = taken.lock().unwrap().pop().unwrap();
            assert!(copy.starts_with("Received: ") && !copy.contains("DKIM-Signature"), "{copy}");
        }

        // a bounce handed back to the original sender is not signed by the zone
        let said = talk(server, &["EHLO mailbox.example", "MAIL FROM:<>", &format!("RCPT TO:<{from}>"), "DATA", "From: mailer-daemon@mailbox.example\r\nSubject: could not deliver\r\n\r\n.\r\n."]).await;
        assert_eq!(said[5], "250 2.0.0 passed on", "{said:?}");
        let (_, to, bounce) = taken.lock().unwrap().pop().unwrap();
        assert!(to == ["alice@sender.example"] && !bounce.contains("DKIM-Signature"), "{bounce}");
    }

    /// What `Conn::data` makes of these bytes after DATA, and what is left.
    async fn read_data(bytes: &'static [u8], limit: usize) -> (Option<Vec<u8>>, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(bytes).await.unwrap();
            c
        });
        let (stream, _) = listener.accept().await.unwrap();
        let _client = writer.await.unwrap();
        let mut conn = Conn::new(stream);
        let body = conn.data(limit).await.unwrap();
        (body, std::mem::take(&mut conn.buf))
    }

    #[tokio::test]
    async fn only_crlf_dot_crlf_ends_a_message() {
        // a bare LF before the dot is data: the "second message" stays in the first
        let (body, rest) = read_data(b"hi\n.\r\nMAIL FROM:<x@y.example>\r\n.\r\nQUIT\r\n", 1 << 20).await;
        assert_eq!(body.unwrap(), b"hi\r\n.\r\nMAIL FROM:<x@y.example>\r\n");
        assert_eq!(rest, b"QUIT\r\n");
        // dot-stuffing is taken off real lines only
        let (body, _) = read_data(b"..a\r\nb\r.c\r\n.\r\n", 1 << 20).await;
        assert_eq!(body.unwrap(), b".a\r\nb\r\n.c\r\n");
        // past the limit: nothing kept, and the end still found
        let (body, rest) = read_data(b"0123456789abcdef\r\n.\r\nNOOP\r\n", 8).await;
        assert_eq!((body, rest), (None, b"NOOP\r\n".to_vec()));
    }
}
