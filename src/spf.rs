//! SPF (RFC 7208), enough to tell whether the server a message came from
//! may send for the domain of its envelope sender. An email Worker's
//! `message.reply()` goes back to that sender only when its domain vouches
//! for the server (crate::mail_out): anyone can put any address in MAIL
//! FROM, and a reply to a forged one is mail to a stranger (backscatter).
//!
//! Only `pass` matters there, so what cannot be evaluated here comes out as
//! an error and the reply is refused: the safe way round.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The result of a check (RFC 7208 section 2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    /// The domain publishes no SPF record (or is no domain).
    None,
    TempError,
    PermError,
}

/// DNS lookups that count towards the limit of ten (RFC 7208 4.6.4).
const MAX_LOOKUPS: u32 = 10;
/// Lookups that may find nothing before the check gives up.
const MAX_VOID: u32 = 2;
/// Hosts of one `mx` mechanism looked at.
const MAX_MX: usize = 10;

type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the check asks the DNS. Ok(empty): there is no such record (or
/// name); Err: the DNS could not be asked (a temporary error).
pub trait Lookup: Sync {
    fn txt<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Vec<String>, ()>>;
    fn addrs<'a>(&'a self, name: &'a str, v6: bool) -> Boxed<'a, Result<Vec<IpAddr>, ()>>;
    fn mx<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Vec<String>, ()>>;
}

/// Whether `ip` may send mail from `sender` (the envelope sender; with an
/// empty one, the HELO name stands in, as the standard says).
pub async fn check(dns: &dyn Lookup, ip: IpAddr, sender: &str, helo: &str) -> Verdict {
    let sender = if sender.is_empty() { format!("postmaster@{helo}") } else { sender.to_string() };
    let Some((local, domain)) = sender.rsplit_once('@') else { return Verdict::None };
    let ctx = Ctx { ip: ip.to_canonical(), local: local.to_string(), sender_domain: domain.trim_end_matches('.').to_ascii_lowercase(), helo: helo.to_string() };
    let mut budget = Budget::default();
    check_host(dns, &ctx, ctx.sender_domain.clone(), &mut budget, 0).await
}

struct Ctx {
    ip: IpAddr,
    local: String,
    sender_domain: String,
    helo: String,
}

#[derive(Default)]
struct Budget {
    lookups: u32,
    voids: u32,
}

impl Budget {
    fn lookup(&mut self) -> Result<(), Verdict> {
        self.lookups += 1;
        if self.lookups > MAX_LOOKUPS {
            return Err(Verdict::PermError);
        }
        Ok(())
    }

    fn void(&mut self, empty: bool) -> Result<(), Verdict> {
        if empty {
            self.voids += 1;
            if self.voids > MAX_VOID {
                return Err(Verdict::PermError);
            }
        }
        Ok(())
    }
}

/// A name that can be looked up: labels of letters, digits, `-` and `_`,
/// with at least one dot.
fn is_domain(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    name.len() <= 253 && name.contains('.') && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

fn check_host<'a>(dns: &'a dyn Lookup, ctx: &'a Ctx, domain: String, budget: &'a mut Budget, depth: u32) -> Boxed<'a, Verdict> {
    Box::pin(async move {
        if depth > MAX_LOOKUPS || !is_domain(&domain) {
            return if depth == 0 { Verdict::None } else { Verdict::PermError };
        }
        let Ok(texts) = dns.txt(&domain).await else { return Verdict::TempError };
        let records: Vec<&String> = texts.iter().filter(|t| t.get(..6).is_some_and(|v| v.eq_ignore_ascii_case("v=spf1")) && matches!(t.as_bytes().get(6), None | Some(b' '))).collect();
        let record = match records.as_slice() {
            [] => return Verdict::None,
            [one] => one[6..].to_string(),
            _ => return Verdict::PermError,
        };
        match evaluate(dns, ctx, &domain, &record, budget, depth).await {
            Ok(v) | Err(v) => v,
        }
    })
}

async fn evaluate(dns: &dyn Lookup, ctx: &Ctx, domain: &str, record: &str, budget: &mut Budget, depth: u32) -> Result<Verdict, Verdict> {
    let mut redirect = None;
    let mut mechanisms = Vec::new();
    for term in record.split_whitespace() {
        let name_end = term.find(['=', ':', '/']).unwrap_or(term.len());
        if term.as_bytes().get(name_end) == Some(&b'=') {
            let (name, value) = term.split_at(name_end);
            if name.eq_ignore_ascii_case("redirect") {
                if redirect.is_some() {
                    return Err(Verdict::PermError);
                }
                redirect = Some(value[1..].to_string());
            }
            // exp= and unknown modifiers change nothing here
            continue;
        }
        mechanisms.push(term);
    }
    for term in mechanisms {
        let (qualifier, rest) = match term.as_bytes()[0] {
            b'+' => (Verdict::Pass, &term[1..]),
            b'-' => (Verdict::Fail, &term[1..]),
            b'~' => (Verdict::SoftFail, &term[1..]),
            b'?' => (Verdict::Neutral, &term[1..]),
            _ => (Verdict::Pass, term),
        };
        let name_end = rest.find([':', '/']).unwrap_or(rest.len());
        let (name, args) = (rest[..name_end].to_ascii_lowercase(), &rest[name_end..]);
        let matched = match name.as_str() {
            "all" if args.is_empty() => true,
            "include" => {
                budget.lookup()?;
                let target = expand(args.strip_prefix(':').ok_or(Verdict::PermError)?, ctx, domain)?;
                match check_host(dns, ctx, target, budget, depth + 1).await {
                    Verdict::Pass => true,
                    Verdict::Fail | Verdict::SoftFail | Verdict::Neutral => false,
                    Verdict::TempError => return Err(Verdict::TempError),
                    Verdict::None | Verdict::PermError => return Err(Verdict::PermError),
                }
            }
            "a" | "mx" => {
                budget.lookup()?;
                let (spec, v4, v6) = cidrs(args)?;
                let target = match spec {
                    Some(spec) => expand(spec, ctx, domain)?,
                    None => domain.to_string(),
                };
                let hosts = if name == "a" {
                    vec![target]
                } else {
                    let found = dns.mx(&target).await.map_err(|_| Verdict::TempError)?;
                    budget.void(found.is_empty())?;
                    if found.len() > MAX_MX {
                        return Err(Verdict::PermError);
                    }
                    found
                };
                let mut hit = false;
                for host in hosts {
                    let addrs = dns.addrs(&host, ctx.ip.is_ipv6()).await.map_err(|_| Verdict::TempError)?;
                    if name == "a" {
                        budget.void(addrs.is_empty())?;
                    }
                    if addrs.iter().any(|a| within(ctx.ip, *a, v4, v6)) {
                        hit = true;
                        break;
                    }
                }
                hit
            }
            // deprecated and costly, so not looked up here: whether it matches is
            // not known, and neither is the result (`-ptr +all` must not pass)
            "ptr" => {
                budget.lookup()?;
                return Err(Verdict::PermError);
            }
            "ip4" | "ip6" => {
                let value = args.strip_prefix(':').ok_or(Verdict::PermError)?;
                let (addr, len) = match value.split_once('/') {
                    Some((a, l)) => (a, Some(l.parse::<u8>().map_err(|_| Verdict::PermError)?)),
                    None => (value, None),
                };
                let net: IpAddr = addr.parse().map_err(|_| Verdict::PermError)?;
                if (name == "ip4") != net.is_ipv4() {
                    return Err(Verdict::PermError);
                }
                let len = len.unwrap_or(if net.is_ipv4() { 32 } else { 128 });
                if len > if net.is_ipv4() { 32 } else { 128 } {
                    return Err(Verdict::PermError);
                }
                within(ctx.ip, net, if net.is_ipv4() { len } else { 32 }, if net.is_ipv6() { len } else { 128 })
            }
            "exists" => {
                budget.lookup()?;
                let target = expand(args.strip_prefix(':').ok_or(Verdict::PermError)?, ctx, domain)?;
                let found = dns.addrs(&target, false).await.map_err(|_| Verdict::TempError)?;
                budget.void(found.is_empty())?;
                !found.is_empty()
            }
            _ => return Err(Verdict::PermError),
        };
        if matched {
            return Ok(qualifier);
        }
    }
    match redirect {
        Some(spec) => {
            budget.lookup()?;
            let target = expand(&spec, ctx, domain)?;
            match check_host(dns, ctx, target, budget, depth + 1).await {
                Verdict::None => Err(Verdict::PermError),
                other => Ok(other),
            }
        }
        None => Ok(Verdict::Neutral),
    }
}

/// `:domain-spec`, `/cidr4` and `//cidr6` of an `a` or `mx` mechanism.
fn cidrs(args: &str) -> Result<(Option<&str>, u8, u8), Verdict> {
    let (spec, rest) = match args.strip_prefix(':') {
        Some(after) => {
            let end = after.find('/').unwrap_or(after.len());
            (Some(&after[..end]), &after[end..])
        }
        None => (None, args),
    };
    let (mut v4, mut v6) = (32u8, 128u8);
    if let Some(r) = rest.strip_prefix("//") {
        v6 = r.parse().map_err(|_| Verdict::PermError)?;
    } else if let Some(r) = rest.strip_prefix('/') {
        match r.split_once("//") {
            Some((a, b)) => (v4, v6) = (a.parse().map_err(|_| Verdict::PermError)?, b.parse().map_err(|_| Verdict::PermError)?),
            None => v4 = r.parse().map_err(|_| Verdict::PermError)?,
        }
    } else if !rest.is_empty() {
        return Err(Verdict::PermError);
    }
    if v4 > 32 || v6 > 128 {
        return Err(Verdict::PermError);
    }
    Ok((spec, v4, v6))
}

/// Is `ip` in the network of `net` with these prefix lengths?
fn within(ip: IpAddr, net: IpAddr, v4: u8, v6: u8) -> bool {
    match (ip, net.to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if v4 == 0 { 0 } else { u32::MAX << (32 - u32::from(v4)) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if v6 == 0 { 0 } else { u128::MAX << (128 - u32::from(v6)) };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// A domain-spec with its macros expanded (RFC 7208 section 7).
fn expand(spec: &str, ctx: &Ctx, domain: &str) -> Result<String, Verdict> {
    let mut out = String::new();
    let mut chars = spec.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('_') => out.push(' '),
            Some('-') => out.push_str("%20"),
            Some('{') => {
                let mut inner = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(c) => inner.push(c),
                        None => return Err(Verdict::PermError),
                    }
                }
                let mut it = inner.chars();
                let letter = it.next().ok_or(Verdict::PermError)?.to_ascii_lowercase();
                let value = match letter {
                    's' => format!("{}@{}", ctx.local, ctx.sender_domain),
                    'l' => ctx.local.clone(),
                    'o' => ctx.sender_domain.clone(),
                    'd' => domain.to_string(),
                    'i' => match ctx.ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => v6.octets().iter().flat_map(|b| [b >> 4, b & 15]).map(|n| format!("{n:x}")).collect::<Vec<_>>().join("."),
                    },
                    'v' => if ctx.ip.is_ipv4() { "in-addr" } else { "ip6" }.to_string(),
                    'h' => ctx.helo.clone(),
                    _ => return Err(Verdict::PermError),
                };
                let rest: String = it.collect();
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                let after = &rest[digits.len()..];
                let (reverse, delims) = match after.strip_prefix(['r', 'R']) {
                    Some(d) => (true, d),
                    None => (false, after),
                };
                if !delims.chars().all(|c| ".-+,/_=".contains(c)) {
                    return Err(Verdict::PermError);
                }
                let delims = if delims.is_empty() { "." } else { delims };
                let mut parts: Vec<&str> = value.split(|c| delims.contains(c)).collect();
                if reverse {
                    parts.reverse();
                }
                if !digits.is_empty() {
                    let keep: usize = digits.parse().map_err(|_| Verdict::PermError)?;
                    if keep == 0 {
                        return Err(Verdict::PermError);
                    }
                    parts = parts.split_off(parts.len().saturating_sub(keep));
                }
                out.push_str(&parts.join("."));
            }
            _ => return Err(Verdict::PermError),
        }
    }
    let out = out.trim_end_matches('.').to_string();
    // a name too long loses labels on the left until it fits
    let mut name = out.as_str();
    while name.len() > 253 {
        name = name.split_once('.').map_or("", |(_, r)| r);
    }
    Ok(name.to_string())
}

// ---------------------------------------------------------------- the DNS ----

/// Asks the DNS server this host uses, over UDP (TCP when cut short).
pub struct SystemDns {
    pub resolver: SocketAddr,
}

const TXT: u16 = 16;
const A: u16 = 1;
const AAAA: u16 = 28;
const MX: u16 = 15;

impl SystemDns {
    /// The records of `qtype` for `name` (CNAMEs followed by the resolver):
    /// their data. Ok(empty) for no data or no such name.
    async fn ask(&self, name: &str, qtype: u16) -> Result<(Vec<u8>, Vec<(usize, usize)>), ()> {
        let id = u16::from_be_bytes(rand_id());
        let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                return Ok((Vec::new(), Vec::new()));
            }
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
        let resolver = self.resolver;
        let asked = async {
            let bind: SocketAddr = if resolver.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
            let socket = tokio::net::UdpSocket::bind(bind).await?;
            socket.send_to(&q, resolver).await?;
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await?;
                if from == resolver && n >= 2 && buf[0] == (id >> 8) as u8 && buf[1] == id as u8 {
                    buf.truncate(n);
                    break;
                }
            }
            if buf.len() > 2 && buf[2] & 0x02 != 0 {
                let mut tcp = tokio::net::TcpStream::connect(resolver).await?;
                tcp.write_all(&(q.len() as u16).to_be_bytes()).await?;
                tcp.write_all(&q).await?;
                let mut len = [0u8; 2];
                tcp.read_exact(&mut len).await?;
                buf = vec![0u8; u16::from_be_bytes(len) as usize];
                tcp.read_exact(&mut buf).await?;
            }
            std::io::Result::Ok(buf)
        };
        let msg = tokio::time::timeout(Duration::from_secs(5), asked).await.map_err(|_| ())?.map_err(|_| ())?;
        let found = answers(&msg, id, qtype)?;
        Ok((msg, found))
    }
}

/// Where the data of each answer of `qtype` is in a DNS message.
fn answers(msg: &[u8], id: u16, qtype: u16) -> Result<Vec<(usize, usize)>, ()> {
    if msg.len() < 12 || msg[0] != (id >> 8) as u8 || msg[1] != id as u8 {
        return Err(());
    }
    match msg[3] & 0x0f {
        0 | 3 => {}
        _ => return Err(()),
    }
    let (questions, count) = (u16::from_be_bytes([msg[4], msg[5]]), u16::from_be_bytes([msg[6], msg[7]]));
    let mut at = 12;
    for _ in 0..questions {
        at = crate::mail::skip_name(msg, at).ok_or(())? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..count {
        at = crate::mail::skip_name(msg, at).ok_or(())?;
        let head = msg.get(at..at + 10).ok_or(())?;
        let (rtype, len) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[8], head[9]]) as usize);
        at += 10;
        if at + len > msg.len() {
            return Err(());
        }
        if rtype == qtype {
            out.push((at, len));
        }
        at += len;
    }
    Ok(out)
}

fn rand_id() -> [u8; 2] {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 2];
    let _ = ring::rand::SystemRandom::new().fill(&mut bytes);
    bytes
}

impl Lookup for SystemDns {
    fn txt<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Vec<String>, ()>> {
        Box::pin(async move {
            let (msg, found) = self.ask(name, TXT).await?;
            Ok(found
                .into_iter()
                .map(|(at, len)| {
                    let (mut text, mut i, data) = (Vec::new(), 0, &msg[at..at + len]);
                    while i < data.len() {
                        let n = data[i] as usize;
                        text.extend_from_slice(data.get(i + 1..i + 1 + n).unwrap_or_default());
                        i += 1 + n;
                    }
                    String::from_utf8_lossy(&text).into_owned()
                })
                .collect())
        })
    }

    fn addrs<'a>(&'a self, name: &'a str, v6: bool) -> Boxed<'a, Result<Vec<IpAddr>, ()>> {
        Box::pin(async move {
            let (msg, found) = self.ask(name, if v6 { AAAA } else { A }).await?;
            Ok(found
                .into_iter()
                .filter_map(|(at, len)| match len {
                    4 => Some(IpAddr::from(<[u8; 4]>::try_from(&msg[at..at + 4]).ok()?)),
                    16 => Some(IpAddr::from(<[u8; 16]>::try_from(&msg[at..at + 16]).ok()?)),
                    _ => None,
                })
                .collect())
        })
    }

    fn mx<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Vec<String>, ()>> {
        Box::pin(async move {
            let (msg, found) = self.ask(name, MX).await?;
            Ok(found.into_iter().filter_map(|(at, len)| (len > 2).then(|| crate::mail::read_name(&msg, at + 2)).flatten()).filter(|h| !h.is_empty()).collect())
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A DNS made of a table: name -> TXT, A, AAAA, MX; a name listed as
    /// "down" answers with a temporary error.
    #[derive(Default)]
    pub(crate) struct Table {
        pub txt: HashMap<String, Vec<String>>,
        pub a: HashMap<String, Vec<IpAddr>>,
        pub mx: HashMap<String, Vec<String>>,
        pub down: Vec<String>,
    }

    impl Table {
        pub(crate) fn spf(mut self, name: &str, record: &str) -> Self {
            self.txt.entry(name.into()).or_default().push(record.into());
            self
        }
        pub(crate) fn a(mut self, name: &str, ip: &str) -> Self {
            self.a.entry(name.into()).or_default().push(ip.parse().unwrap());
            self
        }
    }

    impl Lookup for Table {
        fn txt<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Vec<String>, ()>> {
            Box::pin(async move { if self.down.iter().any(|d| d == name) { Err(()) } else { Ok(self.txt.get(name).cloned().unwrap_or_default()) } })
        }
        fn addrs<'a>(&'a self, name: &'a str, v6: bool) -> Boxed<'a, Result<Vec<IpAddr>, ()>> {
            Box::pin(async move { Ok(self.a.get(name).cloned().unwrap_or_default().into_iter().filter(|a| a.is_ipv6() == v6).collect()) })
        }
        fn mx<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Vec<String>, ()>> {
            Box::pin(async move { Ok(self.mx.get(name).cloned().unwrap_or_default()) })
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn the_mechanisms_decide_by_their_qualifiers() {
        let dns = Table::default()
            .spf("sender.example", "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.sender.example a:out.sender.example mx -all")
            .spf("_spf.sender.example", "v=spf1 ip4:198.51.100.7 ~all")
            .a("out.sender.example", "203.0.113.9")
            .a("mx1.sender.example", "203.0.113.25")
            .spf("soft.example", "v=spf1 ~all")
            .spf("redir.example", "v=spf1 redirect=sender.example")
            .spf("two.example", "v=spf1 -all")
            .spf("two.example", "v=spf1 +all")
            .spf("macro.example", "v=spf1 exists:%{i}._ip.macro.example -all")
            .a("192.0.2.77._ip.macro.example", "127.0.0.2")
            .spf("ptr.example", "v=spf1 -ptr +all");
        let mut dns = dns;
        dns.mx.insert("sender.example".into(), vec!["mx1.sender.example".into()]);
        dns.down.push("down.example".into());
        let c = |ip_s: &'static str, sender: &'static str| {
            let dns = &dns;
            async move { check(dns, ip(ip_s), sender, "helo.example").await }
        };
        assert_eq!(c("192.0.2.10", "a@sender.example").await, Verdict::Pass);
        assert_eq!(c("2001:db8::1", "a@sender.example").await, Verdict::Pass);
        assert_eq!(c("198.51.100.7", "a@sender.example").await, Verdict::Pass, "through include");
        assert_eq!(c("203.0.113.9", "a@sender.example").await, Verdict::Pass, "a:");
        assert_eq!(c("203.0.113.25", "a@sender.example").await, Verdict::Pass, "mx");
        assert_eq!(c("::ffff:192.0.2.10", "a@sender.example").await, Verdict::Pass, "a mapped address is its IPv4 one");
        assert_eq!(c("203.0.113.1", "a@sender.example").await, Verdict::Fail);
        assert_ne!(c("203.0.113.1", "a@ptr.example").await, Verdict::Pass, "ptr is not looked up, so what follows it does not decide");
        assert_eq!(c("203.0.113.1", "a@soft.example").await, Verdict::SoftFail);
        assert_eq!(c("192.0.2.10", "a@redir.example").await, Verdict::Pass);
        assert_eq!(c("192.0.2.10", "a@nothing.example").await, Verdict::None);
        assert_eq!(c("192.0.2.10", "a@two.example").await, Verdict::PermError, "two records");
        assert_eq!(c("192.0.2.10", "a@down.example").await, Verdict::TempError);
        assert_eq!(c("192.0.2.77", "a@macro.example").await, Verdict::Pass);
        assert_eq!(c("192.0.2.78", "a@macro.example").await, Verdict::Fail);
    }

    #[tokio::test]
    async fn too_many_lookups_is_an_error_not_a_pass() {
        let mut dns = Table::default();
        // each includes the next: eleven lookups before the address that matches
        for i in 0..12 {
            dns = dns.spf(&format!("l{i}.example"), &format!("v=spf1 include:l{}.example -all", i + 1));
        }
        dns = dns.spf("l12.example", "v=spf1 +all");
        assert_eq!(check(&dns, ip("192.0.2.1"), "a@l0.example", "h.example").await, Verdict::PermError);
        let dns = Table::default().spf("loop.example", "v=spf1 include:loop.example -all");
        assert_eq!(check(&dns, ip("192.0.2.1"), "a@loop.example", "h.example").await, Verdict::PermError);
        let dns = Table::default().spf("odd.example", "v=spf1 frob:x +all");
        assert_eq!(check(&dns, ip("192.0.2.1"), "a@odd.example", "h.example").await, Verdict::PermError, "unknown mechanism");
    }

    #[test]
    fn macros_and_networks() {
        let ctx = Ctx { ip: ip("192.0.2.3"), local: "strong-bad".into(), sender_domain: "email.example.com".into(), helo: "mx.example.org".into() };
        assert_eq!(expand("%{s}", &ctx, "email.example.com").unwrap(), "strong-bad@email.example.com");
        assert_eq!(expand("%{o}", &ctx, "email.example.com").unwrap(), "email.example.com");
        assert_eq!(expand("%{d4}", &ctx, "email.example.com").unwrap(), "email.example.com");
        assert_eq!(expand("%{d2}", &ctx, "email.example.com").unwrap(), "example.com");
        assert_eq!(expand("%{dr}", &ctx, "email.example.com").unwrap(), "com.example.email");
        assert_eq!(expand("%{d2r}", &ctx, "email.example.com").unwrap(), "example.email");
        assert_eq!(expand("%{l-}", &ctx, "x").unwrap(), "strong.bad");
        assert_eq!(expand("%{ir}.%{v}._spf.%{d2}", &ctx, "email.example.com").unwrap(), "3.2.0.192.in-addr._spf.example.com");
        assert!(expand("%{x}", &ctx, "d").is_err());
        assert!(within(ip("10.1.2.3"), ip("10.1.0.0"), 16, 128));
        assert!(!within(ip("10.2.2.3"), ip("10.1.0.0"), 16, 128));
        assert!(within(ip("10.2.2.3"), ip("0.0.0.0"), 0, 128));
        assert_eq!(cidrs(":x.example/24//64").unwrap(), (Some("x.example"), 24, 64));
        assert_eq!(cidrs("//64").unwrap(), (None, 32, 64));
        assert!(cidrs("/33").is_err());
    }

    #[test]
    fn reads_answers_from_a_dns_message() {
        // header, the question (x.example TXT), one TXT answer with two strings
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        msg.extend_from_slice(b"\x01x\x07example\x00\x00\x10\x00\x01");
        msg.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 8, 3, b'a', b'b', b'c', 3, b'd', b'e', b'f']);
        let found = answers(&msg, 0x1234, 16).unwrap();
        assert_eq!(found.len(), 1);
        let (at, len) = found[0];
        assert_eq!(&msg[at..at + len], &[3, b'a', b'b', b'c', 3, b'd', b'e', b'f']);
        assert!(answers(&msg, 0x9999, 16).is_err(), "another id");
        msg[3] = 0x82;
        assert!(answers(&msg, 0x1234, 16).is_err(), "SERVFAIL");
    }
}
