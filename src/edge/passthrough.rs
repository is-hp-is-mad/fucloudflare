//! TLS passthrough by server name (`--tls-passthrough`): what HAProxy's
//! `req.ssl_sni` split in front of Caddy does, done by the edge's own TLS
//! listeners. A connection whose ClientHello names a listed server (or
//! names none, `nosni`) is handed, still encrypted, to another server; the
//! rest are the edge's as before. Off unless configured.
//!
//! Entries: `NAME=HOST:PORT[;proxy=v1|v2][;port=N]`, NAME being a host
//! name, `*.example.com` (any depth below), or `nosni`; `proxy` sends a
//! PROXY protocol header first (the visitor and the address they connected
//! to), `port` keeps the entry to the listener on that local port.

use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// How long a client has to send its ClientHello before the edge stops
/// waiting (and handles the connection itself).
const HELLO_WAIT: Duration = Duration::from_secs(5);
/// How long the other server has to accept.
const CONNECT_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proxy {
    V1,
    V2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// A host name, `*.domain`, or `None` for clients that name no server.
    pub name: Option<String>,
    pub to: String,
    pub proxy: Option<Proxy>,
    pub port: Option<u16>,
}

static ENTRIES: OnceLock<Vec<Entry>> = OnceLock::new();

/// Read the entries (as given to `--tls-passthrough`).
pub fn parse(specs: &[String]) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    for spec in specs.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let (name, rest) = spec.split_once('=').ok_or_else(|| format!("tls passthrough '{spec}': expected NAME=HOST:PORT"))?;
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut parts = rest.split(';').map(str::trim);
        let to = parts.next().unwrap_or("").to_string();
        let ok_to = to
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0) && (!h.contains(':') || (h.starts_with('[') && h.ends_with(']'))));
        if !ok_to {
            return Err(format!("tls passthrough '{spec}': '{to}' is not HOST:PORT ([v6]:PORT for IPv6)"));
        }
        let mut e = Entry { name: None, to, proxy: None, port: None };
        if name != "nosni" {
            let bare = name.strip_prefix("*.").unwrap_or(&name);
            let valid = !bare.is_empty() && bare.len() <= 253 && bare.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')));
            if !valid {
                return Err(format!("tls passthrough '{spec}': '{name}' is not a host name, *.domain or nosni"));
            }
            e.name = Some(name);
        }
        for opt in parts {
            match opt.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                Some(("proxy", "v1")) => e.proxy = Some(Proxy::V1),
                Some(("proxy", "v2")) => e.proxy = Some(Proxy::V2),
                Some(("port", p)) => e.port = Some(p.parse().map_err(|_| format!("tls passthrough '{spec}': bad port '{p}'"))?),
                _ => return Err(format!("tls passthrough '{spec}': unknown option '{opt}' (proxy=v1|v2, port=N)")),
            }
        }
        out.push(e);
    }
    Ok(out)
}

pub fn configure(entries: Vec<Entry>) {
    if !entries.is_empty() {
        let _ = ENTRIES.set(entries);
    }
}

pub fn enabled() -> bool {
    ENTRIES.get().is_some_and(|e| !e.is_empty())
}

/// The entry for a client that sent `sni` (or none) to `local_port`.
fn pick<'a>(entries: &'a [Entry], sni: Option<&str>, local_port: u16) -> Option<&'a Entry> {
    // exact names first, then wildcards, in the order given
    let fits = |e: &&Entry| e.port.is_none_or(|p| p == local_port);
    match sni {
        None => entries.iter().filter(fits).find(|e| e.name.is_none()),
        Some(sni) => {
            let sni = sni.trim_end_matches('.').to_ascii_lowercase();
            entries
                .iter()
                .filter(fits)
                .find(|e| e.name.as_deref() == Some(sni.as_str()))
                .or_else(|| entries.iter().filter(fits).find(|e| e.name.as_deref().is_some_and(|n| n.starts_with("*.") && super::proxy::host_matches(&[n.to_string()], &sni))))
        }
    }
}

/// What a ClientHello says: `Some(Some(name))`, `Some(None)` for a hello
/// without a server name, `None` when `raw` is no (whole) ClientHello.
pub fn server_name(raw: &[u8]) -> Option<Option<String>> {
    if raw.len() < 5 || raw[0] != 22 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
    let rec = raw.get(5..5 + rec_len)?;
    if rec.first() != Some(&1) || rec.len() < 4 {
        return None;
    }
    let mut p = &rec[4..];
    let take = |p: &mut &[u8], n: usize| -> Option<Vec<u8>> {
        let (a, b) = (p.get(..n)?.to_vec(), p.get(n..)?);
        *p = b;
        Some(a)
    };
    take(&mut p, 2 + 32)?; // version, random
    let sid = usize::from(*take(&mut p, 1)?.first()?);
    take(&mut p, sid)?;
    let cs = take(&mut p, 2)?;
    take(&mut p, usize::from(u16::from_be_bytes([cs[0], cs[1]])))?;
    let comp = usize::from(*take(&mut p, 1)?.first()?);
    take(&mut p, comp)?;
    if p.is_empty() {
        return Some(None); // no extensions at all
    }
    let el = take(&mut p, 2)?;
    let mut ext = p.get(..usize::from(u16::from_be_bytes([el[0], el[1]])))?;
    while ext.len() >= 4 {
        let kind = u16::from_be_bytes([ext[0], ext[1]]);
        let len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        let body = ext.get(4..4 + len)?;
        if kind == 0 {
            // server_name: list length, then (type, length, name)
            if body.len() < 5 || body[2] != 0 {
                return Some(None);
            }
            let n = usize::from(u16::from_be_bytes([body[3], body[4]]));
            let name = std::str::from_utf8(body.get(5..5 + n)?).ok()?;
            return Some(Some(name.to_ascii_lowercase()));
        }
        ext = &ext[4 + len..];
    }
    Some(None)
}

/// Wait (a little) for the ClientHello, without taking it off the socket.
async fn peek_hello(stream: &TcpStream) -> Option<Option<String>> {
    let mut buf = vec![0u8; 5 + 16384];
    let deadline = tokio::time::Instant::now() + HELLO_WAIT;
    loop {
        let n = tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await.ok()?.ok()?;
        if n == 0 || buf[0] != 22 {
            return None;
        }
        if n >= 5 {
            let want = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            if n >= want.min(buf.len()) {
                return server_name(&buf[..n]);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The PROXY header naming `from` (the visitor) and `to` (where they connected).
pub fn proxy_header(version: Proxy, from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    // both of one family: IPv4 written as IPv6 when the other is IPv6
    let v6 = |a: SocketAddr| match a.ip() {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), a.port()),
        _ => a,
    };
    let unmap = |a: SocketAddr| match a.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(a, |v4| SocketAddr::new(IpAddr::V4(v4), a.port())),
        _ => a,
    };
    let (from, to) = (unmap(from), unmap(to));
    let (from, to) = if from.is_ipv4() && to.is_ipv4() { (from, to) } else { (v6(from), v6(to)) };
    match version {
        Proxy::V1 => {
            let fam = if from.is_ipv4() { "TCP4" } else { "TCP6" };
            format!("PROXY {fam} {} {} {} {}\r\n", from.ip(), to.ip(), from.port(), to.port()).into_bytes()
        }
        Proxy::V2 => {
            let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            out.push(0x21); // version 2, PROXY
            let mut addrs = Vec::new();
            match (from.ip(), to.ip()) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    out.push(0x11);
                    addrs.extend(a.octets());
                    addrs.extend(b.octets());
                }
                (a, b) => {
                    out.push(0x21);
                    let six = |ip: IpAddr| match ip {
                        IpAddr::V6(x) => x,
                        IpAddr::V4(x) => x.to_ipv6_mapped(),
                    };
                    addrs.extend(six(a).octets());
                    addrs.extend(six(b).octets());
                }
            }
            addrs.extend(from.port().to_be_bytes());
            addrs.extend(to.port().to_be_bytes());
            out.extend((addrs.len() as u16).to_be_bytes());
            out.extend(addrs);
            out
        }
    }
}

/// When the connection is one to pass on, pass it on (and return `None`);
/// else give it back for the edge to handle.
pub async fn maybe_pass(stream: TcpStream, peer: SocketAddr, local: Option<SocketAddr>) -> Option<TcpStream> {
    let entries = ENTRIES.get()?;
    let local_port = local.map_or(0, |l| l.port());
    let Some(sni) = peek_hello(&stream).await else { return Some(stream) };
    let Some(entry) = pick(entries, sni.as_deref(), local_port) else { return Some(stream) };
    pass(stream, peer, local, entry).await;
    None
}

async fn pass(mut client: TcpStream, peer: SocketAddr, local: Option<SocketAddr>, entry: &Entry) {
    let Ok(Ok(mut server)) = tokio::time::timeout(CONNECT_WAIT, TcpStream::connect(entry.to.as_str())).await else {
        tracing::debug!("tls passthrough: {} did not accept", entry.to);
        return;
    };
    let _ = server.set_nodelay(true);
    if let Some(v) = entry.proxy {
        let local = local.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0));
        if server.write_all(&proxy_header(v, peer, local)).await.is_err() {
            return;
        }
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn hello(sni: Option<&str>) -> Vec<u8> {
        let mut ext = vec![0x0a, 0x0a, 0, 0]; // GREASE first
        if let Some(n) = sni {
            let name = n.as_bytes();
            let entry = [&[0u8][..], &(name.len() as u16).to_be_bytes(), name].concat();
            let list = [&(entry.len() as u16).to_be_bytes()[..], &entry].concat();
            ext.extend(0u16.to_be_bytes());
            ext.extend((list.len() as u16).to_be_bytes());
            ext.extend(list);
        }
        let body = [&[3, 3][..], &[7; 32], &[32], &[1; 32], &[0, 2, 0x13, 0x01], &[1, 0], &(ext.len() as u16).to_be_bytes(), &ext].concat();
        let hs = [&[1, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat();
        [&[22, 3, 1][..], &(hs.len() as u16).to_be_bytes(), &hs].concat()
    }

    #[test]
    fn reads_the_server_name() {
        assert_eq!(server_name(&hello(Some("Pass.Example"))), Some(Some("pass.example".into())));
        assert_eq!(server_name(&hello(None)), Some(None));
        let h = hello(Some("a.example"));
        assert_eq!(server_name(&h[..h.len() - 3]), None, "cut short");
        assert_eq!(server_name(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn parses_and_picks_entries() {
        let e = parse(&[
            "vpn.example.org=127.0.0.1:8443".into(),
            "*.example.org=[::1]:9443;proxy=v2".into(),
            "nosni=127.0.0.1:7443;proxy=v1;port=443".into(),
        ])
        .unwrap();
        assert_eq!(e[1], Entry { name: Some("*.example.org".into()), to: "[::1]:9443".into(), proxy: Some(Proxy::V2), port: None });
        assert_eq!(pick(&e, Some("vpn.example.org"), 443).unwrap().to, "127.0.0.1:8443");
        assert_eq!(pick(&e, Some("a.b.example.org"), 443).unwrap().to, "[::1]:9443");
        assert!(pick(&e, Some("example.org"), 443).is_none());
        assert_eq!(pick(&e, None, 443).unwrap().to, "127.0.0.1:7443");
        assert!(pick(&e, None, 8443).is_none(), "nosni is the 443 listener's only");
        for bad in ["x", "a.example=nowhere", "a.example=::1:443", "*=1.2.3.4:443", "a.example=1.2.3.4:443;proxy=v3", "a b=1.2.3.4:1"] {
            assert!(parse(&[bad.into()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn proxy_headers() {
        let from: SocketAddr = "203.0.113.9:50000".parse().unwrap();
        let to: SocketAddr = "198.51.100.4:443".parse().unwrap();
        assert_eq!(proxy_header(Proxy::V1, from, to), b"PROXY TCP4 203.0.113.9 198.51.100.4 50000 443\r\n");
        let v2 = proxy_header(Proxy::V2, from, to);
        assert_eq!(&v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&v2[12..16], &[0x21, 0x11, 0, 12]);
        assert_eq!(&v2[16..28], &[203, 0, 113, 9, 198, 51, 100, 4, 0xc3, 0x50, 1, 0xbb]);
        let six: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(proxy_header(Proxy::V1, from, six), b"PROXY TCP6 ::ffff:203.0.113.9 2001:db8::1 50000 443\r\n");
        let mapped: SocketAddr = "[::ffff:203.0.113.9]:50000".parse().unwrap();
        assert_eq!(proxy_header(Proxy::V1, mapped, to), b"PROXY TCP4 203.0.113.9 198.51.100.4 50000 443\r\n");
        assert_eq!(proxy_header(Proxy::V2, from, six)[13], 0x21);
    }

    #[tokio::test]
    async fn hands_the_whole_connection_over() {
        // the other server: answers with what it got
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = other.accept().await {
                tokio::spawn(async move {
                    let mut got = vec![0u8; 4096];
                    let mut n = 0;
                    while let Ok(Ok(k)) = tokio::time::timeout(Duration::from_millis(200), s.read(&mut got[n..])).await {
                        if k == 0 {
                            break;
                        }
                        n += k;
                    }
                    let _ = s.write_all(&got[..n]).await;
                });
            }
        });
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let entry = Entry { name: Some("pass.example".into()), to: other_addr.to_string(), proxy: Some(Proxy::V1), port: None };
        tokio::spawn(async move {
            let (s, peer) = front.accept().await.unwrap();
            let local = s.local_addr().ok();
            let sni = peek_hello(&s).await.unwrap();
            assert_eq!(sni.as_deref(), Some("pass.example"));
            pass(s, peer, local, &entry).await;
        });
        let mut c = TcpStream::connect(front_addr).await.unwrap();
        let h = hello(Some("pass.example"));
        // in two pieces: the edge waits for the whole hello
        c.write_all(&h[..10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        c.write_all(&h[10..]).await.unwrap();
        let mut back = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut back)).await;
        let line = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n", c.local_addr().unwrap().port(), front_addr.port());
        assert_eq!(&back[..line.len()], line.as_bytes());
        assert_eq!(&back[line.len()..], &h[..]);
    }
}
