//! UDP and TCP listeners for the authoritative DNS server.

use super::resolver::Resolver;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

const TCP_IDLE: Duration = Duration::from_secs(10);
const MAX_TCP_CONNS: usize = 1024;
/// Of those, from one address (an IPv6 /64), so that nobody holds them all;
/// a front on this host, which every query then comes from, is not counted.
const MAX_TCP_PER_PEER: u32 = 64;

/// Bind both transports; fails fast if the address is unavailable.
pub async fn bind(addr: SocketAddr) -> anyhow::Result<(UdpSocket, TcpListener)> {
    let ctx = |e| anyhow::anyhow!("cannot bind DNS listener on {addr}: {e}");
    let udp = UdpSocket::from_std(crate::handoff::udp(addr).map_err(ctx)?).map_err(ctx)?;
    // Use the port UDP actually got, so `:0` yields matching UDP/TCP ports.
    let tcp = crate::handoff::tcp(&udp.local_addr()?.to_string()).await.map_err(ctx)?;
    Ok((udp, tcp))
}

/// Does this machine have the address now? A listener handed over from the process before stays
/// open on an address that has gone since (a Docker network that was removed), but gets nothing.
pub fn here(addr: SocketAddr) -> bool {
    let probe = std::net::UdpSocket::bind(SocketAddr::new(addr.ip(), 0));
    !matches!(probe, Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable)
}

/// Serve DNS on an address the machine does not have yet, from when it has it: one address that
/// comes late, or never, keeps no other from being answered.
pub async fn serve_when_here(addr: SocketAddr, resolver: Arc<Resolver>) {
    let mut wait = Duration::from_secs(1);
    let (udp, tcp) = loop {
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(30));
        if here(addr) {
            match bind(addr).await {
                Ok(both) => break both,
                Err(e) => tracing::warn!("{e:#}"),
            }
        }
    };
    tracing::info!("DNS listening on {addr} (udp+tcp), now that this machine has the address");
    tokio::join!(serve_udp(udp, resolver.clone()), serve_tcp(tcp, resolver));
}

pub async fn serve_udp(sock: UdpSocket, resolver: Arc<Resolver>) {
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                // Lookups are in-memory and non-blocking: answer inline.
                if let Some(reply) = resolver.handle(&buf[..n], true, peer.ip()) {
                    // (a sender's address over UDP is not to be trusted: see rrl)
                    let out = match super::rrl::check(peer.ip(), &reply) {
                        super::rrl::Verdict::Send => Some(reply),
                        super::rrl::Verdict::Truncate => super::rrl::truncated(&reply),
                        super::rrl::Verdict::Drop => None,
                    };
                    if let Some(out) = out {
                        let _ = sock.send_to(&out, peer).await;
                    }
                }
            }
            // Windows reports ICMP port-unreachable from earlier sends here.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => {
                tracing::warn!("dns udp recv error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// The connections open from each address.
type PerPeer = Arc<Mutex<HashMap<IpAddr, u32>>>;

/// One connection counted, until dropped.
struct Counted(PerPeer, IpAddr);

impl Counted {
    /// `None`: the address has [`MAX_TCP_PER_PEER`] open already.
    fn one(open: &PerPeer, ip: IpAddr) -> Option<Counted> {
        let here = ip.to_canonical().is_loopback();
        let ip = crate::mail::peer_key(ip);
        let mut held = open.lock().unwrap();
        let n = held.entry(ip).or_insert(0);
        if *n >= MAX_TCP_PER_PEER && !here {
            return None;
        }
        *n += 1;
        Some(Counted(open.clone(), ip))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut held = self.0.lock().unwrap();
        if let Some(n) = held.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.1);
            }
        }
    }
}

pub async fn serve_tcp(listener: TcpListener, resolver: Arc<Resolver>) {
    let limit = Arc::new(Semaphore::new(MAX_TCP_CONNS));
    let per_peer = PerPeer::default();
    loop {
        let Ok(permit) = limit.clone().acquire_owned().await else { return };
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Some(counted) = Counted::one(&per_peer, peer.ip()) else { continue };
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let _counted = counted;
                    let _ = tcp_conn(stream, resolver).await;
                    drop(permit);
                });
            }
            Err(e) => {
                tracing::warn!("dns tcp accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn tcp_conn(mut stream: TcpStream, resolver: Arc<Resolver>) -> std::io::Result<()> {
    const MAX_TCP_QUERY: usize = 16384;
    let peer = stream.peer_addr()?.ip();
    loop {
        let mut len = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut len)).await {
            Ok(r) => r?,
            Err(_) => return Ok(()), // idle
        };
        let len = u16::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_TCP_QUERY {
            return Ok(());
        }
        let mut buf = vec![0u8; len];
        match tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut buf)).await {
            Ok(r) => r?,
            Err(_) => return Ok(()),
        };
        // a zone transfer is several messages
        if let Some(messages) = super::transfer::axfr(&resolver, &buf, peer) {
            for m in messages {
                let framed = [&(m.len() as u16).to_be_bytes()[..], &m].concat();
                match tokio::time::timeout(TCP_IDLE, stream.write_all(&framed)).await {
                    Ok(r) => r?,
                    Err(_) => return Ok(()),
                }
            }
            continue;
        }
        let Some(reply) = resolver.handle(&buf, false, peer) else { return Ok(()) };
        let mut out = Vec::with_capacity(reply.len() + 2);
        out.extend_from_slice(&(reply.len() as u16).to_be_bytes());
        out.extend_from_slice(&reply);
        match tokio::time::timeout(TCP_IDLE, stream.write_all(&out)).await {
            Ok(r) => r?,
            Err(_) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_does_not_hold_every_tcp_connection() {
        let open = PerPeer::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let held: Vec<Counted> = (0..MAX_TCP_PER_PEER).map(|n| Counted::one(&open, ip(&format!("2001:db8::{n:x}"))).unwrap()).collect();
        assert!(Counted::one(&open, ip("2001:db8::ffff")).is_none(), "the /64 counts as one");
        assert!(Counted::one(&open, ip("2001:db8:0:1::1")).is_some() && Counted::one(&open, ip("192.0.2.1")).is_some());
        let front: Vec<_> = ["127.0.0.1", "::1", "::ffff:127.0.0.1"].iter().flat_map(|a| (0..MAX_TCP_PER_PEER + 1).map(|_| Counted::one(&open, ip(a))).collect::<Vec<_>>()).collect();
        assert!(front.iter().all(Option::is_some));
        drop((held, front));
        assert!(open.lock().unwrap().is_empty() && Counted::one(&open, ip("2001:db8::1")).is_some());
    }

    #[test]
    fn knows_the_machines_own_addresses() {
        for own in ["127.0.0.1:53", "0.0.0.0:53", "127.0.0.1:0"] {
            assert!(here(own.parse().unwrap()), "{own}");
        }
        // a documentation address: no machine has it
        assert!(!here("192.0.2.1:53".parse().unwrap()));
    }
}
