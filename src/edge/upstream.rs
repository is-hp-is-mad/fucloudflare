//! Connections from the edge to origins: pooled HTTP/1.1 clients (and
//! HTTP/2 ones for gRPC) with optional TLS, where connect address, SNI and
//! Host are independent.

use super::{dial, Body};
use hyper::body::Incoming;
use hyper::{Request, Response, Uri};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// A request extension: wait this long for the answer instead of
/// [`RESPONSE_TIMEOUT`] (the fleet's own requests that take long by design,
/// such as a message handed to a sending node, crate::mail_out).
#[derive(Debug, Clone, Copy)]
pub struct ResponseWait(pub Duration);
/// Origin pools kept at most (one per way of connecting: TLS mode, server name, ...).
const MAX_CLIENTS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tls {
    Off,
    /// Encrypt, but accept any certificate.
    NoVerify,
    Verify,
    /// Another node of the fleet: offer the relay ALPN and take only the
    /// fleet's relay identity (see crate::edge::tls::relay_identity).
    Pinned,
    /// The same, but a node that does not answer with the relay identity
    /// (one not upgraded yet) is spoken to as with [`Tls::NoVerify`]: what
    /// relays do until the fleet's relays are strict (crate::fleetkey).
    PinnedFirst,
}

/// Where and how to reach an origin.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// Host name or IP literal to connect to.
    pub host: String,
    /// Other addresses of the same origin, tried when `host` is down.
    pub alternates: Vec<String>,
    /// The same origin's address of the other family, tried beside `host`
    /// when that one is slow to answer (crate::edge::dial). Unlike an
    /// alternate it takes `host`'s place without a word: only where both are
    /// one server, as far as the configuration tells.
    pub twin: Option<std::net::IpAddr>,
    pub port: u16,
    pub tls: Tls,
    pub sni: String,
    pub host_header: String,
    /// Speak HTTP/2 to the origin (what gRPC needs) instead of HTTP/1.1.
    pub h2: bool,
    /// Over TLS, offer HTTP/2 and HTTP/1.1 and speak whichever the server
    /// picks (another node of the fleet: one connection then carries all
    /// the calls at once, with compressed headers). A WebSocket goes over
    /// HTTP/1.1 all the same, on a connection of its own.
    pub h2_offer: bool,
    /// Block loopback, unspecified, link-local/metadata, RFC 1918, CGNAT, and
    /// IPv6 ULA addresses after DNS resolution (enabled for Worker subrequests).
    pub block_private_ips: bool,
    /// Also block the addresses of the fleet's nodes and of this node (what
    /// [`Upstream::refusing_fleet`] names), after DNS resolution: for the
    /// zones of users who are not administrators, whose origins may not be
    /// inside the fleet (crate::store::Zone::restricted_origins).
    pub block_fleet: bool,
    /// The headers (and their values) that have another node of the fleet
    /// send the request on to an origin of its own (crate::store::NODE records;
    /// see `Edge::node_relayed`): the target is then that node.
    pub relay: Vec<(&'static str, String)>,
    /// The target is the zone's upper-tier node (`cache_tier_node`), asked
    /// as a visitor would ask it: the request then carries no `CDN-Loop`
    /// mark of ours, which that node would refuse (the fleet's own hop
    /// count, `fucf-loop`, still bounds it).
    pub upper_tier: bool,
}

impl Target {
    /// The server an absolute `http(s)://host[:port]/...` URL points at.
    /// HTTPS servers must present a publicly trusted certificate.
    pub fn from_url(url: &str) -> Result<Target, String> {
        let (target, _) = Self::from_proxy_url(url, false)?;
        if target.h2 || url.starts_with("ws://") || url.starts_with("wss://") {
            return Err(format!("'{url}' is not an http(s) URL"));
        }
        Ok(target)
    }

    /// Parse a reverse-proxy upstream URL (`http://`, `https://`, `h2c://`, `ws://`, `wss://`)
    /// along with its optional base path (empty if `/` or omitted).
    pub fn from_proxy_url(url: &str, tls_insecure: bool) -> Result<(Target, String), String> {
        let uri: Uri = url.parse().map_err(|e| format!("invalid URL '{url}': {e}"))?;
        let scheme = uri.scheme_str().unwrap_or_default().to_ascii_lowercase();
        let (https, h2) = match scheme.as_str() {
            "https" | "wss" => (true, false),
            "http" | "ws" => (false, false),
            "h2c" => (false, true),
            _ => return Err(format!("'{url}' must use http://, https://, h2c://, ws://, or wss://")),
        };
        let authority = uri.authority().ok_or_else(|| format!("'{url}' names no host"))?;
        let host = authority.host().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        let raw_path = uri.path();
        let base_path = if raw_path == "/" || raw_path.is_empty() {
            String::new()
        } else {
            raw_path.trim_end_matches('/').to_string()
        };
        Ok((
            Target {
                host: host.clone(),
                alternates: Vec::new(),
                twin: None,
                port: authority.port_u16().unwrap_or(if https { 443 } else { 80 }),
                tls: if https {
                    if tls_insecure { Tls::NoVerify } else { Tls::Verify }
                } else {
                    Tls::Off
                },
                sni: host,
                host_header: authority.as_str().to_ascii_lowercase(),
                h2,
                h2_offer: false,
                block_private_ips: false,
                block_fleet: false,
                relay: Vec::new(),
                upper_tier: false,
            },
            base_path,
        ))
    }
}

/// How long a connection to an origin or another node is kept idle in the pool.
pub const POOL_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum UpstreamError {
    /// Nothing is listening (Cloudflare 521): the request was not sent.
    Down(String),
    /// The connection went away before an answer came: the request may have
    /// been carried out all the same, so only one that changes nothing is
    /// sent again.
    Lost(String),
    /// Connect or response timed out (522 / 524).
    Timeout,
    /// TLS handshake or certificate failure (525 / 526).
    Tls(String),
    Other(String),
}

#[allow(dead_code)] // (held, not read)
pub enum Stream {
    /// (each with what says that a connection to its origin is open, see crate::edge::dial)
    Plain(TcpStream, Option<dial::Open>),
    Tls(Box<TlsStream<TcpStream>>, Option<dial::Open>),
}

impl Stream {
    pub fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Stream::Plain(s, _) => s.peer_addr(),
            Stream::Tls(s, _) => s.get_ref().0.peer_addr(),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s, _) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s, _) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s, _) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s, _) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s, _) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s, _) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s, _) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s, _) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Did the server pick HTTP/2, an origin's or a relay's (crate::edge::tls::RELAY_H2_ALPN)?
fn picked_h2(s: &TlsStream<TcpStream>) -> bool {
    matches!(s.get_ref().1.alpn_protocol(), Some(b"h2" | super::tls::RELAY_H2_ALPN))
}

impl Connection for crate::limits::FleetIo<Stream> {
    fn connected(&self) -> Connected {
        // a server that picked HTTP/2 in the handshake gets it (see Target::h2_offer)
        match self.get_ref() {
            Stream::Tls(s, _) if picked_h2(s) => Connected::new().negotiated_h2(),
            _ => Connected::new(),
        }
    }
}

/// What tells a connection with another node of the fleet, and the limits
/// its traffic counts toward (see [`Upstream::meter_fleet`]).
pub struct FleetMeter {
    pub other_node: FleetCheck,
    pub limits: Arc<crate::limits::Limits>,
}

type MeterSlot = Arc<std::sync::OnceLock<FleetMeter>>;

/// Link-local and cloud instance metadata addresses (e.g. AWS IMDS
/// 169.254.169.254 / fd00:ec2::254, Alibaba Cloud's 100.100.100.200): never
/// a legitimate origin.
pub fn is_blocked_metadata_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.octets() == [100, 100, 100, 200],
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xffc0) == 0xfe80 || (s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254])
        }
    }
}

/// An IPv4 address that reaches no public host: loopback, "this network"
/// (0.0.0.0/8), RFC 1918, CGNAT (100.64.0.0/10), link-local, IETF protocol
/// assignments (192.0.0.0/24), benchmarking (198.18.0.0/15), multicast and
/// the reserved 240.0.0.0/4 with the broadcast address.
fn private_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || v4.is_multicast()
        || o[0] >= 240
}

/// Returns true for loopback, unspecified, link-local/metadata, RFC 1918,
/// CGNAT (100.64.0.0/10), other reserved IPv4 ranges (see `private_v4`),
/// IPv6 ULA (fc00::/7), site-local (fec0::/10) and multicast addresses, and
/// for private IPv4 addresses carried in IPv6 (mapped, NAT64 64:ff9b::/96,
/// 6to4 2002::/16), which a NAT64 or 6to4 gateway would deliver; and the
/// NAT64 prefixes of a network's own (64:ff9b:1::/48), whatever they carry.
pub fn is_private_or_reserved_ip(ip: std::net::IpAddr) -> bool {
    if is_blocked_metadata_ip(ip) {
        return true;
    }
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => private_v4(v4),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && private_v4(embedded(s[6], s[7])))
                || s[..3] == [0x64, 0xff9b, 1]
                || (s[0] == 0x2002 && private_v4(embedded(s[1], s[2])))
        }
    }
}

/// Whether an address is one of the fleet's (see [`Upstream::refusing_fleet`]).
pub type FleetCheck = Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>;

/// A way of connecting: TLS mode, server name, HTTP/2 target, the two address
/// checks, whether HTTP/2 is on offer, and the origin's address of the other family.
type Way = (Tls, String, Option<(String, u16)>, bool, bool, bool, Option<std::net::IpAddr>);
/// Connections made early, by way of connecting and the address and port connected to.
type Early = Arc<dial::Early<(Way, String, u16)>>;

/// Connects to the URI's host:port and optionally wraps the socket in TLS
/// using a fixed server name (one connector per distinct SNI).
#[derive(Clone)]
struct Connector {
    tls: Option<(TlsConnector, ServerName<'static>)>,
    /// Set for HTTP/2: the address to connect to whatever the URI says.
    /// (There the URI names the origin as the origin knows itself, since it
    /// becomes the request's `:authority`.)
    h2_to: Option<(String, u16)>,
    /// HTTP/2 is required on this connection (not merely offered).
    need_h2: bool,
    block_private_ips: bool,
    /// Set for a target that may not be a node of the fleet.
    fleet: Option<FleetCheck>,
    /// [`Tls::PinnedFirst`]: how to speak to a node that does not answer with the relay identity.
    fallback: Option<Fallback>,
    /// Counts the traffic of connections with other nodes of the fleet.
    meter: MeterSlot,
    way: Way,
    /// [`Target::twin`].
    twin: Option<std::net::IpAddr>,
    slow: Arc<dial::Slow>,
    early: Early,
}

/// Unverified TLS for nodes that do not answer relays with the fleet's relay
/// identity yet, and which of them did not lately (tried that way first for
/// [`UNPINNED_FOR`], not again with the identity each time).
#[derive(Clone)]
struct Fallback {
    connector: TlsConnector,
    unpinned: Arc<Mutex<HashMap<String, std::time::Instant>>>,
    /// The nodes that did show it.
    pinned: Arc<Mutex<std::collections::HashSet<String>>>,
}

const UNPINNED_FOR: Duration = Duration::from_secs(60);

impl Fallback {
    /// Whether the node there has shown the relay identity before: one that
    /// has does not go back to before it knew it.
    fn knows_better(&self, at: &str) -> bool {
        self.pinned.lock().unwrap().contains(at)
    }

    fn showed_it(&self, at: &str) {
        let mut pinned = self.pinned.lock().unwrap();
        if pinned.len() < 1024 {
            pinned.insert(at.to_string());
        }
    }

    fn lately(&self, at: &str) -> bool {
        self.unpinned.lock().unwrap().get(at).is_some_and(|since| since.elapsed() < UNPINNED_FOR)
    }

    fn note(&self, at: &str) {
        let mut unpinned = self.unpinned.lock().unwrap();
        if unpinned.len() > 1024 {
            unpinned.retain(|_, since| since.elapsed() < UNPINNED_FOR);
        }
        unpinned.insert(at.to_string(), std::time::Instant::now());
    }
}

impl tower_service::Service<Uri> for Connector {
    type Response = TokioIo<crate::limits::FleetIo<Stream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move {
            let (host, port) = connector.h2_to.clone().unwrap_or_else(|| {
                let host = uri.host().unwrap_or_default().trim_start_matches('[').trim_end_matches(']').to_string();
                (host, uri.port_u16().unwrap_or(80))
            });
            let at = (connector.way.clone(), host, port);
            let stream = match connector.early.take(&at).await {
                Some(made) => made?,
                None => connector.dial(&at).await?,
            };
            // a connection with another node: its traffic is the node's (crate::limits::FleetIo)
            let peer = stream.peer_addr();
            let counted = peer.ok().and_then(|a| connector.meter.get().filter(|m| (m.other_node)(a.ip().to_canonical())).map(|m| m.limits.clone()));
            Ok(TokioIo::new(crate::limits::FleetIo::new(stream, counted)))
        })
    }
}

impl Connector {
    /// Connect to the host and port of `at`, and shake hands where TLS is spoken.
    async fn dial(&self, at: &(Way, String, u16)) -> io::Result<Stream> {
        let (_, host, port) = at;
        let open = self.early.opened(at);
        let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host.as_str(), *port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "resolve timed out"))??
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {host}")));
        }
        if addrs.iter().any(|a| is_blocked_metadata_ip(a.ip())) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to connect to link-local or metadata address"));
        }
        if self.block_private_ips && addrs.iter().any(|a| is_private_or_reserved_ip(a.ip())) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to connect to private, loopback, or reserved address",
            ));
        }
        // every address the name has, as with private ones: any of them may be the one connected to
        let fleet = self.fleet.as_ref();
        if fleet.is_some_and(|in_fleet| addrs.iter().any(|a| in_fleet(a.ip().to_canonical()))) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to connect to a node of the fleet"));
        }
        // (an address of the origin's this target may not reach is left out: nobody asked for it by name)
        let refused = |ip: std::net::IpAddr| is_blocked_metadata_ip(ip) || (self.block_private_ips && is_private_or_reserved_ip(ip)) || fleet.is_some_and(|in_fleet| in_fleet(ip.to_canonical()));
        let twin = self.twin.filter(|ip| !refused(*ip)).map(|ip| std::net::SocketAddr::new(ip, *port));
        let connect = || async {
            let tcp = tokio::time::timeout(CONNECT_TIMEOUT, dial::connect(&addrs, twin, &self.slow))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
            let _ = tcp.set_nodelay(true);
            super::websocket::tcp_keepalive(&tcp);
            Ok::<TcpStream, io::Error>(tcp)
        };
        let shake = |connector: TlsConnector, name: ServerName<'static>, tcp: TcpStream| async move {
            tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS: {e}")))
        };
        let tcp = connect().await?;
        Ok(match self.tls.clone() {
            None => Stream::Plain(tcp, open),
            Some((connector, name)) => {
                let at = format!("{host}:{port}");
                let s = match &self.fallback {
                    // a node not upgraded yet, lately: as it was
                    Some(f) if f.lately(&at) => shake(f.connector.clone(), name, tcp).await?,
                    Some(f) => match shake(connector, name.clone(), tcp).await {
                        Ok(s) => {
                            f.showed_it(&at);
                            s
                        }
                        Err(e) if f.knows_better(&at) => {
                            tracing::warn!(node = %at, "a node that has shown the fleet's relay identity did not this time ({e}): nothing is sent there");
                            return Err(e);
                        }
                        Err(e) => {
                            tracing::warn!(node = %at, "no relay identity there ({e}): unverified TLS, as before the edge secret");
                            f.note(&at);
                            shake(f.connector.clone(), name, connect().await?).await?
                        }
                    },
                    None => shake(connector, name, tcp).await?,
                };
                if self.need_h2 && !picked_h2(&s) {
                    return Err(io::Error::other("the origin does not offer HTTP/2, which gRPC needs"));
                }
                Stream::Tls(Box::new(s), open)
            }
        })
    }
}

type HttpClient = Client<Connector, Body>;

/// Whether HTTP/2 is offered to `t` (and taken if its server picks it) for a
/// request with these headers.
fn offers_h2(t: &Target, headers: &hyper::HeaderMap) -> bool {
    t.h2_offer && !t.h2 && t.tls != Tls::Off && !headers.contains_key(hyper::header::UPGRADE)
}

/// Is `t` another node of the fleet that is handed a request?
fn is_relay(t: &Target) -> bool {
    matches!(t.tls, Tls::Pinned | Tls::PinnedFirst)
}

/// How many requests this node relays over HTTP/2 at a time, to all nodes
/// together; one more goes over HTTP/1.1, on a connection of its own. What a
/// visitor who does not read has under way waits in this process over
/// HTTP/2 (in the kernel over HTTP/1.1): this bounds it.
const RELAYS_OVER_H2: usize = 64;

/// A relay's place among those over HTTP/2 ([`RELAYS_OVER_H2`]): an
/// extension of its answer, to be kept as long as the answer's body.
#[derive(Clone)]
pub struct RelaySlot(#[allow(dead_code)] Arc<tokio::sync::OwnedSemaphorePermit>);

/// How long a connection that carries relays to another node over HTTP/2 is
/// kept without any: the node there does not close it first (as it does
/// with one of HTTP/1.1, see `FLEET_IDLE`), and a new one costs three trips.
const RELAY_IDLE: Duration = Duration::from_secs(300);
/// What one relayed answer (or upload) may have under way on such a
/// connection, unread by its visitor: enough for 80 Mbit/s across an ocean
/// (200 ms), and more nearby. All of them together may have as much as they like: were the
/// connection's own window small, a few visitors that read slowly would
/// hold up everybody else's answers.
pub(super) const RELAY_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
pub(super) const RELAY_CONNECTION_WINDOW: u32 = 1 << 30;
/// The largest set of headers taken over such a connection, either way:
/// HTTP/1.1 set no such limit between nodes, and the usual one (16 KiB) is
/// less than some sites' security policies.
pub(super) const RELAY_HEADERS: u32 = 256 * 1024;

pub struct Upstream {
    /// One client per TLS mode, server name, h2 target, and SSRF guard modes.
    /// The pools, by how they connect, with when each was last used.
    clients: Mutex<HashMap<Way, (HttpClient, std::time::Instant)>>,
    /// Addresses of origins that lately were slow to take a connection.
    slow: Arc<dial::Slow>,
    /// Connections made before a request asked for them ([`Upstream::connect_early`]).
    early: Early,
    /// The fleet's addresses, for targets with `block_fleet`.
    fleet: Option<FleetCheck>,
    verify: Arc<ClientConfig>,
    no_verify: Arc<ClientConfig>,
    /// The same, offering only HTTP/2.
    verify_h2: Arc<ClientConfig>,
    no_verify_h2: Arc<ClientConfig>,
    /// HTTP/2 and HTTP/1.1 on offer (Target::h2_offer).
    verify_any: Arc<ClientConfig>,
    no_verify_any: Arc<ClientConfig>,
    /// For [`Tls::Pinned`], once the edge secret is known.
    pinned: std::sync::RwLock<Option<Arc<ClientConfig>>>,
    /// The nodes [`Tls::PinnedFirst`] found without the relay identity lately.
    unpinned: Arc<Mutex<HashMap<String, std::time::Instant>>>,
    /// Those that have shown it.
    showed: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Set once the node's limits are known ([`Upstream::meter_fleet`]).
    meter: MeterSlot,
    /// The places left for relays over HTTP/2 ([`RELAYS_OVER_H2`]).
    relays: Arc<tokio::sync::Semaphore>,
}

fn only_h2(config: &Arc<ClientConfig>) -> Arc<ClientConfig> {
    let mut config = (**config).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

fn h2_or_h1(config: &Arc<ClientConfig>) -> Arc<ClientConfig> {
    let mut config = (**config).clone();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// The one certificate a test trusts.
#[cfg(test)]
pub static TEST_ROOT: std::sync::OnceLock<tokio_rustls::rustls::pki_types::CertificateDer<'static>> = std::sync::OnceLock::new();

/// TLS for a server that is no web server: its certificate is verified, no
/// protocol is named, and it is not shown the certificate of this node.
fn no_http() -> io::Result<Arc<ClientConfig>> {
    static CONFIG: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    #[cfg(test)]
    if let Some(root) = TEST_ROOT.get() {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(root.clone()).expect("a certificate");
        return Ok(Arc::new(ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()));
    }
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let made = super::tls::client_config_presenting(true, None).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(CONFIG.get_or_init(|| made).clone())
}

fn classify(e: &(dyn std::error::Error + 'static)) -> UpstreamError {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<io::Error>() {
            return match io.kind() {
                io::ErrorKind::TimedOut => UpstreamError::Timeout,
                io::ErrorKind::InvalidData => UpstreamError::Tls(io.to_string()),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset | io::ErrorKind::NotFound
                // nothing leads there from this node: another address may do
                | io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkDown => {
                    UpstreamError::Down(io.to_string())
                }
                _ => UpstreamError::Other(io.to_string()),
            };
        }
        cur = err.source();
    }
    UpstreamError::Other(e.to_string())
}

/// [`classify`] for a request handed to a client: what went wrong once the
/// connection stood is no word on whether anybody is listening.
fn failed(e: &hyper_util::client::legacy::Error) -> UpstreamError {
    if e.is_connect() {
        return classify(e);
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        // the visitor's own body broke off: nothing the origin did
        if err.downcast_ref::<hyper::Error>().is_some_and(hyper::Error::is_user) {
            return UpstreamError::Other(e.to_string());
        }
        // (over HTTP/2, a timeout is one of the pings that watch the connection)
        let cut = err.downcast_ref::<hyper::Error>().is_some_and(|h| h.is_incomplete_message() || h.is_closed() || h.is_timeout())
            || err.downcast_ref::<h2::Error>().is_some_and(|h| h.is_io() || h.is_go_away() || h.reason() == Some(h2::Reason::REFUSED_STREAM));
        let reset = err.downcast_ref::<io::Error>().is_some_and(|io| {
            matches!(io.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof)
        });
        if cut || reset {
            return UpstreamError::Lost(format!("the connection was lost before an answer came: {err}"));
        }
        cur = err.source();
    }
    match classify(e) {
        UpstreamError::Down(m) => UpstreamError::Lost(m),
        other => other,
    }
}

impl Upstream {
    pub fn new() -> anyhow::Result<Self> {
        let (verify, no_verify) = (super::tls::client_config(true)?, super::tls::client_config(false)?);
        Ok(Upstream {
            clients: Mutex::default(),
            slow: Default::default(),
            // (what is open is let go a little before the pool stops using it)
            early: Arc::new(dial::Early::new(POOL_IDLE - Duration::from_secs(5))),
            verify_h2: only_h2(&verify),
            no_verify_h2: only_h2(&no_verify),
            verify_any: h2_or_h1(&verify),
            no_verify_any: h2_or_h1(&no_verify),
            verify,
            no_verify,
            fleet: None,
            pinned: Default::default(),
            unpinned: Default::default(),
            showed: Default::default(),
            meter: Default::default(),
            relays: Arc::new(tokio::sync::Semaphore::new(RELAYS_OVER_H2)),
        })
    }

    /// Count what crosses the connections with other nodes of the fleet
    /// (those `other_node` says are) toward `limits`, from now on: those
    /// made before too, as the clients are kept.
    pub fn meter_fleet(&self, other_node: FleetCheck, limits: Arc<crate::limits::Limits>) {
        let _ = self.meter.set(FleetMeter { other_node, limits });
    }

    #[cfg(test)]
    pub fn unpinned_nodes(&self) -> usize {
        self.unpinned.lock().unwrap().len()
    }

    /// Relay to the other nodes of the fleet whose edge secret is `edge`
    /// over TLS pinned to its relay identity ([`Tls::Pinned`]).
    pub fn pin_relays(&self, edge: &str) -> anyhow::Result<()> {
        self.pin_relays_to(&[edge])
    }

    /// The same, for any of these edge secrets.
    pub fn pin_relays_to(&self, edges: &[&str]) -> anyhow::Result<()> {
        let cfg = super::tls::relay_client_config(edges)?;
        *self.pinned.write().unwrap() = Some(cfg);
        self.clients.lock().unwrap().retain(|key, _| !matches!(key.0, Tls::Pinned | Tls::PinnedFirst));
        Ok(())
    }


    /// The same, refusing what `in_fleet` says is an address of the fleet
    /// for the targets that set `block_fleet`.
    pub fn refusing_fleet(self, in_fleet: FleetCheck) -> Self {
        Upstream { fleet: Some(in_fleet), ..self }
    }

    /// Have a connection to the origin `t` made now, for a request that is
    /// likely to come within moments, unless one is open already (see
    /// crate::edge::dial). HTTP/1.1 only: other nodes and gRPC origins have
    /// connections that stay.
    pub fn connect_early(&self, t: &Target) {
        if t.h2 || t.h2_offer {
            return;
        }
        let Ok(connector) = self.connector(t, false) else { return };
        let at = (connector.way.clone(), t.host.clone(), t.port);
        let dialed = at.clone();
        let (host, port) = (t.host.clone(), t.port);
        self.early.make(at, move |(_, h, p)| *h == host && *p == port, async move { connector.dial(&dialed).await });
    }

    /// A connection to `t` for something other than HTTP (a Worker's
    /// `connect()`): of its own, not one of the pool's.
    pub async fn open(&self, t: &Target) -> io::Result<Stream> {
        let mut connector = self.connector(t, false).map_err(|e| io::Error::other(format!("{e:?}")))?;
        if let (Tls::Verify, Some((_, name))) = (t.tls, connector.tls.take()) {
            connector.tls = Some((TlsConnector::from(no_http()?), name));
        }
        connector.dial(&(connector.way.clone(), t.host.clone(), t.port)).await
    }

    /// TLS from here on, on a connection [`Upstream::open`] made without.
    pub async fn shake_hands(&self, stream: Stream, host: &str) -> io::Result<Stream> {
        let Stream::Plain(tcp, open) = stream else { return Err(io::Error::other("the connection speaks TLS already")) };
        let name = ServerName::try_from(host.to_string()).map_err(|_| io::Error::other(format!("invalid server name '{host}'")))?;
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, TlsConnector::from(no_http()?).connect(name, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;
        Ok(Stream::Tls(Box::new(tls), open))
    }

    fn way(t: &Target, offer: bool) -> Way {
        let h2_to = (t.h2 || offer).then(|| (t.host.clone(), t.port));
        (t.tls, if t.tls == Tls::Off { String::new() } else { t.sni.clone() }, h2_to, t.block_private_ips, t.block_fleet, offer, t.twin)
    }

    /// What connects to `t`; `offer`: with HTTP/2 on offer (see [`offers_h2`]).
    fn connector(&self, t: &Target, offer: bool) -> Result<Connector, UpstreamError> {
        let tls = match t.tls {
            Tls::Off => None,
            Tls::Pinned | Tls::PinnedFirst => {
                let cfg = self.pinned.read().unwrap().clone().ok_or_else(|| UpstreamError::Tls("this node knows no relay identity of the fleet".into()))?;
                let cfg = if t.h2 || offer { super::tls::relay_h2_client_config(&cfg) } else { cfg };
                let name = ServerName::try_from(t.sni.clone()).map_err(|_| UpstreamError::Tls(format!("invalid server name '{}'", t.sni)))?;
                Some((TlsConnector::from(cfg), name))
            }
            mode => {
                let cfg = match (mode == Tls::Verify, t.h2, offer) {
                    (true, true, _) => &self.verify_h2,
                    (false, true, _) => &self.no_verify_h2,
                    (true, false, true) => &self.verify_any,
                    (false, false, true) => &self.no_verify_any,
                    (true, false, false) => &self.verify,
                    (false, false, false) => &self.no_verify,
                };
                let name = ServerName::try_from(t.sni.clone())
                    .map_err(|_| UpstreamError::Tls(format!("invalid server name '{}'", t.sni)))?;
                Some((TlsConnector::from(cfg.clone()), name))
            }
        };
        let fallback = (t.tls == Tls::PinnedFirst).then(|| Fallback { connector: TlsConnector::from(self.no_verify.clone()), unpinned: self.unpinned.clone(), pinned: self.showed.clone() });
        let way = Self::way(t, offer);
        Ok(Connector {
            tls,
            h2_to: way.2.clone(),
            need_h2: t.h2,
            block_private_ips: t.block_private_ips,
            fleet: self.fleet.clone().filter(|_| t.block_fleet),
            fallback,
            meter: self.meter.clone(),
            way,
            twin: t.twin,
            slow: self.slow.clone(),
            early: self.early.clone(),
        })
    }

    /// The pool for `t`; `offer`: with HTTP/2 on offer (see [`offers_h2`]).
    fn client(&self, t: &Target, offer: bool) -> Result<HttpClient, UpstreamError> {
        let key = Self::way(t, offer);
        let mut clients = self.clients.lock().unwrap();
        if let Some((c, used)) = clients.get_mut(&key) {
            *used = std::time::Instant::now();
            return Ok(c.clone());
        }
        let connector = self.connector(t, offer)?;
        let mut builder = Client::builder(TokioExecutor::new());
        builder.pool_idle_timeout(POOL_IDLE).pool_max_idle_per_host(64);
        if t.h2 {
            // Calls may stay open for long: pings tell a dead connection from a quiet one.
            builder
                .http2_only(true)
                .timer(TokioTimer::new())
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Duration::from_secs(30))
                .http2_keep_alive_timeout(Duration::from_secs(20));
        } else if offer && is_relay(t) {
            // (fixed windows: ones that adapt start small, and grow a round trip at a time)
            builder
                .timer(TokioTimer::new())
                // (without a timer of the pool's own, only a new request would see that one is over)
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(RELAY_IDLE)
                .http2_initial_stream_window_size(RELAY_STREAM_WINDOW)
                .http2_initial_connection_window_size(RELAY_CONNECTION_WINDOW)
                .http2_max_header_list_size(RELAY_HEADERS)
                // Visitors who leave in the middle: what is still on its way for them is no fault of
                // the node there. (By default the 1025th such piece in a connection's life ends it,
                // and everybody's transfers with it.)
                .http2_max_concurrent_reset_streams(10_000)
                .http2_max_local_error_reset_streams(None)
                .http2_keep_alive_interval(Duration::from_secs(15))
                .http2_keep_alive_timeout(Duration::from_secs(10))
                .http2_keep_alive_while_idle(true);
        } else if offer {
            // one HTTP/2 connection carries every call to the peer: a path that goes silent
            // must not hold them all, so pings find it out and the connection is let go
            builder
                .timer(TokioTimer::new())
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Duration::from_secs(15))
                .http2_keep_alive_timeout(Duration::from_secs(10))
                .http2_keep_alive_while_idle(true);
        }
        let client = builder.build(connector);
        if clients.len() >= MAX_CLIENTS {
            // unbounded SNI variety: the pools not used lately go (their idle
            // connections are closed by now), then the least recently used
            clients.retain(|_, (_, used)| used.elapsed() < POOL_IDLE);
            if clients.len() >= MAX_CLIENTS {
                let mut by_use: Vec<_> = clients.iter().map(|(k, (_, used))| (*used, k.clone())).collect();
                by_use.sort_unstable_by_key(|(used, _)| *used);
                for (_, k) in by_use.into_iter().take(MAX_CLIENTS / 4) {
                    clients.remove(&k);
                }
            }
        }
        clients.insert(key, (client.clone(), std::time::Instant::now()));
        Ok(client)
    }

    /// Send `req` (its URI must be origin-form, e.g. `/a?b`) to `target`.
    pub async fn send(&self, target: &Target, req: Request<Body>) -> Result<Response<Incoming>, UpstreamError> {
        let offer = offers_h2(target, req.headers());
        if !(offer && is_relay(target)) {
            return self.deliver(target, offer, req).await;
        }
        let slot = self.relays.clone().try_acquire_owned().ok().map(|permit| RelaySlot(Arc::new(permit)));
        let mut resp = self.deliver(target, slot.is_some(), req).await?;
        if let Some(slot) = slot {
            resp.extensions_mut().insert(slot);
        }
        Ok(resp)
    }

    /// [`Upstream::send`], with HTTP/2 on `offer` or not.
    async fn deliver(&self, target: &Target, offer: bool, mut req: Request<Body>) -> Result<Response<Incoming>, UpstreamError> {
        let client = self.client(target, offer)?;
        self.early.used(&(Self::way(target, offer), target.host.clone(), target.port));
        let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let uri = if offer || target.h2 {
            // the URI names the server as it knows itself: it becomes `:authority` over
            // HTTP/2, and the `Host` header over HTTP/1.1 (set from it by the client)
            let scheme = if target.tls == Tls::Off { "http" } else { "https" };
            format!("{scheme}://{}{path}", target.host_header).parse().map_err(|e| UpstreamError::Other(format!("bad origin name: {e}")))?
        } else {
            let host = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() };
            format!("http://{host}:{}{path}", target.port).parse().map_err(|e| UpstreamError::Other(format!("bad origin address: {e}")))?
        };
        *req.uri_mut() = uri;
        *req.version_mut() = if target.h2 { hyper::Version::HTTP_2 } else { hyper::Version::HTTP_11 };
        if offer || target.h2 {
            req.headers_mut().remove(hyper::header::HOST);
        } else {
            let host_value = hyper::header::HeaderValue::from_str(&target.host_header)
                .map_err(|_| UpstreamError::Other("invalid host header".into()))?;
            req.headers_mut().insert(hyper::header::HOST, host_value);
        }
        for (name, value) in &target.relay {
            if let Ok(value) = hyper::header::HeaderValue::from_str(value) {
                req.headers_mut().insert(*name, value);
            }
        }
        state_length(&mut req);
        // No limit on the wait for the answer of a gRPC origin: a stream may be silent
        // for as long as both ends like (the pings watch over the connection). Nor for
        // the fleet's own calls, which have limits of their own.
        if target.h2 || (offer && !is_relay(target)) {
            return client.request(req).await.map_err(|e| failed(&e));
        }
        // The answer has RESPONSE_TIMEOUT from when the request is sent, its
        // body included: a large upload takes what it takes, as long as it moves.
        let wait = req.extensions().get::<ResponseWait>().map_or(RESPONSE_TIMEOUT, |w| w.0);
        if hyper::body::Body::is_end_stream(req.body()) {
            return match tokio::time::timeout(wait, client.request(req)).await {
                Err(_) => Err(UpstreamError::Timeout),
                Ok(Err(e)) => Err(failed(&e)),
                Ok(Ok(resp)) => Ok(resp),
            };
        }
        let clock = Arc::new(SendClock { start: tokio::time::Instant::now(), last_ms: AtomicU64::new(0), on_visitor: AtomicBool::new(false) });
        let req = req.map(|inner| http_body_util::BodyExt::boxed(Sending { inner, clock: clock.clone() }));
        let answer = client.request(req);
        tokio::pin!(answer);
        let mut deadline = clock.start + wait;
        loop {
            match tokio::time::timeout_at(deadline, &mut answer).await {
                Ok(Err(e)) => return Err(failed(&e)),
                Ok(Ok(resp)) => return Ok(resp),
                Err(_) => {
                    let next = clock.start + Duration::from_millis(clock.last_ms.load(Ordering::Relaxed)) + wait;
                    if next > tokio::time::Instant::now() {
                        deadline = next;
                        continue;
                    }
                    // nothing for a while from the visitor: not the origin's fault
                    if clock.on_visitor.load(Ordering::Relaxed) {
                        return Err(UpstreamError::Other("the request body stopped arriving from the visitor".into()));
                    }
                    return Err(UpstreamError::Timeout);
                }
            }
        }
    }
}

/// Make a `Content-Length` say how long the body sent with it is. The
/// headers are often a visitor's while the body is not (a stale copy fetched
/// anew, missing chunks, a WebSocket's opening request), and the client sends
/// the length it is given even with no body behind it: an origin that answers
/// at once then takes the next request on that connection, somebody else's,
/// for the body it was promised.
fn state_length(req: &mut Request<Body>) {
    use hyper::body::Body as _;
    if !req.headers().contains_key(hyper::header::CONTENT_LENGTH) {
        return;
    }
    let long = if req.body().is_end_stream() { Some(0) } else { req.body().size_hint().exact() };
    let may_have_body = matches!(*req.method(), hyper::Method::POST | hyper::Method::PUT | hyper::Method::PATCH);
    match long {
        Some(0) if !may_have_body => {
            req.headers_mut().remove(hyper::header::CONTENT_LENGTH);
        }
        Some(n) => {
            req.headers_mut().insert(hyper::header::CONTENT_LENGTH, n.into());
        }
        // (not known before it ends: a body shorter or longer than it says closes the connection)
        None => {}
    }
}

/// When the body of a request to an origin last moved (see [`Sending`]).
struct SendClock {
    start: tokio::time::Instant,
    /// Milliseconds after `start` of the last piece taken (or of its end).
    last_ms: AtomicU64,
    /// The body is waiting for the visitor's next piece.
    on_visitor: AtomicBool,
}

/// A request body that says when it last moved, so that the wait for the
/// answer is counted from when the body was sent, not from its start.
struct Sending {
    inner: Body,
    clock: Arc<SendClock>,
}

impl hyper::body::Body for Sending {
    type Data = bytes::Bytes;
    type Error = super::BoxError;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, super::BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        let clock = &self.clock;
        let pending = polled.is_pending();
        clock.on_visitor.store(pending, Ordering::Relaxed);
        if !pending {
            clock.last_ms.store(clock.start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
        polled
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A length stated for a body that is not sent would have the origin take
    /// the next request on the connection for it.
    #[test]
    fn a_stated_length_is_the_bodys_own() {
        let ask = |method: &str, stated: Option<&str>, body: &'static str| {
            let mut b = Request::builder().method(method).uri("/");
            if let Some(n) = stated {
                b = b.header("content-length", n);
            }
            let mut req = b.body(super::super::full(bytes::Bytes::from_static(body.as_bytes()))).unwrap();
            state_length(&mut req);
            let said: Vec<String> = req.headers().get_all("content-length").iter().map(|v| v.to_str().unwrap().to_string()).collect();
            said.join(",")
        };
        for method in ["GET", "HEAD", "DELETE", "OPTIONS"] {
            assert_eq!(ask(method, Some("57"), ""), "", "{method}");
        }
        assert_eq!(ask("POST", Some("57"), ""), "0");
        assert_eq!(ask("POST", Some("57"), "abc"), "3");
        assert_eq!(ask("GET", Some("3"), "abc"), "3");
        assert_eq!(ask("POST", None, "abc"), "", "nothing stated: the client says it");
    }

    #[test]
    fn metadata_addresses_of_every_big_cloud_are_refused() {
        // AWS, GCP, Azure, Oracle, Tencent (link-local), AWS over IPv6, and
        // Alibaba Cloud's, which is not link-local but in the CGNAT range
        for a in ["169.254.169.254", "169.254.0.23", "fd00:ec2::254", "100.100.100.200", "::ffff:100.100.100.200"] {
            assert!(is_blocked_metadata_ip(ip(a)), "{a}");
            assert!(is_private_or_reserved_ip(ip(a)), "{a}");
        }
        for a in ["100.100.100.201", "192.0.2.10", "2001:db8::1"] {
            assert!(!is_blocked_metadata_ip(ip(a)), "{a}");
        }
    }

    #[test]
    fn addresses_that_reach_no_public_host_are_private_or_reserved() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            // "this network": Linux connects 0.x.y.z to the host itself
            "0.1.2.3",
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.255.250",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            // IPv4 inside IPv6: mapped, NAT64 and 6to4 of private addresses
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "2002:c0a8:101::1",
            "2002:7f00:1::",
        ] {
            assert!(is_private_or_reserved_ip(ip(a)), "{a} must be refused");
        }
        for a in ["1.1.1.1", "100.128.0.1", "198.20.0.1", "223.255.255.1", "2606:4700::1111", "64:ff9b::101:101", "2002:101:101::1", "192.0.2.10", "2001:db8::1"] {
            assert!(!is_private_or_reserved_ip(ip(a)), "{a} is a public address");
        }
    }

    #[tokio::test]
    async fn what_goes_to_another_node_and_comes_back_is_counted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n").await;
                let _ = s.write_all(&[b'x'; 1000]).await;
            }
        });
        let ask = || Request::post("/client/v4/replication/sync").body(super::super::full(vec![b'y'; 2000])).unwrap();
        let (target, _) = Target::from_proxy_url(&format!("http://127.0.0.1:{port}"), false).unwrap();
        let limits = Arc::new(crate::limits::Limits::default());
        // not a node: nothing counted
        let up = Upstream::new().unwrap();
        up.meter_fleet(Arc::new(|_| false), limits.clone());
        let resp = up.send(&target, ask()).await.unwrap();
        http_body_util::BodyExt::collect(resp.into_body()).await.unwrap();
        assert_eq!(limits.usage().fleet_sent_bytes, 0);
        // another node: the request it was sent, and the answer as received
        let up = Upstream::new().unwrap();
        up.meter_fleet(Arc::new(|a: IpAddr| a == ip("127.0.0.1")), limits.clone());
        let resp = up.send(&target, ask()).await.unwrap();
        http_body_util::BodyExt::collect(resp.into_body()).await.unwrap();
        let usage = limits.usage();
        assert!(usage.fleet_sent_bytes > 2000 && usage.fleet_received_bytes > 1000, "{usage:?}");
        assert_eq!(usage.used_bytes, usage.fleet_sent_bytes + usage.fleet_received_bytes, "{usage:?}");
    }

    #[tokio::test]
    async fn a_target_that_may_not_be_in_the_fleet_is_refused_after_dns() {
        // an origin on the loopback, which the check takes for the fleet's here
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
            }
        });
        let up = Upstream::new().unwrap().refusing_fleet(Arc::new(|a: IpAddr| a == ip("127.0.0.1")));
        let (mut target, _) = Target::from_proxy_url(&format!("http://localhost:{port}"), false).unwrap();
        let ask = || Request::get("/").body(super::super::full("")).unwrap();
        assert_eq!(up.send(&target, ask()).await.unwrap().status(), 204);
        // a name, looked up when connecting
        target.block_fleet = true;
        let e = up.send(&target, ask()).await.unwrap_err();
        assert!(matches!(&e, UpstreamError::Other(m) if m.contains("node of the fleet")), "{e:?}");
    }
}
