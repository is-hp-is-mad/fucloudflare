//! The tunnel client: `fucf tunnel run --token <TOKEN>`.
//!
//! It keeps up to [`Options::connections`] connections to edge nodes, each
//! one TLS 1.3 to port 443 under the token's host name, opened with a
//! request shaped like a WebSocket upgrade. Over each, the edge asks with
//! HTTP/2 and this side answers: by the ingress rules the edge sends down
//! the connection, else by `--url`. It opens nothing of a node's own (no
//! store, no DNS, no listeners).

use super::{route, validate_ingress, IngressRule, Service, Token, CLIENT_HEADER, CONNECT_PATH, CONTROL_HEADER, EDGES_HEADER};
use crate::edge::upstream::{Target, Tls, Upstream};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::edge::Body;

/// At most this many connections (`--edge-connections`).
pub const MAX_CONNECTIONS: usize = 8;
/// The first wait before connecting again, doubled up to [`MAX_BACKOFF`].
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A connection that lasted this long starts the waits over.
const STABLE: Duration = Duration::from_secs(60);
/// HTTP/2 pings, and how long an answer to one may take.
const PING_EVERY: Duration = Duration::from_secs(20);
const PING_TIMEOUT: Duration = Duration::from_secs(20);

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
}

/// What the connections share.
struct Shared {
    opts: Options,
    /// The fallback service of `--url`, parsed.
    url: Option<Service>,
    /// The rules the edge sent last.
    ingress: RwLock<Vec<IngressRule>>,
    /// Addresses the edge named, newest list last.
    discovered: Mutex<Vec<SocketAddr>>,
    /// Addresses a connection is open (or opening) to.
    busy: Mutex<HashSet<SocketAddr>>,
    upstream: Upstream,
    tls: Arc<rustls::ClientConfig>,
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
    let shared = Arc::new(Shared {
        opts,
        url,
        ingress: RwLock::new(Vec::new()),
        discovered: Mutex::new(Vec::new()),
        busy: Mutex::new(HashSet::new()),
        upstream: Upstream::new()?,
        tls,
    });
    let mut slots = Vec::new();
    for slot in 0..connections {
        slots.push(tokio::spawn(keep_up(shared.clone(), slot)));
    }
    for s in slots {
        let _ = s.await;
    }
    Ok(())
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

/// One connection slot: connect, serve until it ends, wait, again.
async fn keep_up(shared: Arc<Shared>, slot: usize) {
    let mut backoff = MIN_BACKOFF;
    loop {
        let Some(addr) = next_addr(&shared, slot).await else {
            // nothing free to connect to (yet): the first connection names other nodes
            tokio::time::sleep(jittered(Duration::from_secs(5))).await;
            continue;
        };
        let started = Instant::now();
        let outcome = connect_and_serve(&shared, addr).await;
        shared.busy.lock().unwrap().remove(&addr);
        match outcome {
            Ok(()) => tracing::info!(edge = %addr, "tunnel connection closed"),
            Err(e) => tracing::warn!(edge = %addr, "tunnel connection failed: {e:#}"),
        }
        if started.elapsed() >= STABLE {
            backoff = MIN_BACKOFF;
        }
        tokio::time::sleep(jittered(backoff)).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// An address no other slot uses: the `--edge` ones, else (slot 0) the
/// token's host name and the nodes the edge named.
async fn next_addr(shared: &Shared, slot: usize) -> Option<SocketAddr> {
    let opts = &shared.opts;
    let mut candidates: Vec<SocketAddr> = opts.edges.iter().filter_map(|e| parse_addr(e, opts.port)).collect();
    if candidates.is_empty() {
        let discovered = shared.discovered.lock().unwrap().clone();
        if slot == 0 || discovered.is_empty() {
            if let Ok(Ok(found)) = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((opts.token.host.as_str(), opts.port))).await {
                candidates.extend(found);
            }
        }
        candidates.extend(discovered);
    }
    let mut busy = shared.busy.lock().unwrap();
    // spread the slots over the candidates
    let n = candidates.len();
    let pick = (0..n).map(|i| candidates[(slot + i) % n]).find(|a| !busy.contains(a))?;
    busy.insert(pick);
    Some(pick)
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

/// Dial `addr`, open the tunnel, answer the edge's requests until the connection ends.
async fn connect_and_serve(shared: &Arc<Shared>, addr: SocketAddr) -> anyhow::Result<()> {
    let opts = &shared.opts;
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(addr)).await.map_err(|_| anyhow::anyhow!("connect timed out"))??;
    let _ = tcp.set_nodelay(true);
    let name = rustls::pki_types::ServerName::try_from(opts.token.host.clone())?;
    let tls = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(shared.tls.clone()).connect(name, tcp))
        .await
        .map_err(|_| anyhow::anyhow!("TLS handshake timed out"))??;
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(tls)).await?;
    let driver = tokio::spawn(conn.with_upgrades());
    let key = websocket_key();
    let host = if opts.port == 443 { opts.token.host.clone() } else { format!("{}:{}", opts.token.host, opts.port) };
    let req = Request::builder()
        .method(Method::GET)
        .uri(CONNECT_PATH)
        .header(header::HOST, host)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &key)
        .header(header::AUTHORIZATION, format!("Bearer {}", opts.token.encode()))
        .header(CLIENT_HEADER, concat!("fucf/", env!("CARGO_PKG_VERSION")))
        .body(Full::new(Bytes::new()))?;
    let resp = tokio::time::timeout(Duration::from_secs(15), sender.send_request(req)).await.map_err(|_| anyhow::anyhow!("the edge did not answer"))??;
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        driver.abort();
        anyhow::bail!("the edge refused the tunnel ({}): a wrong or rotated token, or the node holds enough connections of it", resp.status());
    }
    let accepted = resp.headers().get("sec-websocket-accept").and_then(|v| v.to_str().ok()) == Some(websocket_accept(&key).as_str());
    if !accepted {
        driver.abort();
        anyhow::bail!("the edge's answer is not one to this connect request");
    }
    let named: Vec<SocketAddr> = resp
        .headers()
        .get(EDGES_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').filter_map(|a| parse_addr(a, opts.port)).take(64).collect())
        .unwrap_or_default();
    if !named.is_empty() {
        *shared.discovered.lock().unwrap() = named;
    }
    let io = hyper::upgrade::on(resp).await?;
    tracing::info!(edge = %addr, "tunnel connected");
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
    let served = builder.serve_connection(io, service).await;
    driver.abort();
    served.map_err(Into::into)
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
    if req.headers().get(CONTROL_HEADER).is_some_and(|v| v == "config") {
        let body = match http_body_util::Limited::new(req.into_body(), 1 << 20).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return text(StatusCode::BAD_REQUEST, "unreadable configuration"),
        };
        #[derive(serde::Deserialize)]
        struct Config {
            ingress: Vec<IngressRule>,
        }
        return match serde_json::from_slice::<Config>(&body).map_err(|e| e.to_string()).and_then(|c| validate_ingress(c.ingress)) {
            Ok(rules) => {
                tracing::info!(rules = rules.len(), "tunnel configuration received");
                *shared.ingress.write().unwrap() = rules;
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
        port,
        tls: match (https, o.no_tls_verify) {
            (false, _) => Tls::Off,
            (true, true) => Tls::NoVerify,
            (true, false) => Tls::Verify,
        },
        sni: o.origin_server_name.clone().unwrap_or(svc_host),
        host_header: o.http_host_header.clone().unwrap_or_else(|| host.clone()),
        h2: false,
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
