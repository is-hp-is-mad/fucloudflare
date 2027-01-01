//! Tunnels end to end: a local service, the tunnel client run in-process
//! against a real edge listener, and visitors asking the edge.

use super::*;
use crate::store::RecordOrigin;
use crate::tunnel::{client, Token};

/// A service on the "private network": says what it was asked, echoes what is posted.
async fn service(hits: Arc<AtomicUsize>) -> u16 {
    let app = axum::Router::new().fallback(move |req: AxRequest| {
        let hits = hits.clone();
        async move {
            use axum::response::IntoResponse;
            hits.fetch_add(1, Ordering::SeqCst);
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
            let relayed = req.headers().keys().any(|k| k.as_str().starts_with("fucf-tunnel"));
            if req.method() == axum::http::Method::POST {
                let body = axum::body::Body::from_stream(req.into_body().into_data_stream());
                return ([("x-svc", "echo")], body).into_response();
            }
            format!("svc {} {} host={host} protocol-headers={relayed}", req.method(), req.uri()).into_response()
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

/// An origin that answers every request with 503, counting them.
async fn broken_origin(hits: Arc<AtomicUsize>) -> u16 {
    let app = axum::Router::new().fallback(move || {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (axum::http::StatusCode::SERVICE_UNAVAILABLE, "origin broken")
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

/// The test zone's request log.
fn logged(env: &Env) -> Vec<Arc<reqlog::Entry>> {
    let filter = reqlog::Filter { zone_id: env.zone.clone(), ..Default::default() };
    env.edge.reqlog.query(None, 1000, &filter).entries.into_iter().map(|(_, e)| e).collect()
}

/// A port nothing listens on.
async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

const FLEET_TOKEN: &str = "test-only-fleet-token";

/// A tunnel of the administrators whose ingress sends `*.example.com` to `svc`; its token.
async fn tunnel(env: &Env, svc: u16) -> (String, String) {
    let (secret, digest) = crate::tunnel::new_secret();
    let t = env
        .store
        .save_tunnel_async(
            None,
            None,
            json!({
                "name": "home",
                "connect_host": "example.com",
                "ingress": [
                    { "hostname": "only.example.com", "path": "/nowhere", "service": "http_status:418" },
                    { "hostname": "*.example.com", "service": format!("http://127.0.0.1:{svc}") },
                ],
            }),
            Some(digest),
        )
        .await
        .unwrap();
    let token = Token { tunnel: t.id.clone(), secret, host: "example.com".into() }.encode();
    (t.id, token)
}

/// A proxied record of the test zone that reaches its origin through `tunnel`.
fn route(env: &Env, name: &str, tunnel: &str, mode: &str, statuses: Vec<u16>) {
    let mut r = rec(name, "A", "127.0.0.1");
    r.proxied = true;
    r.origin = Some(RecordOrigin { tunnel: Some(tunnel.into()), tunnel_mode: Some(mode.into()), tunnel_fallback_status: statuses, ..Default::default() });
    env.store.create_record(&env.zone, r).unwrap();
}

/// The test client's TLS: the edge's test certificate is self-signed.
fn client_tls() -> Arc<rustls::ClientConfig> {
    let mut c = (*tls::client_config(false).unwrap()).clone();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

/// Run the tunnel client against the edge at `port`, `n` connections.
fn start_client(token: &str, port: u16, n: usize) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    let mut opts = client::Options::new(Token::decode(token).unwrap());
    opts.edges = vec![format!("127.0.0.1:{port}")];
    opts.connections = n;
    opts.port = port;
    opts.tls = Some(client_tls());
    tokio::spawn(client::run(opts))
}

/// Wait until `edge` holds `n` connections of `tunnel`.
async fn connected(edge: &Edge, tunnel: &str, n: usize) {
    for _ in 0..200 {
        if edge.tunnels.local(tunnel).len() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{} connections of the tunnel, not {n}", edge.tunnels.local(tunnel).len());
}

/// A request over HTTP/1.1 with hyper, the body whole.
async fn ask(port: u16, method: &str, host: &str, path: &str, body: Vec<u8>) -> (u16, HeaderMap, Bytes) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, http_body_util::Full<Bytes>>(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let req = Request::builder().method(method).uri(path).header("host", host).body(http_body_util::Full::new(Bytes::from(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    (parts.status.as_u16(), parts.headers, body.collect().await.unwrap().to_bytes())
}

/// A connect request over TLS as a tunnel client (or a probe) sends it: status and body.
async fn connect_raw(port: u16, path: &str, bearer: Option<&str>) -> Reply {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls()).connect(rustls::pki_types::ServerName::try_from("example.com").unwrap(), tcp).await.unwrap();
    let auth = bearer.map(|b| format!("Authorization: Bearer {b}\r\n")).unwrap_or_default();
    let raw = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{auth}\r\n");
    let mut tls = tls;
    tls.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16384];
    // a 404 page ends with the connection open: read what comes within a moment
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(500), tls.read(&mut chunk)).await {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Reply { status, head: head.to_string(), body: body.to_string() }
}

/// What tells two answers apart beyond the request's own ray id and date.
fn shape(r: &Reply) -> (u16, Vec<String>, String) {
    let ray = r.header("fucf-ray").unwrap_or("-").to_string();
    let mut names: Vec<String> = r.head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(k, _)| k.to_ascii_lowercase()).filter(|k| k != "date").collect();
    names.sort();
    // the footer's time, to the microsecond
    let body = r.body.replace(&ray, "RAY");
    let body = match body.find("<span>20") {
        Some(i) => format!("{}{}", &body[..i], body[i..].split_once("</span>").map(|(_, rest)| rest).unwrap_or("")),
        None => body,
    };
    (r.status, names, body)
}

#[tokio::test]
async fn a_tunnel_reaches_the_local_service_and_streams_both_ways() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    route(&env, "only", &id, "only", vec![]);
    let _client = start_client(&token, env.tls_port, 1);
    connected(&env.edge, &id, 1).await;

    let r = get(&env, "only.example.com", "/hello?a=1").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("svc GET /hello?a=1 host=only.example.com protocol-headers=false"), "{}", r.body);
    // the record's own address is only a placeholder: never asked
    assert_eq!(env.hits.load(Ordering::SeqCst), 0);
    // the client's own answer from an ingress rule
    assert_eq!(get(&env, "only.example.com", "/nowhere/x").await.status, 418);
    // a large body up and the same down, as they come
    let big: Vec<u8> = (0..3 << 20).map(|i| b'a' + (i % 23) as u8).collect();
    let (status, headers, body) = ask(env.port, "POST", "only.example.com", "/upload", big.clone()).await;
    assert_eq!((status, headers.get("x-svc").map(|v| v.to_str().unwrap())), (200, Some("echo")));
    assert!(body == big, "{} bytes back of {}", body.len(), big.len());
    // the request log tells it came through the tunnel
    assert!(logged(&env).iter().any(|e| e.host == "only.example.com" && e.via == "tunnel"));
    assert!(env.edge.tunnels.counts(&id).0 >= 3);

    // the edge sends changed ingress rules down the connection
    env.store.save_tunnel_async(Some(&id), None, json!({ "ingress": [{ "service": "http_status:503" }] }), None).await.unwrap();
    let mut changed = false;
    for _ in 0..100 {
        if get(&env, "only.example.com", "/hello").await.status == 503 {
            changed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(changed, "the new rules reached the client");
}

#[tokio::test]
async fn a_websocket_goes_through_the_tunnel() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    // a raw service that takes the upgrade and echoes
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).await.unwrap();
                    seen.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&seen).to_ascii_lowercase();
                assert!(head.contains("upgrade: websocket") && head.contains("sec-websocket-key: dghlihnhbxbszsbub25jzq=="), "{head}");
                s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    s.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });
    let (id, token) = tunnel(&env, ws_port).await;
    route(&env, "ws", &id, "only", vec![]);
    // a fallback record whose origin has nothing listening: its first WebSocket
    // (no page before it tripped the breaker) goes through the tunnel too
    route(&env, "wsfb", &id, "fallback", vec![]);
    let rule = json!({ "expression": "http.host eq \"wsfb.example.com\"", "origin_port": closed_port().await, "priority": 1 });
    env.store.save_item::<OriginRule>(&env.zone, None, rule, true).unwrap();
    let _client = start_client(&token, env.tls_port, 1);
    connected(&env.edge, &id, 1).await;

    for host in ["ws.example.com", "wsfb.example.com"] {
        echoes(env.port, host).await;
    }
    // (its origin has nothing listening: the echo came through the tunnel)
    assert!(env.edge.tunnels.tripped(&format!("{}|wsfb.example.com", env.zone)));
    // and one whose origin takes the handshake and hangs up
    let quits = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quits_port = quits.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = quits.accept().await {
            let _ = s.read(&mut [0u8; 4096]).await;
        }
    });
    route(&env, "wsquit", &id, "fallback", vec![]);
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "http.host eq \"wsquit.example.com\"", "origin_port": quits_port, "priority": 1 }), true).unwrap();
    echoes(env.port, "wsquit.example.com").await;
}

/// Open a WebSocket to `host` at the edge's `port` and see it echo.
async fn echoes(port: u16, host: &str) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(format!("GET /chat HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "closed before the upgrade");
        head.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    assert!(head.starts_with("HTTP/1.1 101") && head.to_ascii_lowercase().contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="), "{head}");
    for msg in [&b"ping"[..], b"second message"] {
        s.write_all(msg).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], msg);
    }
}

#[tokio::test]
async fn probes_learn_nothing_and_a_rotated_token_is_refused() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;

    let unknown = shape(&connect_raw(env.tls_port, "/cdn-cgi/tunnel/nothing", None).await);
    assert_eq!(unknown.0, 404);
    let forged = Token { secret: "not-the-secret".into(), ..Token::decode(&token).unwrap() }.encode();
    for bearer in [None, Some("garbage"), Some(forged.as_str())] {
        assert_eq!(shape(&connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", bearer).await), unknown, "{bearer:?}");
    }
    // the real token opens it
    let ok = connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some(&token)).await;
    assert_eq!(ok.status, 101, "{}", ok.head);
    assert_eq!(ok.header("sec-websocket-accept"), Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    // a client with it; then the token is rotated: the connection ends and the old token is refused
    let _client = start_client(&token, env.tls_port, 1);
    connected(&env.edge, &id, 1).await;
    let (_, digest) = crate::tunnel::new_secret();
    env.store.save_tunnel_async(Some(&id), None, json!({}), Some(digest.clone())).await.unwrap();
    env.edge.tunnels.close(&id, Some(&digest));
    connected(&env.edge, &id, 0).await;
    assert_eq!(shape(&connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some(&token)).await), unknown);

    // an address that keeps failing is refused whatever it sends, the real token included
    let (secret, digest) = crate::tunnel::new_secret();
    env.store.save_tunnel_async(Some(&id), None, json!({}), Some(digest)).await.unwrap();
    let fresh = Token { tunnel: id.clone(), secret, host: "example.com".into() }.encode();
    for _ in 0..20 {
        connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some("garbage")).await;
    }
    assert_eq!(shape(&connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some(&fresh)).await), unknown);
}

#[tokio::test]
async fn without_a_connection_the_visitor_is_told_the_tunnel_is_offline() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let (id, _) = tunnel(&env, closed_port().await).await;
    route(&env, "only", &id, "only", vec![]);
    let r = send(&env, "GET", "only.example.com", "/", "Accept: text/html\r\nAccept-Language: en\r\n", "").await;
    assert_eq!(r.status, 530, "{}", r.body);
    assert!(r.body.contains("The tunnel has no connection"), "{}", r.body);
    assert!(!r.body.contains(&id), "the tunnel's id is for the log only");
    let zh = send(&env, "GET", "only.example.com", "/", "Accept: text/html\r\nAccept-Language: zh-CN\r\n", "").await;
    assert!(zh.body.contains("隧道当前没有在线的连接"), "{}", zh.body);
}

#[tokio::test]
async fn a_visitor_who_gives_up_an_upload_does_not_send_the_site_through_its_tunnel() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let (id, _) = tunnel(&env, closed_port().await).await;
    route(&env, "fine", &id, "fallback", vec![]);
    for (length, sent) in [(4_000_000, 3_000_000), (4_000_000, 1_500_000), (500, 100)] {
        let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        s.write_all(format!("POST /up HTTP/1.1\r\nHost: fine.example.com\r\nContent-Length: {length}\r\n\r\n").as_bytes()).await.unwrap();
        // (the edge may stop reading when it gives the request up)
        let _ = tokio::time::timeout(Duration::from_secs(2), s.write_all(&vec![b'x'; sent])).await;
        drop(s);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!env.edge.tunnels.tripped(&format!("{}|fine.example.com", env.zone)), "{length} {sent}");
        assert_eq!(get(&env, "fine.example.com", "/x").await.status, 200);
    }
}

#[tokio::test]
async fn a_fallback_record_goes_through_the_tunnel_when_its_origin_fails() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    let rule = |host: &str, port: u16| json!({ "expression": format!("http.host eq \"{host}\""), "origin_port": port, "priority": 1 });
    // an origin with nothing listening
    route(&env, "down", &id, "fallback", vec![]);
    env.store.save_item::<OriginRule>(&env.zone, None, rule("down.example.com", closed_port().await), true).unwrap();
    // an origin that answers 503, with and without that status taken as a failure
    let broken = Arc::new(AtomicUsize::new(0));
    let broken_port = broken_origin(broken.clone()).await;
    route(&env, "sick", &id, "fallback", vec![]);
    route(&env, "sick-fb", &id, "fallback", vec![502, 503, 504]);
    env.store.save_item::<OriginRule>(&env.zone, None, rule("sick.example.com", broken_port), true).unwrap();
    env.store.save_item::<OriginRule>(&env.zone, None, rule("sick-fb.example.com", broken_port), true).unwrap();
    // a fallback record whose origin works never touches the tunnel
    route(&env, "fine", &id, "fallback", vec![]);
    let _client = start_client(&token, env.tls_port, 1);
    connected(&env.edge, &id, 1).await;

    let r = get(&env, "fine.example.com", "/x").await;
    assert!(r.status == 200 && r.body.contains("origin=main"), "{}", r.body);

    let r = get(&env, "down.example.com", "/x").await;
    assert!(r.status == 200 && r.body.contains("svc GET /x host=down.example.com"), "{}", r.body);
    let breaker = format!("{}|down.example.com", env.zone);
    assert!(env.edge.tunnels.tripped(&breaker));
    // a posted body, read first, goes too
    let (status, _, body) = ask(env.port, "POST", "down.example.com", "/form", b"a=1&b=2".to_vec()).await;
    assert_eq!((status, &body[..]), (200, &b"a=1&b=2"[..]));
    assert!(logged(&env).iter().any(|e| e.host == "down.example.com" && e.via == "tunnel_fallback"));
    // and the log tells the answers from the origin's address apart
    assert!(logged(&env).iter().any(|e| e.host == "fine.example.com" && e.via == "direct"));

    // a 5xx answer is an answer: the visitor gets it
    let r = get(&env, "sick.example.com", "/x").await;
    assert_eq!((r.status, r.body.as_str()), (503, "origin broken"));
    assert!(!env.edge.tunnels.tripped(&format!("{}|sick.example.com", env.zone)));
    // unless the record names it: then the tunnel, and for a while the origin is spared (the breaker)
    let before = broken.load(Ordering::SeqCst);
    let r = get(&env, "sick-fb.example.com", "/x").await;
    assert!(r.status == 200 && r.body.contains("host=sick-fb.example.com"), "{}", r.body);
    assert_eq!(broken.load(Ordering::SeqCst), before + 1);
    let r = get(&env, "sick-fb.example.com", "/y").await;
    assert!(r.status == 200 && r.body.contains("svc GET /y"), "{}", r.body);
    assert_eq!(broken.load(Ordering::SeqCst), before + 1, "the origin is not asked while the breaker holds");
    // its time over, the origin is tried again
    env.edge.tunnels.untrip(&format!("{}|sick-fb.example.com", env.zone));
    get(&env, "sick-fb.example.com", "/z").await;
    assert_eq!(broken.load(Ordering::SeqCst), before + 2);

    // a body too large to read first cannot be sent twice: the visitor gets the origin's error
    env.edge.tunnels.untrip(&breaker);
    let large = vec![b'x'; crate::edge::tunnel::FALLBACK_BODY + 10];
    let (status, _, _) = ask(env.port, "POST", "down.example.com", "/big", large).await;
    assert_eq!(status, 521);
}

#[tokio::test]
async fn at_most_four_connections_of_a_tunnel_per_node() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    let clients: Vec<_> = (0..4).map(|_| start_client(&token, env.tls_port, 1)).collect();
    connected(&env.edge, &id, crate::edge::tunnel::MAX_PER_NODE).await;
    let fifth = connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some(&token)).await;
    assert_eq!(fifth.status, 429, "{}", fifth.head);
    assert_eq!(env.edge.tunnels.local(&id).len(), crate::edge::tunnel::MAX_PER_NODE);
    drop(clients);
}

#[tokio::test]
async fn protocol_headers_from_visitors_are_dropped_and_relays_must_be_signed() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    let _client = start_client(&token, env.tls_port, 1);
    connected(&env.edge, &id, 1).await;
    let now = chrono::Utc::now().timestamp();
    let forged = format!("Fucf-Tunnel-Relay: {id}.{now}.{}\r\nFucf-Tunnel-Control: config\r\n", "00".repeat(32));
    // www has no tunnel: a forged relay header does not reach the tunnel's service, and the origin never sees it
    let r = send(&env, "GET", "www.example.com", "/echo-headers", &forged, "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.body.to_ascii_lowercase().contains("fucf-tunnel"), "{}", r.body);
    assert!(!r.body.contains("svc "), "{}", r.body);
    // nor does a presence message without the fleet's signature count
    let presence = send(&env, "POST", "www.example.com", "/cdn-cgi/tunnel/presence", "Fucf-Tunnel-Presence: 1.00\r\n", "{\"node\":\"x\",\"tunnels\":{}}").await;
    assert_eq!(presence.status, 404);
}

#[tokio::test]
async fn a_node_without_a_connection_relays_to_the_node_that_has_one() {
    // two nodes of one fleet (one store); the client is connected to `a` only
    let env = setup().await;
    let a = env.edge.clone();
    let b = Arc::new(Edge::new(env.store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::new()), vec![]).unwrap());
    let b_tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (b_tls_port, b_port) = (b_tls.local_addr().unwrap().port(), b_http.local_addr().unwrap().port());
    tokio::spawn(serve(b_tls, b.clone(), Some(tls::server_config(env.store.clone()).unwrap()), false));
    tokio::spawn(serve(b_http, b.clone(), None, false));
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&a, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
        tokio::spawn(edge.clone().announce_tunnels());
    }
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    route(&env, "only", &id, "only", vec![]);
    // nobody holds it yet
    assert_eq!(get_at(b_port, "only.example.com", "/").await.status, 530);
    let _client = start_client(&token, env.tls_port, 2);
    connected(&a, &id, 1).await;
    // b learns within moments that a holds it, and the client learns of b (whose address here is not its own)
    let mut known = false;
    for _ in 0..200 {
        if b.tunnels.connections(&id).iter().any(|c| c.node == "a") {
            known = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(known, "the presence of a reached b");
    assert!(b.tunnels.local(&id).is_empty());
    let r = get_at(b_port, "only.example.com", "/via-b?q=1").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("svc GET /via-b?q=1 host=only.example.com protocol-headers=false"), "{}", r.body);
    // posted bodies go along
    let (status, _, body) = ask(b_port, "POST", "only.example.com", "/up", b"relayed body".to_vec()).await;
    assert_eq!((status, &body[..]), (200, &b"relayed body"[..]));
    // a forged relay straight to a is not taken as one: the request goes on as a visitor's (and loops no further)
    let now = chrono::Utc::now().timestamp();
    let forged = send(&env, "GET", "www.example.com", "/echo-headers", &format!("Fucf-Tunnel-Relay: {id}.{now}.{}\r\n", "ab".repeat(32)), "").await;
    assert!(forged.status == 200 && forged.body.contains("origin=main") || forged.body.contains("host: www.example.com"), "{}", forged.body);

    // from an accelerate node only for a site it serves, and only down the tunnel that site's record names
    let node = |name: &str| env.store.snapshot().nodes.iter().find(|n| n.name == name).unwrap().id.clone();
    let b_is = |hosts: &[&str]| {
        env.store.save_node(Some(&node("a")), json!({ "ipv4": "127.0.0.3" })).unwrap();
        env.store.save_node(Some(&node("b")), json!({ "ipv4": "127.0.0.1", "role": "accelerate", "accel_hosts": hosts })).unwrap();
    };
    let sent = async |host: &str| {
        let now = chrono::Utc::now().timestamp().to_string();
        let signature = crate::edge::tunnel::sign(&b.tunnels.key2().unwrap(), &["relay2", &id, &now, "GET", host, "/echo-headers"]);
        send(&env, "GET", host, "/echo-headers", &format!("Fucf-Tunnel-Relay2: {id}.{now}.{signature}\r\n"), "").await
    };
    b_is(&["www.example.com"]);
    assert_eq!(sent("only.example.com").await.status, 403);
    assert_eq!(sent("www.example.com").await.status, 403, "no record there names the tunnel");
    b_is(&["only.example.com"]);
    let r = sent("only.example.com").await;
    assert!(r.status == 200 && r.body.contains("svc GET /echo-headers"), "{} {}", r.status, r.body);
}

/// A GET to the plain-HTTP listener at `port`.
async fn get_at(port: u16, host: &str, uri: &str) -> Reply {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    exchange(s, raw("GET", host, uri, "", "")).await
}

#[tokio::test]
async fn tunnels_and_records_have_one_owner() {
    let env = setup().await;
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (admins, _) = tunnel(&env, svc).await;
    // a zone of a user: the administrators' tunnel is not for it
    let theirs = env.store.create_zone("users.example.net").unwrap().id;
    env.store.set_zone_owner_async(&theirs, Some("u1".into()), true).await.unwrap();
    let mut r = rec("app", "A", "192.0.2.1");
    r.proxied = true;
    r.origin = Some(RecordOrigin { tunnel: Some(admins.clone()), ..Default::default() });
    assert!(env.store.create_record(&theirs, r.clone()).is_err());
    // the user's own is, for names of their zones only
    let (_, digest) = crate::tunnel::new_secret();
    let bad = env.store.save_tunnel_async(None, Some("u1".into()), json!({ "name": "u1", "connect_host": "example.com", "ingress": [{ "hostname": "www.example.com", "service": "http://127.0.0.1:1" }] }), Some(digest.clone())).await;
    assert!(bad.is_err(), "a name of another owner's zone");
    let own = env.store.save_tunnel_async(None, Some("u1".into()), json!({ "name": "u1", "connect_host": "example.com", "ingress": [{ "hostname": "*.users.example.net", "service": "http://127.0.0.1:1" }] }), Some(digest)).await.unwrap();
    r.origin = Some(RecordOrigin { tunnel: Some(own.id.clone()), ..Default::default() });
    env.store.create_record(&theirs, r.clone()).unwrap();
    // and not for the administrators' zone
    let mut mine = rec("x", "A", "192.0.2.1");
    mine.proxied = true;
    mine.origin = r.origin.clone();
    assert!(env.store.create_record(&env.zone, mine.clone()).is_err());
    // a record that is not proxied, a mode without a tunnel, a mode not known
    mine.origin = Some(RecordOrigin { tunnel: Some(admins.clone()), ..Default::default() });
    mine.proxied = false;
    assert!(env.store.create_record(&env.zone, mine.clone()).is_err());
    mine.proxied = true;
    mine.origin = Some(RecordOrigin { tunnel_mode: Some("only".into()), ..Default::default() });
    assert!(env.store.create_record(&env.zone, mine.clone()).is_err());
    mine.origin = Some(RecordOrigin { tunnel: Some(admins.clone()), tunnel_mode: Some("sometimes".into()), ..Default::default() });
    assert!(env.store.create_record(&env.zone, mine.clone()).is_err());
    mine.origin = Some(RecordOrigin { tunnel: Some(admins.clone()), tunnel_fallback_status: vec![404], ..Default::default() });
    assert!(env.store.create_record(&env.zone, mine.clone()).is_err());
    // a tunnel a record routes to is not deleted
    assert!(env.store.delete_tunnel_async(&own.id).await.is_err());
    // a zone that changes hands keeps no route to the former owner's network
    env.store.set_zone_owner_async(&theirs, Some("u2".into()), true).await.unwrap();
    env.edge.use_fleet_token(FLEET_TOKEN);
    let r = get(&env, "app.users.example.net", "/").await;
    assert_eq!(r.status, 530, "{}", r.body);
}

#[tokio::test]
async fn the_node_keeps_what_became_of_each_connect_attempt_for_the_panel() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    assert!(env.edge.tunnels.attempts(&id).is_empty());

    // a token with the wrong secret: the probe still learns nothing, the panel learns why
    let forged = Token { secret: "not-the-secret".into(), ..Token::decode(&token).unwrap() }.encode();
    assert_eq!(connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some(&forged)).await.status, 404);
    let seen = env.edge.tunnels.attempts(&id);
    assert_eq!(seen.len(), 1, "{seen:?}");
    let last = seen[0].last.clone().unwrap();
    assert_eq!((last.kind.as_str(), last.ok, last.client_ip.as_str()), ("wrong_secret", false, "127.0.0.1"));
    assert!(last.detail.contains("令牌"), "{}", last.detail);
    // garbage names no tunnel: nothing to tell anyone
    connect_raw(env.tls_port, "/cdn-cgi/tunnel/connect", Some("garbage")).await;
    assert_eq!(env.edge.tunnels.attempts(&id)[0].last.as_ref().unwrap().kind, "wrong_secret");

    // the real client connects: the last attempt is that one, the failure stays
    let client = start_client(&token, env.tls_port, 1);
    connected(&env.edge, &id, 1).await;
    let seen = env.edge.tunnels.attempts(&id);
    assert_eq!(seen[0].last.as_ref().unwrap().kind, "connected");
    assert_eq!(seen[0].last_failure.as_ref().unwrap().kind, "wrong_secret");

    // the node ends it: that is kept as the last failure once the client is back
    env.edge.tunnels.close(&id, None);
    let mut failure = None;
    for _ in 0..400 {
        let seen = env.edge.tunnels.attempts(&id);
        if seen[0].last.as_ref().unwrap().kind == "connected" && seen[0].last_failure.as_ref().unwrap().kind == "disconnected" {
            failure = seen[0].last_failure.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let failure = failure.expect("the client came back after the disconnect was kept");
    assert!(failure.detail.contains("连了"), "{}", failure.detail);
    client.abort();
}

/// A TCP relay to `to` on a port of its own, as a node of its own would be;
/// setting the switch drops its connections and refuses new ones.
async fn relay(to: u16) -> (u16, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::AtomicBool;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cut = Arc::new(AtomicBool::new(false));
    let c = cut.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else { return };
            if c.load(Ordering::SeqCst) {
                continue;
            }
            let c = c.clone();
            tokio::spawn(async move {
                let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", to)).await else { return };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                    _ = async { while !c.load(Ordering::SeqCst) { tokio::time::sleep(Duration::from_millis(20)).await } } => {}
                }
            });
        }
    });
    (port, cut)
}

/// A directory of its own under the system's temporary one.
fn scratch(what: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fucf-{what}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The tunnel client against these edge ports, measuring often.
fn client_opts(token: &str, ports: &[u16], n: usize) -> client::Options {
    let mut opts = client::Options::new(Token::decode(token).unwrap());
    opts.edges = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    opts.connections = n;
    opts.tls = Some(client_tls());
    opts.probe_every = Duration::from_millis(200);
    opts
}

/// A visitor's request through the tunnel works within a few seconds.
async fn reaches(env: &Env) -> bool {
    for _ in 0..100 {
        if get(env, "only.example.com", "/up").await.status == 200 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn a_client_moves_to_another_node_at_once_when_its_node_goes_away() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    route(&env, "only", &id, "only", vec![]);
    let (a, cut_a) = relay(env.tls_port).await;
    let (b, cut_b) = relay(env.tls_port).await;
    let _client = tokio::spawn(client::run(client_opts(&token, &[a, b], 1)));
    connected(&env.edge, &id, 1).await;
    assert!(reaches(&env).await);
    // whichever node it holds goes away: it is on the other one within seconds
    cut_a.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(reaches(&env).await, "after node a went away");
    cut_a.store(false, Ordering::SeqCst);
    cut_b.store(true, Ordering::SeqCst);
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(reaches(&env).await, "after node b went away");
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(env.edge.tunnels.local(&id).len(), 1);
}

#[tokio::test]
async fn the_client_says_how_it_is_and_follows_the_panels_switch() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    let dir = scratch("tunnel-client");
    let (_, public) = crate::release::keygen().unwrap();
    let mut opts = client_opts(&token, &[env.tls_port], 1);
    opts.updater = Ok(Arc::new(crate::release::Updater::new(dir.as_path(), Some(public))));
    let _client = tokio::spawn(client::run(opts));
    connected(&env.edge, &id, 1).await;
    let status = |want: &'static str| {
        let edge = env.edge.clone();
        let id = id.clone();
        async move {
            // up to 30 s: the client first reads its own (large, in a debug test build)
            // executable, which takes a while on a busy CI machine
            for _ in 0..1200 {
                let s = edge.tunnels.local(&id).first().and_then(|c| c.client_status.clone());
                if let Some(s) = s.filter(|s| s["update"]["state"] == want) {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("no status {want}: {:?}", edge.tunnels.local(&id).first().map(|c| c.client_status.clone()));
        }
    };
    let s = status("waiting").await;
    assert_eq!(s["connections"].as_array().map(Vec::len), Some(1), "{s}");
    assert!(s["exe"].as_str().is_some_and(|e| e.len() == 12), "{s}");
    assert!(!env.edge.tunnels.local(&id)[0].client_exe.is_empty());
    // the panel turns its updates off: the client is told with its configuration
    env.store.save_tunnel_async(Some(&id), None, json!({ "auto_update": false }), None).await.unwrap();
    let s = status("off").await;
    assert!(s["update"]["why"].as_str().is_some_and(|w| w.contains("panel")), "{s}");
    assert_eq!(env.store.snapshot().tunnels[&id].public()["auto_update"], json!(false));
    env.store.save_tunnel_async(Some(&id), None, json!({ "auto_update": true }), None).await.unwrap();
    status("waiting").await;
}

#[tokio::test]
async fn a_client_takes_the_binary_the_fleet_runs_from_a_node_and_checks_it() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let svc = service(Arc::new(AtomicUsize::new(0))).await;
    let (id, token) = tunnel(&env, svc).await;
    let (private, public) = crate::release::keygen().unwrap();
    // the node runs a "binary" signed later than the client's own
    let node_dir = scratch("tunnel-node");
    let bin = node_dir.as_path().join("fucf");
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&bin, &bytes).unwrap();
    let sha = crate::release::sha256_hex(&bytes);
    let later = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
    let sig = crate::release::sign_at(&private, &sha, later).unwrap();
    env.edge.tunnels.set_own_release(crate::edge::tunnel::OwnRelease::fixed(&sha, bin.clone(), Some(sig.clone())));

    // what a node answers: with the token only
    let probe = connect_raw(env.tls_port, "/cdn-cgi/tunnel/probe", Some(&token)).await;
    assert_eq!(probe.status, 200, "{}", probe.head);
    let answer: crate::tunnel::ProbeAnswer = serde_json::from_str(&probe.body).unwrap();
    assert_eq!((answer.exe.as_str(), answer.trusted, answer.signature.as_deref()), (sha.as_str(), true, Some(sig.as_str())));
    let unknown = connect_raw(env.tls_port, "/cdn-cgi/tunnel/probe", Some("garbage")).await;
    assert_eq!(unknown.status, 404);
    let other = connect_raw(env.tls_port, &format!("/cdn-cgi/tunnel/release/{}", crate::release::sha256_hex(b"x")), Some(&token)).await;
    assert_eq!(other.status, 404);

    let client_dir = scratch("tunnel-client");
    let updater = Arc::new(crate::release::Updater::new(client_dir.as_path(), Some(public)));
    let mut opts = client_opts(&token, &[env.tls_port], 1);
    opts.updater = Ok(updater.clone());
    opts.soak = Duration::from_millis(500);
    opts.relaunch = false;
    let _client = tokio::spawn(client::run(opts));
    connected(&env.edge, &id, 1).await;
    // it soaks, fetches, checks, installs on trial, and lets its connections go to turn into it
    let mut installed = false;
    for _ in 0..200 {
        if client_dir.as_path().join("releases").join(&sha).exists() && env.edge.tunnels.local(&id).is_empty() {
            installed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(installed, "the release was not taken");
    assert_eq!(std::fs::read(client_dir.as_path().join("releases").join(&sha)).unwrap(), bytes);
    assert_eq!(std::fs::read_to_string(client_dir.as_path().join("releases").join(format!("{sha}.sig"))).unwrap().trim(), sig);
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(client_dir.as_path().join("releases/state.json")).unwrap()).unwrap();
    assert_eq!(state["current"], json!(sha));
}
