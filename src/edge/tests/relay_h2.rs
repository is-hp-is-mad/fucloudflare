//! What one node of the fleet hands another (NODE records here) over HTTP/2:
//! one connection for all of it, nothing held up by a slow visitor, the
//! same answers as over HTTP/1.1, and nodes of the build before.

use super::*;
use crate::edge::tunnel::NodeOrigin;
use crate::store::RecordOrigin;

const FLEET_TOKEN: &str = "test-only-fleet-token";

/// Passes TCP connections on to `to`, and counts them.
async fn counting(to: u16) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut up = TcpStream::connect(("127.0.0.1", to)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    (port, count)
}

/// A service on node a: `/slow` answers after a while, `/big` with 40 MB,
/// `/len` with how much it was sent, `/protocol` with what it was asked with.
async fn service() -> u16 {
    let app = axum::Router::new().fallback(|req: AxRequest| async move {
        use axum::response::IntoResponse;
        match req.uri().path() {
            "/slow" => {
                tokio::time::sleep(Duration::from_millis(400)).await;
                "slow".into_response()
            }
            "/big" => {
                axum::body::Body::from(vec![b'x'; 640 * 65536]).into_response()
            }
            "/len" => {
                let body = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
                format!("{} bytes", body.len()).into_response()
            }
            _ => {
                let hop = req.headers().keys().any(|k| k.as_str().starts_with("fucf-node"));
                ([("connection", "keep-alive"), ("keep-alive", "timeout=5")], format!("{:?} host={} hop={hop}", req.version(), req.headers()["host"].to_str().unwrap())).into_response()
            }
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    port
}

/// Two nodes, `a` (the test's) and `b`; b reaches a at `a_port`. The ports of b.
async fn two_nodes(env: &Env, a_port: u16) -> (Arc<Edge>, u16, u16) {
    let b = Arc::new(Edge::new(env.store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::new()), vec![]).unwrap());
    let (b_tls, b_http) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), TcpListener::bind("127.0.0.1:0").await.unwrap());
    let (tls_port, port) = (b_tls.local_addr().unwrap().port(), b_http.local_addr().unwrap().port());
    tokio::spawn(serve(b_tls, b.clone(), Some(tls::server_config(env.store.clone()).unwrap()), false));
    tokio::spawn(serve(b_http, b.clone(), None, false));
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], a_port).into());
    }
    (b, port, tls_port)
}

fn on_a(env: &Env, name: &str, port: u16) {
    let zone = env.store.create_zone("inside.example").map(|z| z.id).unwrap_or_else(|_| env.store.list_zones().into_iter().find(|z| z.name == "inside.example").unwrap().id);
    let mut r = rec(name, "NODE", "a");
    r.origin = Some(RecordOrigin { port: Some(port), ..Default::default() });
    env.store.create_record(&zone, r).unwrap();
}

async fn at(port: u16, method: &str, host: &str, uri: &str, extra: &str, body: &str) -> Reply {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    exchange(s, raw(method, host, uri, extra, body)).await
}

#[tokio::test]
async fn one_connection_carries_what_a_node_hands_another() {
    let env = setup().await;
    let (a_port, connections) = counting(env.tls_port).await;
    let (_b, port, _) = two_nodes(&env, a_port).await;
    on_a(&env, "app", service().await);
    let ask = |uri: &'static str| at(port, "GET", "app.inside.example", uri, "", "");
    let first = ask("/protocol").await;
    assert_eq!((first.status, first.body.as_str()), (200, "HTTP/1.1 host=app.inside.example hop=false"), "the origin is spoken to as before");
    assert_eq!((first.header("keep-alive"), connections.load(Ordering::SeqCst)), (None, 1));
    // twenty at a time, each slow: none waits for another, and no connection is added
    let started = Instant::now();
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..20 {
        all.spawn(ask("/slow"));
    }
    while let Some(r) = all.join_next().await {
        assert_eq!(r.unwrap().body, "slow");
    }
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    // an upload, larger than any one frame
    let r = at(port, "POST", "app.inside.example", "/len", "", &"y".repeat(3_000_000)).await;
    assert_eq!((r.status, r.body.as_str()), (200, "3000000 bytes"));
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn visitors_that_read_slowly_hold_up_nobody_else() {
    let env = setup().await;
    let (a_port, connections) = counting(env.tls_port).await;
    let (_b, port, _) = two_nodes(&env, a_port).await;
    on_a(&env, "app", service().await);
    assert_eq!(at(port, "GET", "app.inside.example", "/protocol", "", "").await.status, 200);
    // eight visitors ask for 40 MB each and read none of it
    let mut idle = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(raw("GET", "app.inside.example", "/big", "", "").as_bytes()).await.unwrap();
        idle.push(s);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..3 {
        let r = tokio::time::timeout(Duration::from_secs(5), at(port, "GET", "app.inside.example", "/protocol", "", "")).await.expect("not held up");
        assert_eq!(r.status, 200);
    }
    // visitors that leave in the middle take nothing down with them
    drop(idle);
    for _ in 0..60 {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(raw("GET", "app.inside.example", "/slow", "", "").as_bytes()).await.unwrap();
        drop(s);
    }
    let r = at(port, "GET", "app.inside.example", "/big", "", "").await;
    assert_eq!((r.status, r.body.len()), (200, 640 * 65536));
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_node_of_the_build_before_is_spoken_to_as_before() {
    let env = setup().await;
    // node a as it was: its handshake knows no HTTP/2 for relays
    let mut old = (*tls::server_config(env.store.clone()).unwrap()).clone();
    old.alpn_protocols.retain(|p| p != tls::RELAY_H2_ALPN);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, env.edge.clone(), Some(Arc::new(old)), false));
    let (a_port, connections) = counting(old_port).await;
    let (_b, port, _) = two_nodes(&env, a_port).await;
    on_a(&env, "app", service().await);
    let one = || at(port, "GET", "app.inside.example", "/slow", "", "");
    assert_eq!(one().await.body, "slow");
    let both = tokio::join!(one(), one());
    assert_eq!((both.0.body.as_str(), both.1.body.as_str()), ("slow", "slow"));
    assert!(connections.load(Ordering::SeqCst) >= 2, "one request at a time on each connection");
    let r = at(port, "POST", "app.inside.example", "/len", "", "12345").await;
    assert_eq!(r.body, "5 bytes");
}

#[tokio::test]
async fn a_zone_without_http2_and_a_node_that_restarts() {
    let env = setup().await;
    let (a_port, connections) = counting(env.tls_port).await;
    let (b, port, _) = two_nodes(&env, a_port).await;
    on_a(&env, "app", service().await);
    // what the zone tells visitors is no matter between nodes
    let zone = env.store.list_zones().into_iter().find(|z| z.name == "inside.example").unwrap().id;
    env.store.update_setting(&zone, "http2", json!(false)).unwrap();
    let ask = || at(port, "GET", "app.inside.example", "/protocol", "", "");
    assert_eq!(ask().await.status, 200);
    let _ = tokio::join!(ask(), ask(), ask());
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    // the connection goes (the node starts over): the next request opens another
    let origin = NodeOrigin { address: "127.0.0.1".into(), port: 1, scheme: "http".into(), sni: String::new(), host_header: "app.inside.example".into() };
    let target = b.node_relay_target("a", "app.inside.example", &origin).unwrap();
    assert!(target.h2_offer);
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone_port = gone.local_addr().unwrap().port();
    tokio::spawn(async move {
        // takes connections and drops them: a node in the middle of its start
        while let Ok((s, _)) = gone.accept().await {
            drop(s);
        }
    });
    b.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], gone_port).into());
    assert!(ask().await.status >= 500);
    b.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], a_port).into());
    assert_eq!(ask().await.status, 200);
}

#[tokio::test]
async fn grpc_reaches_a_node_records_origin_through_another_node() {
    let env = setup().await;
    let (_b, _, b_tls_port) = two_nodes(&env, env.tls_port).await;
    on_a(&env, "grpc", grpc_listener(None).await);
    let tcp = TcpStream::connect(("127.0.0.1", b_tls_port)).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls(b"h2")));
    let stream = connector.connect(rustls::pki_types::ServerName::try_from("grpc.inside.example").unwrap(), tcp).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let call = Request::post("https://grpc.inside.example/pkg.Echo/Chat").header("content-type", "application/grpc").header("te", "trailers").body(Outbound(rx).boxed()).unwrap();
    let resp = sender.send_request(call).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{:?}", resp.headers());
    assert_eq!(resp.headers()["x-origin-saw"], "HTTP/2.0 authority=grpc.inside.example te=trailers type=application/grpc path=/pkg.Echo/Chat");
    let mut body = resp.into_body();
    for message in ["\0\0\0\0\x03one", "\0\0\0\0\x03two"] {
        tx.send(Bytes::from(message)).await.unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.expect("not held back").unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), format!("echo:{message}"));
    }
    drop(tx);
    let trailers = body.frame().await.unwrap().unwrap().into_trailers().expect("the call ends with trailers");
    assert_eq!(trailers["grpc-status"], "0");
}

/// [`counting`] with `delay` each way: also how many are open now.
async fn slowly(to: u16, delay: Duration) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (count, open) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (seen, live) = (count.clone(), open.clone());
    async fn pipe(mut r: tokio::net::tcp::OwnedReadHalf, mut w: tokio::net::tcp::OwnedWriteHalf, delay: Duration) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(4096);
        tokio::spawn(async move {
            while let Some((at, b)) = rx.recv().await {
                tokio::time::sleep_until(at).await;
                if w.write_all(&b).await.is_err() {
                    return;
                }
            }
        });
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if tx.send((tokio::time::Instant::now() + delay, buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    }
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            live.fetch_add(1, Ordering::SeqCst);
            let live = live.clone();
            tokio::spawn(async move {
                let up = TcpStream::connect(("127.0.0.1", to)).await.unwrap();
                let _ = (s.set_nodelay(true), up.set_nodelay(true));
                let ((a, b), (c, d)) = (s.into_split(), up.into_split());
                tokio::select! { _ = pipe(a, d, delay) => {}, _ = pipe(c, b, delay) => {} }
                live.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, count, open)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn visitors_who_leave_cut_nobody_elses_transfer() {
    let env = setup().await;
    let (a_port, _, _) = slowly(env.tls_port, Duration::from_millis(40)).await;
    let (_b, port, _) = two_nodes(&env, a_port).await;
    on_a(&env, "app", service().await);
    assert_eq!(at(port, "GET", "app.inside.example", "/protocol", "", "").await.status, 200);
    let start = move |n: usize| async move {
        let mut all = Vec::new();
        for _ in 0..n {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(raw("GET", "app.inside.example", "/big", "", "").as_bytes()).await.unwrap();
            all.push(s);
        }
        all
    };
    // somebody else's download, at an even pace
    let other = tokio::spawn(async move {
        let mut s = start(1).await.pop().unwrap();
        let (mut buf, mut got) = (vec![0u8; 65536], 0);
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            got += n;
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        got
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // more than go over HTTP/2 at a time (the rest over HTTP/1.1), gone while much is on its way to them
    for _ in 0..3 {
        let mut leaving = start(150).await;
        let mut one = [0u8; 1];
        leaving[0].read_exact(&mut one).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(leaving);
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert!(other.await.unwrap() > 640 * 65536, "all of it");
}

#[tokio::test]
async fn long_headers_pass_between_nodes_as_before() {
    let env = setup().await;
    let (_b, port, _) = two_nodes(&env, env.tls_port).await;
    let app = axum::Router::new().fallback(|req: AxRequest| async move {
        let n: usize = req.uri().path().trim_start_matches('/').parse().unwrap();
        ([("content-security-policy", "a".repeat(n))], format!("{}", req.headers().get("x-long").map_or(0, |v| v.len())))
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    on_a(&env, "app", l.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    for n in ["/17000", "/60000"] {
        assert_eq!(at(port, "GET", "app.inside.example", n, "", "").await.status, 200, "{n}");
    }
    let r = at(port, "GET", "app.inside.example", "/1", &format!("X-Long: {}\r\n", "b".repeat(70_000)), "").await;
    assert_eq!((r.status, r.body.as_str()), (200, "70000"));
}

#[tokio::test]
async fn grpc_to_a_node_of_the_build_before_fails_by_itself() {
    let env = setup().await;
    let mut old = (*tls::server_config(env.store.clone()).unwrap()).clone();
    old.alpn_protocols.retain(|p| p != tls::RELAY_H2_ALPN);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, env.edge.clone(), Some(Arc::new(old)), false));
    let (b, _, _) = two_nodes(&env, old_port).await;
    let origin = NodeOrigin { address: "127.0.0.1".into(), port: 1, scheme: "http".into(), sni: String::new(), host_header: "app.inside.example".into() };
    let mut target = b.node_relay_target("a", "app.inside.example", &origin).unwrap();
    assert_eq!(target.tls, crate::edge::upstream::Tls::PinnedFirst);
    target.h2 = true;
    let call = Request::post("/x").header("content-type", "application/grpc").body(full(Bytes::new())).unwrap();
    let e = b.upstream.send(&target, call).await.unwrap_err();
    assert!(format!("{e:?}").contains("does not offer HTTP/2"), "{e:?}");
    assert_eq!(b.upstream.unpinned_nodes(), 0, "the node showed the relay identity: it is not taken for one without");
}
