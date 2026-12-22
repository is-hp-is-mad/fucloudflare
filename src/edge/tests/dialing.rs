//! How connections to origins come about (crate::edge::dial): two address
//! families, and connections made before the request.

use super::*;

/// An origin that says which of its connections a request came over, and
/// how many it has taken so far.
async fn counting(listener: TcpListener, taken: Arc<AtomicUsize>) {
    while let Ok((mut s, _)) = listener.accept().await {
        let n = taken.fetch_add(1, Ordering::SeqCst) + 1;
        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            while let Ok(len) = s.read(&mut buf).await {
                if len == 0 {
                    return;
                }
                let body = format!("connection {n}");
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        });
    }
}

fn site(env: &Env, name: &str, port: u16, addrs: &[(&str, &str)]) -> String {
    let zone = env.store.create_zone(name).unwrap().id;
    for (rtype, content) in addrs {
        let mut r = rec("@", rtype, content);
        r.proxied = true;
        env.store.create_record(&zone, r).unwrap();
    }
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port, "priority": 100 }), true).unwrap();
    zone
}

#[tokio::test]
async fn an_origin_is_reached_over_the_family_that_answers() {
    let env = setup().await;
    let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = v4.local_addr().unwrap().port();
    // the same port over IPv6: a listener that takes no more connections, so that nothing answers
    // (on a machine without IPv6, the address is refused at once instead)
    let mute = tokio::net::TcpSocket::new_v6().and_then(|s| s.bind(format!("[::1]:{port}").parse().unwrap()).and_then(|()| s.listen(1)));
    let mut filled = Vec::new();
    while let (Ok(_), Ok(Ok(s))) = (&mute, tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(("::1", port))).await) {
        filled.push(s);
    }
    tokio::spawn(counting(v4, Arc::default()));
    let zone = site(&env, "two.test", port, &[("AAAA", "::1"), ("A", "127.0.0.1")]);
    let started = Instant::now();
    for _ in 0..4 {
        assert_eq!(get(&env, "two.test", "/").await.status, 200);
    }
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());

    // which addresses stand in for each other
    let twins = |zone: &str| {
        let snap = env.store.snapshot();
        let zone = snap.zones.values().find(|z| z.zone.id == zone).unwrap();
        let info = ReqInfo { method: "GET".into(), host: zone.zone.name.clone(), path: "/".into(), ip: Some("192.0.2.9".parse().unwrap()), ..Default::default() };
        let mut seen: Vec<(String, Option<String>)> = (0..2).map(|_| env.edge.resolve_target(&snap, zone, &info).unwrap()).map(|t| (t.host, t.twin.map(|ip| ip.to_string()))).collect();
        seen.sort();
        seen
    };
    let pair = |a: &str, b: &str| (a.to_string(), Some(b.to_string()));
    assert_eq!(twins(&zone), [pair("127.0.0.1", "::1"), pair("::1", "127.0.0.1")]);
    env.store.update_setting(&zone, "session_affinity", json!(true)).unwrap();
    assert!(twins(&zone).iter().all(|(_, twin)| twin.is_none()), "a visitor is to stay with one server");
    let one_family = site(&env, "four.test", port, &[("A", "192.0.2.1"), ("A", "192.0.2.2")]);
    assert!(twins(&one_family).iter().all(|(_, twin)| twin.is_none()));
    let weighed = site(&env, "weighed.test", port, &[("A", "192.0.2.1")]);
    let mut r = rec("@", "AAAA", "2001:db8::1");
    r.proxied = true;
    r.origin = Some(crate::store::RecordOrigin { weight: Some(3), ..Default::default() });
    env.store.create_record(&weighed, r).unwrap();
    assert!(twins(&weighed).iter().all(|(_, twin)| twin.is_none()), "weights tell servers apart");
}

/// A TLS handshake with the edge for `name`, no request yet.
async fn handshake(env: &Env, name: &'static str) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(("127.0.0.1", env.tls_port)).await.unwrap();
    let mut config = (*tls::client_config(false).unwrap()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(config)).connect(rustls::pki_types::ServerName::try_from(name).unwrap(), tcp).await.unwrap()
}

#[tokio::test]
async fn the_origin_is_connected_to_while_the_visitor_shakes_hands_where_the_zone_says_so() {
    let env = setup().await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let zone = site(&env, "early.test", origin.local_addr().unwrap().port(), &[("A", "127.0.0.1")]);
    env.store.update_setting(&zone, "ssl", json!("flexible")).unwrap();
    tokio::spawn(counting(origin, taken.clone()));
    let taken = || taken.load(Ordering::SeqCst);
    let ask = |mut s: tokio_rustls::client::TlsStream<TcpStream>| async move {
        s.write_all(raw("GET", "early.test", "/", "", "").as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    };
    // off, as it is unless switched on: nothing is connected to before a request
    let _quiet = handshake(&env, "early.test").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(taken(), 0);

    env.store.update_setting(&zone, "origin_preconnect", json!(true)).unwrap();
    let s = handshake(&env, "early.test").await;
    for _ in 0..200 {
        if taken() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(taken(), 1, "before the request");
    let answer = ask(s).await;
    assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("connection 1"), "{answer}");
    // that one is open and good for the next request: no other is made
    let s = handshake(&env, "early.test").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(ask(s).await.ends_with("connection 1"));
    assert_eq!(taken(), 1);
}
