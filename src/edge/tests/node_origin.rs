//! NODE records end to end: the origin on a node of the fleet, reached by
//! that node itself, from it or from another node that hands the request
//! over; and the zones of users who are not administrators, whose origins
//! may be neither inside the fleet nor on a private network.

use super::*;
use crate::store::{RecordOrigin, StoreError};

const FLEET_TOKEN: &str = "test-only-fleet-token";

/// A service on a node's loopback: says what it was asked, with the names
/// of the headers that came, and echoes what is posted.
async fn service(hits: Arc<AtomicUsize>) -> u16 {
    let app = axum::Router::new().fallback(move |req: AxRequest| {
        let hits = hits.clone();
        async move {
            use axum::response::IntoResponse;
            hits.fetch_add(1, Ordering::SeqCst);
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
            let fleet = req.headers().keys().any(|k| k.as_str().starts_with("fucf-node") || k.as_str().starts_with("fucf-tunnel"));
            if req.method() == axum::http::Method::POST {
                let body = axum::body::Body::from_stream(req.into_body().into_data_stream());
                return ([("x-svc", "echo")], body).into_response();
            }
            format!("svc {} {} host={host} fleet-headers={fleet}", req.method(), req.uri()).into_response()
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

/// A plain-HTTP request to the listener at `port`.
async fn ask_at(port: u16, method: &str, host: &str, uri: &str, extra: &str, body: &str) -> Reply {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    exchange(s, raw(method, host, uri, extra, body)).await
}

/// A NODE record `name` of `zone` that sends to `node`, port `port` there.
fn node_record(store: &Store, zone: &str, name: &str, node: &str, port: u16) {
    let mut r = rec(name, "NODE", node);
    r.origin = Some(RecordOrigin { port: Some(port), ..Default::default() });
    store.create_record(zone, r).unwrap();
}

/// A second edge of the same fleet (the same store): it and its plain-HTTP
/// and HTTPS ports.
async fn second_edge(env: &Env) -> (Arc<Edge>, u16, u16) {
    let b = Arc::new(Edge::new(env.store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::new()), vec![]).unwrap());
    let b_tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tls_port, port) = (b_tls.local_addr().unwrap().port(), b_http.local_addr().unwrap().port());
    tokio::spawn(serve(b_tls, b.clone(), Some(tls::server_config(env.store.clone()).unwrap()), false));
    tokio::spawn(serve(b_http, b.clone(), None, false));
    (b, port, tls_port)
}

#[tokio::test]
async fn a_node_record_reaches_the_loopback_of_this_node_and_of_another_one() {
    let env = setup().await;
    let (b, b_port, b_tls_port) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
    }
    // a zone of its own: the test zone's rules send everything to the test origin
    let zone = env.store.create_zone("inside.example").unwrap().id;
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = service(hits.clone()).await;
    node_record(&env.store, &zone, "app", "A", svc);
    let r = env.store.list_records(&zone).unwrap().1.into_iter().find(|r| r.rtype == "NODE").unwrap();
    assert_eq!((r.content.as_str(), r.proxied), ("a", true), "the node's name, always proxied");

    // a itself: straight to its loopback
    let r = ask_at(env.port, "GET", "app.inside.example", "/here?q=1", "", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("svc GET /here?q=1 host=app.inside.example fleet-headers=false"), "{}", r.body);
    // b: handed over to a, signed, which sends it on to its loopback
    let r = ask_at(b_port, "GET", "app.inside.example", "/via-b", "", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("svc GET /via-b host=app.inside.example fleet-headers=false"), "{}", r.body);
    let posted = ask_at(b_port, "POST", "app.inside.example", "/up", "", "handed-over body").await;
    assert!(posted.status == 200 && posted.body.contains("handed-over body"), "{} {}", posted.status, posted.body);
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // another address on the node, and a port a rule sets
    let other = service(Arc::new(AtomicUsize::new(0))).await;
    let mut r = rec("api", "NODE", "b");
    r.origin = Some(RecordOrigin { address: Some(" 127.0.0.1 ".into()), port: Some(1), ..Default::default() });
    env.store.create_record(&zone, r).unwrap();
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "http.host eq \"api.inside.example\"", "origin_port": other }), true).unwrap();
    let r = ask_at(env.port, "GET", "api.inside.example", "/x", "", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("svc GET /x host=api.inside.example"), "{}", r.body);

    // a hand-over signed right but naming an origin no record gives for a:
    // refused, whoever holds the secret (an accelerate node does too)
    let secret = Arc::new(AtomicUsize::new(0));
    let secret_port = service(secret.clone()).await;
    let elsewhere = crate::edge::tunnel::NodeOrigin {
        address: "127.0.0.1".into(),
        port: secret_port,
        scheme: "http".into(),
        sni: String::new(),
        host_header: "app.inside.example".into(),
    };
    let relay = b.node_relay_target("a", "app.inside.example", &elsewhere).unwrap().relay;
    let extra: String = relay.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
    let r = ask_at(env.port, "GET", "app.inside.example", "/steal", &extra, "").await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(secret.load(Ordering::SeqCst), 0, "nothing reached the port no record names");
    // the same, with the record's own port, goes through
    let relay = b.node_relay_target("a", "app.inside.example", &crate::edge::tunnel::NodeOrigin { port: svc, ..elsewhere }).unwrap().relay;
    let extra: String = relay.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
    let r = ask_at(env.port, "GET", "app.inside.example", "/ok", &extra, "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("svc GET /ok"), "{}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // a forged hand-over from a visitor is no hand-over: dropped, and the request is a visitor's
    let now = chrono::Utc::now().timestamp();
    let forged = format!("Fucf-Node-Relay: {now} 127.0.0.1 {svc} http - app.inside.example {}\r\n", "ab".repeat(32));
    let r = ask_at(env.port, "GET", "www.example.com", "/echo-headers", &forged, "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("host: www.example.com") && !r.body.to_ascii_lowercase().contains("fucf-node"), "{}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 4, "the forged header reached nothing");
}

#[tokio::test]
async fn a_node_record_to_a_node_that_is_not_there_is_a_530() {
    let env = setup().await;
    env.edge.use_fleet_token(FLEET_TOKEN);
    let _ = env.edge.node_name.set("a".into());
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    let gone = env.store.save_node(None, json!({ "name": "gone", "ipv4": "192.0.2.9" })).unwrap();
    let zone = env.store.create_zone("inside.example").unwrap().id;
    node_record(&env.store, &zone, "app", "gone", 8080);
    // the node leaves the fleet; its record stays
    env.store.delete_node(&gone.id).unwrap();
    let r = ask_at(env.port, "GET", "app.inside.example", "/", "", "").await;
    assert_eq!(r.status, 530, "{}", r.body);
}

#[tokio::test]
async fn records_and_rules_of_a_users_zone_cannot_name_private_origins_or_nodes() {
    let env = setup().await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    let zone = env.store.create_zone_owned("user.example", "full", Some("u1".into()), true).unwrap();
    assert!(zone.restricted_origins, "made by somebody who is not an administrator");
    let zone = zone.id;
    let proxied = |name: &str, t: &str, content: &str| {
        let mut r = rec(name, t, content);
        r.proxied = true;
        r
    };
    for (t, content) in [("A", "127.0.0.1"), ("A", "10.1.2.3"), ("A", "169.254.169.254"), ("AAAA", "::1"), ("AAAA", "fd00::1"), ("A", "100.64.0.1")] {
        let e = env.store.create_record(&zone, proxied("www", t, content)).unwrap_err();
        assert!(matches!(&e, StoreError::Invalid(m) if m.contains("administrator")), "{t} {content}: {e:?}");
    }
    // a public origin is fine; so is a private address the edge never fetches (DNS only)
    env.store.create_record(&zone, proxied("www", "A", "203.0.113.7")).unwrap();
    env.store.create_record(&zone, rec("lan", "A", "10.1.2.3")).unwrap();
    let e = env.store.create_record(&zone, proxied("in", "NODE", "a")).unwrap_err();
    assert!(matches!(&e, StoreError::Invalid(m) if m.contains("administrator")), "{e:?}");
    for rule in [json!({ "expression": "", "origin_node": "a" }), json!({ "expression": "", "origin_host": "192.168.1.1" })] {
        let e = env.store.save_item::<OriginRule>(&zone, None, rule.clone(), true).unwrap_err();
        assert!(matches!(&e, StoreError::Invalid(m) if m.contains("administrator")), "{rule}: {e:?}");
    }
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_host": "origin.example.net" }), true).unwrap();
    let e = env
        .store
        .save_item::<crate::items::SpectrumApp>(&zone, None, json!({ "protocol": "tcp/2222", "dns": { "name": "ssh" }, "origin_direct": ["tcp://127.0.0.1:22"] }), true)
        .unwrap_err();
    assert!(matches!(&e, StoreError::Invalid(m) if m.contains("administrator")), "{e:?}");
}

#[tokio::test]
async fn a_zone_given_to_a_user_stops_reaching_private_origins_it_had() {
    let env = setup().await;
    // the test zone's origin is on 127.0.0.1: fine while it is the administrators'
    assert_eq!(get(&env, "example.com", "/").await.status, 200);
    let before = env.hits.load(Ordering::SeqCst);
    // its owner becomes somebody who is no administrator (here, no longer exists)
    env.store.set_zone_owner_async(&env.zone, Some("u1".into()), false).await.unwrap();
    assert_eq!(env.store.restrict_origins_async(["root".to_string()].into()).await.unwrap(), 1);
    assert!(env.store.get_zone(&env.zone).unwrap().restricted_origins);
    let r = get(&env, "example.com", "/").await;
    assert!(r.status >= 500, "{} {}", r.status, r.body);
    // a name that leads to a private address through a CNAME is refused as well
    let r = get(&env, "alias.example.com", "/").await;
    assert!(r.status >= 500, "{} {}", r.status, r.body);
    assert_eq!(env.hits.load(Ordering::SeqCst), before, "the origin on the loopback was not reached");
    // given back to an administrator: as before
    assert_eq!(env.store.restrict_origins_async(["root".to_string(), "u1".to_string()].into()).await.unwrap(), 1);
    assert_eq!(env.store.restrict_origins_async(["root".to_string(), "u1".to_string()].into()).await.unwrap(), 0, "nothing more to change");
    assert_eq!(get(&env, "example.com", "/").await.status, 200);
}

#[tokio::test]
async fn which_zones_may_have_private_origins_follows_their_owners_roles() {
    let store = temp_store();
    let admins: std::collections::HashSet<String> = ["root".to_string()].into();
    let theirs = store.create_zone("nobody.example").unwrap().id;
    let root = store.create_zone_owned("root.example", "full", Some("root".into()), false).unwrap().id;
    let user = store.create_zone_owned("user.example", "full", Some("u1".into()), false).unwrap().id;
    assert_eq!(store.restrict_origins_async(admins.clone()).await.unwrap(), 1);
    let flag = |id: &str| store.get_zone(id).unwrap().restricted_origins;
    assert_eq!((flag(&theirs), flag(&root), flag(&user)), (false, false, true));
    // the user becomes an administrator, root does not stay one
    assert_eq!(store.restrict_origins_async(["u1".to_string()].into()).await.unwrap(), 2);
    assert_eq!((flag(&theirs), flag(&root), flag(&user)), (false, true, false));
}

#[test]
fn node_records_name_a_node_and_stand_alone() {
    let store = temp_store();
    store.save_node(None, json!({ "name": "jp", "ipv4": "192.0.2.50" })).unwrap();
    let zone = store.create_zone("admin.example").unwrap().id;
    let mut node = rec("in", "NODE", " JP ");
    node.proxied = false;
    let (_, r) = store.create_record(&zone, node).unwrap();
    assert_eq!((r.content.as_str(), r.proxied), ("jp", true));
    let e = store.create_record(&zone, rec("x", "NODE", "nowhere")).unwrap_err();
    assert!(matches!(&e, StoreError::Invalid(m) if m.contains("no node 'nowhere'")), "{e:?}");
    // not with addresses of elsewhere at the same name
    let mut a = rec("in", "A", "203.0.113.7");
    a.proxied = true;
    assert!(matches!(store.create_record(&zone, a).unwrap_err(), StoreError::Conflict(_)));
    // origin.address is a NODE record's; origin.node is now one
    let mut a = rec("www", "A", "203.0.113.7");
    a.proxied = true;
    a.origin = Some(RecordOrigin { address: Some("::1".into()), ..Default::default() });
    assert!(matches!(store.create_record(&zone, a.clone()).unwrap_err(), StoreError::Invalid(m) if m.contains("origin.address")));
    a.origin = Some(RecordOrigin { node: Some("jp".into()), ..Default::default() });
    assert!(matches!(store.create_record(&zone, a).unwrap_err(), StoreError::Invalid(m) if m.contains("NODE")));
    let mut n = rec("in6", "NODE", "jp");
    n.origin = Some(RecordOrigin { address: Some("[::1]".into()), tunnel: None, ..Default::default() });
    let (_, r) = store.create_record(&zone, n).unwrap();
    assert_eq!(r.origin.unwrap().address.as_deref(), Some("::1"));
    let mut n = rec("in7", "NODE", "jp");
    n.origin = Some(RecordOrigin { node: Some("jp".into()), ..Default::default() });
    assert!(store.create_record(&zone, n).is_err());
}

#[tokio::test]
async fn a_websocket_reaches_a_node_records_origin_through_another_node() {
    let env = setup().await;
    let (b, b_port, _) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
    }
    // a raw service on a's loopback that takes the upgrade and echoes
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let mut seen = Vec::new();
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.unwrap();
            seen.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8_lossy(&seen).to_ascii_lowercase();
        assert!(head.contains("upgrade: websocket") && !head.contains("fucf-node"), "{head}");
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            s.write_all(&buf[..n]).await.unwrap();
        }
    });
    let zone = env.store.create_zone("inside.example").unwrap().id;
    node_record(&env.store, &zone, "ws", "a", ws_port);

    let mut s = TcpStream::connect(("127.0.0.1", b_port)).await.unwrap();
    s.write_all(b"GET /chat HTTP/1.1\r\nHost: ws.inside.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    let mut buf = vec![0u8; 4096];
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "closed before the upgrade: {}", String::from_utf8_lossy(&head));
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
async fn a_node_records_origin_that_fails_through_another_node_shows_visitors_no_address() {
    let env = setup().await;
    let (b, b_port, b_tls_port) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
    }
    // a port on a's loopback where nothing listens
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let zone = env.store.create_zone("inside.example").unwrap().id;
    node_record(&env.store, &zone, "app", "a", closed);
    let r = ask_at(b_port, "GET", "app.inside.example", "/", "", "").await;
    assert!(r.status >= 500, "{} {}", r.status, r.body);
    // where the origin is on the node, and why it failed, is for the node's log
    let shown = r.body.to_ascii_lowercase();
    assert!(!shown.contains(&format!(":{closed}")) && !shown.contains("refused") && !shown.contains("down("), "{}", r.body);
}

#[tokio::test]
async fn a_cname_is_followed_only_into_zones_of_the_same_owner() {
    let env = setup().await;
    let proxied = |name: &str, t: &str, content: &str| {
        let mut r = rec(name, t, content);
        r.proxied = true;
        r
    };
    // somebody's site, its origin behind its own rules
    let victim_hits = Arc::new(AtomicUsize::new(0));
    let victim_origin = service(victim_hits.clone()).await;
    let victim = env.store.create_zone_owned("victim.example", "full", Some("u2".into()), false).unwrap().id;
    env.store.create_record(&victim, proxied("www", "A", "127.0.0.1")).unwrap();
    env.store.save_item::<OriginRule>(&victim, None, json!({ "expression": "", "origin_port": victim_origin, "origin_scheme": "http" }), true).unwrap();
    env.store.save_item::<FirewallRule>(&victim, None, json!({ "expression": "starts_with(http.request.uri.path, \"/\")", "action": "block" }), true).unwrap();
    assert_eq!(ask_at(env.port, "GET", "www.victim.example", "/", "", "").await.status, 403);
    // another user's name pointed at it, with the port of that origin
    let other = env.store.create_zone_owned("attacker.example", "full", Some("u1".into()), false).unwrap().id;
    env.store.create_record(&other, proxied("x", "CNAME", "www.victim.example")).unwrap();
    env.store.save_item::<OriginRule>(&other, None, json!({ "expression": "http.host eq \"x.attacker.example\"", "origin_port": victim_origin, "origin_scheme": "http" }), true).unwrap();
    let r = ask_at(env.port, "GET", "x.attacker.example", "/", "", "").await;
    assert!(r.status >= 500, "{} {}", r.status, r.body);
    assert_eq!(victim_hits.load(Ordering::SeqCst), 0, "the other user's origin was not reached");
    // the same user's own zones are followed as ever
    let mine_hits = Arc::new(AtomicUsize::new(0));
    let mine_origin = service(mine_hits.clone()).await;
    let mine = env.store.create_zone_owned("mine.example", "full", Some("u1".into()), false).unwrap().id;
    env.store.create_record(&mine, proxied("www", "A", "127.0.0.1")).unwrap();
    env.store.create_record(&other, proxied("y", "CNAME", "www.mine.example")).unwrap();
    env.store.save_item::<OriginRule>(&other, None, json!({ "expression": "http.host eq \"y.attacker.example\"", "origin_port": mine_origin, "origin_scheme": "http" }), true).unwrap();
    let r = ask_at(env.port, "GET", "y.attacker.example", "/", "", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(mine_hits.load(Ordering::SeqCst), 1);
    assert_eq!(victim_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_users_zone_cannot_send_its_visitors_to_nodes_of_the_fleet() {
    let env = setup().await;
    env.store.save_node(None, json!({ "name": "b", "ipv4": "203.0.113.7" })).unwrap();
    env.store.save_node(None, json!({ "name": "c", "ipv6": "2001:db8::7" })).unwrap();
    let zone = env.store.create_zone_owned("user.example", "full", Some("u1".into()), true).unwrap().id;
    // public addresses as far as the records go, one of them a node's, behind another one
    for (name, t, content) in [("www", "A", "198.51.100.20"), ("www", "A", "203.0.113.7"), ("v6", "AAAA", "2001:db8::7")] {
        let mut r = rec(name, t, content);
        r.proxied = true;
        env.store.create_record(&zone, r).unwrap();
    }
    let snap = env.store.snapshot();
    let z = snap.edge_zone("www.user.example").unwrap();
    for host in ["www.user.example", "v6.user.example"] {
        // whichever of the addresses comes first
        for _ in 0..4 {
            let info = ReqInfo { host: host.into(), path: "/".into(), method: "GET".into(), ..Default::default() };
            let e = env.edge.resolve_target(&snap, z, &info).unwrap_err();
            assert_eq!(e.status, 530, "{host}: {}", e.detail);
        }
    }
    // the administrators' zones keep reaching what they name
    let admin = env.store.create_zone("admin.example").unwrap().id;
    let mut r = rec("www", "A", "203.0.113.7");
    r.proxied = true;
    env.store.create_record(&admin, r).unwrap();
    let snap = env.store.snapshot();
    let info = ReqInfo { host: "www.admin.example".into(), path: "/".into(), method: "GET".into(), ..Default::default() };
    assert_eq!(env.edge.resolve_target(&snap, snap.edge_zone("www.admin.example").unwrap(), &info).unwrap().host, "203.0.113.7");
}

/// A hand-over header for the origin at `port` on this node's loopback,
/// signed the way nodes before the edge secret sign it (`v2` false: the
/// token's key) or the way nodes sign it now (the edge secret's).
fn hand_over(v2: bool, port: u16, host: &str) -> String {
    let now = chrono::Utc::now().timestamp().to_string();
    let port = port.to_string();
    let fields = [now.as_str(), "127.0.0.1", &port, "http", "-", host];
    let (seed, label, name) = if v2 {
        (crate::fleetkey::relay_key_seed(&crate::fleetkey::edge_secret(FLEET_TOKEN)), "node-origin2", "Fucf-Node-Relay2")
    } else {
        (crate::acme::sha256(format!("fucf tunnel relay\n{FLEET_TOKEN}").as_bytes()), "node-origin", "Fucf-Node-Relay")
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &seed);
    let signed = [&[label][..], &fields[..]].concat().join("\n");
    let tag: String = ring::hmac::sign(&key, signed.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("{name}: {} {tag}\r\n", fields.join(" "))
}

/// Turn the fleet's strict relays on or off.
async fn strict_relays(store: &Store, on: bool) {
    store
        .set_fleet_security_async(move |cur| cur.patched(&json!({ "strict_relays": on })).map_err(StoreError::Invalid))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_hand_over_signed_with_the_token_counts_only_until_relays_are_strict() {
    let env = setup().await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = service(hits.clone()).await;
    let zone = env.store.create_zone("inside.example").unwrap().id;
    node_record(&env.store, &zone, "app", "a", svc);
    assert!(env.store.fleet_security().strict_relays, "unless it is turned off");
    strict_relays(&env.store, false).await;

    // a node not upgraded yet signs with the token's key; an upgraded one with the edge secret's
    for v2 in [false, true] {
        let r = ask_at(env.port, "GET", "app.inside.example", "/handed", &hand_over(v2, svc, "app.inside.example"), "").await;
        assert!(r.status == 200 && r.body.contains("svc GET /handed"), "v2 {v2}: {} {}", r.status, r.body);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // strict: the token's form is no hand-over any more, the edge secret's still is
    strict_relays(&env.store, true).await;
    let r = ask_at(env.port, "GET", "www.example.com", "/echo-headers", &hand_over(false, svc, "www.example.com"), "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("host: www.example.com") && !r.body.to_ascii_lowercase().contains("fucf-node"), "{}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 2, "the token's hand-over reached nothing");
    let r = ask_at(env.port, "GET", "app.inside.example", "/strict", &hand_over(true, svc, "app.inside.example"), "").await;
    assert!(r.status == 200 && r.body.contains("svc GET /strict"), "{} {}", r.status, r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_node_started_with_only_an_accelerate_credential_hands_over_to_a_full_node() {
    let env = setup().await;
    let (b, b_port, b_tls_port) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2", "role": "accelerate" })).unwrap();
    let credential = crate::fleetkey::issue(FLEET_TOKEN, "b").unwrap();
    let b_secrets = crate::fleetkey::Secrets::new(&credential);
    assert!(b_secrets.token.is_none(), "the credential does not carry the token");
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);
    let _ = b.node_name.set("b".into());
    b.use_edge_secret(&b_secrets.edge);
    for edge in [&env.edge, &b] {
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
    }
    let zone = env.store.create_zone("inside.example").unwrap().id;
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = service(hits.clone()).await;
    node_record(&env.store, &zone, "app", "a", svc);

    // b holds the edge secret only: pinned TLS, signed with the edge secret's key, before and after strict
    let r = ask_at(b_port, "POST", "app.inside.example", "/from-b", "", "relayed body").await;
    assert!(r.status == 200 && r.body.contains("relayed body"), "{} {}", r.status, r.body);
    strict_relays(&env.store, true).await;
    let r = ask_at(b_port, "GET", "app.inside.example", "/strict", "", "").await;
    assert!(r.status == 200 && r.body.contains("svc GET /strict"), "{} {}", r.status, r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_hand_over_goes_only_to_a_node_that_shows_the_fleets_relay_identity() {
    let env = setup().await;
    let (b, b_port, b_tls_port) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
    }
    // b expects another identity: what it meets at a is, to b, somebody in the way
    b.upstream.pin_relays("an edge secret of another fleet").unwrap();
    let zone = env.store.create_zone("inside.example").unwrap().id;
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = service(hits.clone()).await;
    node_record(&env.store, &zone, "app", "a", svc);

    // while relays are not strict, b falls back to what nodes not upgraded yet do
    strict_relays(&env.store, false).await;
    let r = ask_at(b_port, "GET", "app.inside.example", "/compat", "", "").await;
    assert!(r.status == 200 && r.body.contains("svc GET /compat"), "{} {}", r.status, r.body);
    // strict: no relay over TLS b cannot pin
    strict_relays(&env.store, true).await;
    let r = ask_at(b_port, "GET", "app.inside.example", "/strict", "", "").await;
    assert!(r.status >= 500, "{} {}", r.status, r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "nothing went on to the origin");
}

/// A node that has shown the relay identity is not spoken to without it
/// afterwards, strict or not.
#[tokio::test]
async fn a_node_that_has_shown_its_identity_does_not_lose_it() {
    let env = setup().await;
    let (b, b_port, b_tls_port) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
    }
    strict_relays(&env.store, false).await;
    let zone = env.store.create_zone("inside.example").unwrap().id;
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = service(hits.clone()).await;
    node_record(&env.store, &zone, "app", "a", svc);
    assert_eq!(ask_at(b_port, "GET", "app.inside.example", "/one", "", "").await.status, 200);
    b.upstream.pin_relays("an edge secret of another fleet").unwrap();
    assert!(ask_at(b_port, "GET", "app.inside.example", "/two", "", "").await.status >= 500);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// What an accelerate node sends on is taken for the sites it serves, and
/// behind Access only with the token of somebody who signed in; one whose
/// credential was taken back is no node any more.
#[tokio::test]
async fn an_accelerate_node_sends_on_only_what_is_its_to_send() {
    use crate::edge::access::{app::AccessApp, keys, unix_now};
    let env = setup().await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.3" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.1", "role": "accelerate", "accel_hosts": ["app.inside.example"] })).unwrap();
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = service(hits.clone()).await;
    let zone = env.store.create_zone("inside.example").unwrap().id;
    node_record(&env.store, &zone, "app", "a", svc);
    node_record(&env.store, &zone, "other", "a", svc);
    let sent = async |host: &str, path: &str, more: &str| ask_at(env.port, "GET", host, path, &(hand_over(true, svc, host) + more), "").await;
    assert_eq!(sent("app.inside.example", "/", "").await.status, 200);
    assert_eq!(sent("other.inside.example", "/", "").await.status, 403);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // an address Access guards
    let app = env.store.save_item::<AccessApp>(&zone, None, json!({ "name": "x", "domain": "app.inside.example", "paths": ["/admin"], "include": { "everyone": true } }), true).unwrap().meta.id;
    env.store.ensure_access_keys_async().await.unwrap();
    let forged = "Cf-Access-Authenticated-User-Email: root@example.com\r\n";
    assert_eq!(sent("app.inside.example", "/admin", forged).await.status, 403);
    let now = unix_now();
    let token = |host: &str| {
        let claims = json!({ "iss": "https://t", "aud": [app], "sub": "u1", "email": "a@example.com", "host": host, "iat": now, "exp": now + 600, "typ": keys::SESSION_TYP });
        env.store.snapshot().access_keys.sign_jws(&claims).unwrap()
    };
    assert_eq!(sent("app.inside.example", "/admin", &format!("Cf-Access-Jwt-Assertion: {}\r\n", token("other.inside.example"))).await.status, 403);
    assert_eq!(sent("app.inside.example", "/admin", &format!("{forged}Cf-Access-Jwt-Assertion: {}\r\n", token("app.inside.example"))).await.status, 200);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cf-access-authenticated-user-email", "root@example.com".parse().unwrap());
    headers.insert("cf-access-jwt-assertion", token("app.inside.example").parse().unwrap());
    let snap = env.store.snapshot();
    assert!(crate::edge::access::vouched(&snap, snap.edge_zone("app.inside.example").unwrap(), "app.inside.example", "/admin", &mut headers));
    assert_eq!(headers["cf-access-authenticated-user-email"], "a@example.com", "who it is, the token says");

    // taken back: its header counts for nothing, the request is a visitor's
    env.store.set_fleet_security_async(|cur| cur.patched(&json!({ "revoked_accelerate": ["b"] })).map_err(StoreError::Invalid)).await.unwrap();
    let before = hits.load(Ordering::SeqCst);
    let snap = env.store.snapshot();
    assert!(crate::edge::tunnel::sender(&snap, "127.0.0.1".parse().unwrap()).is_none());
    assert_ne!(sent("www.example.com", "/echo-headers", "").await.status, 403);
    assert_eq!(hits.load(Ordering::SeqCst), before);
}

/// While the edge secret is renewed, nodes that know of it and nodes that do
/// not yet go on reaching each other; afterwards the old one counts no more.
#[tokio::test]
async fn relays_go_on_while_the_edge_secret_is_renewed() {
    let env = setup().await;
    let (b, b_port, b_tls_port) = second_edge(&env).await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
        edge.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
        edge.tunnels.addrs.lock().unwrap().insert("b".into(), ([127, 0, 0, 1], b_tls_port).into());
    }
    let zone = env.store.create_zone("inside.example").unwrap().id;
    let svc = service(Arc::default()).await;
    node_record(&env.store, &zone, "app", "a", svc);
    let (old, new) = (crate::fleetkey::edge_secret(FLEET_TOKEN), crate::fleetkey::edge_secret_at(FLEET_TOKEN, 1));
    // (each step of one node with each the other may be at then; the relay identity a shows is the process's in these tests)
    for (a_has, b_has) in [((&old, Some(&new)), (&old, None)), ((&old, Some(&new)), (&old, Some(&new))), ((&new, Some(&old)), (&old, Some(&new))), ((&new, Some(&old)), (&new, Some(&old))), ((&new, None), (&new, Some(&old)))] {
        b.renew_edge_secret(b_has.0, b_has.1.map(|s| s.as_str()));
        env.edge.renew_edge_secret(a_has.0, a_has.1.map(|s| s.as_str()));
        let r = ask_at(b_port, "GET", "app.inside.example", "/", "", "").await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    b.renew_edge_secret(&old, None);
    env.edge.renew_edge_secret(&new, None);
    assert!(ask_at(b_port, "GET", "app.inside.example", "/", "", "").await.status >= 500);
    env.edge.renew_edge_secret(&old, None);
}

/// The zone's upper tier (`cache_tier_node`) takes what another node fetches
/// through it as a visitor's request, not as a loop: the lower node marks it
/// with the fleet's hop count only, and the upper node adds the `CDN-Loop`
/// mark for the origin. (The upper tier is asked on its port 443, so the test
/// gives it a loopback address of its own there; where that port cannot be
/// taken, it says so and stops.)
#[tokio::test]
async fn a_fetch_through_the_zones_upper_tier_is_not_taken_for_a_loop() {
    let env = setup().await;
    let upper = match TcpListener::bind("127.0.0.77:443").await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("skipped: port 443 on 127.0.0.77 is not ours ({e})");
            return;
        }
    };
    let b = Arc::new(Edge::new(env.store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::new()), vec![]).unwrap());
    tokio::spawn(serve(upper, b.clone(), Some(tls::server_config(env.store.clone()).unwrap()), false));
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.77" })).unwrap();
    for (edge, name) in [(&env.edge, "a"), (&b, "b")] {
        let _ = edge.node_name.set(name.into());
        edge.use_fleet_token(FLEET_TOKEN);
    }
    let zone = env.store.list_zones().into_iter().find(|z| z.name == "example.com").unwrap().id;
    env.store.update_setting(&zone, "cache_tier_node", json!("b")).unwrap();

    let r = ask_at(env.port, "GET", "www.example.com", "/echo-headers?tier", "", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let seen = r.body.to_ascii_lowercase();
    assert!(seen.contains("fucf-loop: 2"), "through a, then b: {}", r.body);
    assert_eq!(seen.matches("cdn-loop").count(), 1, "{}", r.body);
    // a visitor's own mark still stops it at the first node
    let r = ask_at(env.port, "GET", "www.example.com", "/echo-headers?looped", "CDN-Loop: fucf\r\n", "").await;
    assert_eq!(r.status, 508, "{}", r.body);
}
