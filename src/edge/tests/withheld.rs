//! An accelerate node started with its credential, holding what a peer
//! sends such a node (crate::withheld): what needs a secret it was not
//! sent is served by a full node it hands the request to; the rest it
//! serves itself.

use super::*;
use crate::edge::access::app::AccessApp;
use crate::edge::access::keys::AccessSettings;

const FLEET_TOKEN: &str = "test-only-fleet-token";
const HTML: &str = "Accept: text/html,application/xhtml+xml\r\n";

/// The accelerate node `b`: a store of its own, filled as a peer fills it
/// for its credential, and its plain-HTTP port. The full node `a` is the
/// test's edge.
async fn accelerate_node(env: &Env) -> (Arc<Edge>, Arc<Store>, u16) {
    let store = Arc::new(Store::open_ephemeral(vec![]));
    store.set_read_only(true);
    store.merge_delta_async(&env.store.export_withheld_since_async(0, None).await.unwrap()).await.unwrap();
    let b = Arc::new(Edge::new(store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::new()), vec![]).unwrap());
    let _ = b.node_name.set("b".into());
    let secrets = crate::fleetkey::Secrets::new(&crate::fleetkey::issue(FLEET_TOKEN, "b").unwrap());
    assert!(secrets.token.is_none());
    b.use_edge_secret(&secrets.edge);
    b.tunnels.addrs.lock().unwrap().insert("a".into(), ([127, 0, 0, 1], env.tls_port).into());
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = http.local_addr().unwrap().port();
    tokio::spawn(serve(http, b.clone(), None, false));
    (b, store, port)
}

async fn ask_at(port: u16, method: &str, host: &str, uri: &str, extra: &str) -> Reply {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    exchange(s, raw(method, host, uri, extra, "")).await
}

/// `path` signed with `secret` until an hour from now (see crate::edge::signedurl).
fn signed(path: &str, secret: &str) -> String {
    use base64::Engine;
    let expiry = crate::edge::signedurl::unix_now() + 3600;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let mac = ring::hmac::sign(&key, format!("{path}\n{expiry}").as_bytes());
    format!("{path}?verify={expiry}-{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.as_ref()))
}

#[tokio::test]
async fn an_accelerate_node_without_the_secrets_hands_what_needs_them_to_a_full_node() {
    let env = setup().await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2", "role": "accelerate" })).unwrap();
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);

    // a Worker with a secret, one without
    deploy(&env, "secretive", "example.com/w/secret*", "export default { fetch(r, env) { return new Response(`token=${env.API_TOKEN}`); } }");
    env.store.put_worker("secretive", None, Some([("API_TOKEN".to_string(), "test-only-secret-var".to_string())].into())).unwrap();
    deploy(&env, "plain", "example.com/w/plain*", "export default { fetch(r, env) { return new Response(`hello ${env.GREETING}`); } }");
    env.store.put_worker("plain", None, Some([("GREETING".to_string(), "there".to_string())].into())).unwrap();
    // signed URLs
    let secret = "test-only-secret-url-0123456789abcdef";
    crate::edge::signedurl::add_key(&env.store, &env.zone, serde_json::from_value(json!({ "secret": secret })).unwrap()).await.unwrap();
    crate::edge::signedurl::set_paths(&env.store, &env.zone, serde_json::from_value(json!({ "paths": ["/private/*"] })).unwrap()).await.unwrap();
    // an Access application, whose sign-ins seal with the private keys
    let settings = AccessSettings { issuer: "https://idp.example.com".into(), client_id: "fucf".into(), client_secret: "test-only-secret-access".into(), ..Default::default() };
    env.store.set_access_settings_async(move |_| Ok(settings)).await.unwrap();
    env.store.save_item::<AccessApp>(&env.zone, None, json!({ "name": "members", "domain": "example.com", "paths": ["/members"], "include": { "everyone": true } }), true).unwrap();
    // a zone whose rules give the origin a credential
    let headers = env.store.create_zone("headers.example").unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&headers, r).unwrap();
    env.store.save_item::<OriginRule>(&headers, None, json!({ "expression": "", "origin_port": env.origin_port }), true).unwrap();
    env.store.save_item::<TransformRule>(&headers, None, json!({ "expression": "", "set_request_headers": { "x-origin-auth": "test-only-secret-header" } }), true).unwrap();

    let (_b, b_store, b_port) = accelerate_node(&env).await;
    let held = serde_json::to_string(&b_store.export()).unwrap();
    assert!(!held.contains("test-only-secret"), "{held}");

    // b runs what needs no secret itself
    let r = ask_at(b_port, "GET", "example.com", "/w/plain", "").await;
    assert_eq!((r.status, r.body.as_str()), (200, "hello there"));
    // a Worker with a secret runs on a
    let r = ask_at(b_port, "GET", "example.com", "/w/secret", "").await;
    assert_eq!((r.status, r.body.as_str()), (200, "token=test-only-secret-var"));
    // the origin gets its credential, which only a holds
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-origin-auth: test-only-secret-header"), "{}", r.body);
    assert!(!r.body.contains("fucf-edge-relay2") && !r.body.contains("fucf-edge-tier2"), "the tier fetch's header goes no further: {}", r.body);
    // a signed URL is checked by a, a wrong one refused all the same
    let r = ask_at(b_port, "GET", "example.com", &signed("/private/doc", secret), "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = ask_at(b_port, "GET", "example.com", &signed("/private/doc", "test-only-another-secret-0123456789ab"), "").await;
    assert_eq!(r.status, 403, "{}", r.body);
    // a sign-in starts at a, which seals it
    let r = ask_at(b_port, "GET", "example.com", "/members", HTML).await;
    assert_eq!(r.status, 302, "{}", r.body);
    assert!(r.header("location").is_some_and(|l| l.starts_with("https://idp.example.com/cdn-cgi/access/login?request=")), "{:?}", r.header("location"));
}

#[tokio::test]
async fn a_full_node_gone_is_passed_over_from_the_next_request_on() {
    let env = setup().await;
    // 0a comes first by name, and is gone (nothing listens where it was)
    env.store.save_node(None, json!({ "name": "0a", "ipv4": "127.0.0.3" })).unwrap();
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2", "role": "accelerate" })).unwrap();
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);
    deploy(&env, "secretive", "example.com/w/secret*", "export default { fetch(r, env) { return new Response(`token=${env.API_TOKEN}`); } }");
    env.store.put_worker("secretive", None, Some([("API_TOKEN".to_string(), "test-only-secret-var".to_string())].into())).unwrap();
    let (b, _, b_port) = accelerate_node(&env).await;
    let gone = nowhere().await;
    b.tunnels.addrs.lock().unwrap().insert("0a".into(), gone);
    assert_eq!(b.full_node().map(|(n, _)| n), Some("0a".to_string()));
    // the first request finds 0a gone; the next goes to a at once
    let r = ask_at(b_port, "GET", "example.com", "/w/secret", "").await;
    assert_eq!(r.status, 502, "{}", r.body);
    assert_eq!(b.full_node().map(|(n, _)| n), Some("a".to_string()));
    let r = ask_at(b_port, "GET", "example.com", "/w/secret", "").await;
    assert_eq!((r.status, r.body.as_str()), (200, "token=test-only-secret-var"));
}

#[tokio::test]
async fn a_hand_over_counts_only_from_a_node_that_holds_the_edge_secret() {
    let env = setup().await;
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);
    // a visitor's (or any node's) word for another visitor is not taken
    let now = chrono::Utc::now().timestamp();
    let forged = format!("Fucf-Edge-Relay2: {now} 203.0.113.9 1 {}\r\n", "ab".repeat(32));
    let r = send(&env, "GET", "www.example.com", "/echo-headers", &forged, "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let seen = r.body.to_ascii_lowercase();
    assert!(!seen.contains("203.0.113.9") && !seen.contains("fucf-edge-relay2"), "{}", r.body);
}

/// Nodes `a` (the test's edge, a full node) and `b` (accelerate).
fn fleet(env: &Env) {
    env.store.save_node(None, json!({ "name": "a", "ipv4": "127.0.0.1" })).unwrap();
    env.store.save_node(None, json!({ "name": "b", "ipv4": "127.0.0.2", "role": "accelerate" })).unwrap();
    let _ = env.edge.node_name.set("a".into());
    env.edge.use_fleet_token(FLEET_TOKEN);
}

/// A zone `name` whose transform rule sets `headers` on the way to the
/// origin, every answer of it cached, `/blocked` refused by its WAF.
fn origin_header_zone(env: &Env, name: &str, headers: serde_json::Value) -> String {
    let zone = env.store.create_zone(name).unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&zone, r).unwrap();
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": env.origin_port }), true).unwrap();
    env.store.save_item::<TransformRule>(&zone, None, json!({ "expression": "", "set_request_headers": headers }), true).unwrap();
    env.store.save_item::<CacheRule>(&zone, None, json!({ "expression": "", "cache": true, "edge_ttl": 600 }), true).unwrap();
    env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "http.request.uri.path eq \"/blocked\"", "action": "block" }), true).unwrap();
    zone
}

/// An address nothing listens on.
pub(super) async fn nowhere() -> std::net::SocketAddr {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap()
}

#[tokio::test]
async fn an_accelerate_node_serves_a_zone_with_secret_origin_headers_itself_and_fetches_through_a_full_node() {
    let env = setup().await;
    fleet(&env);
    origin_header_zone(&env, "headers.example", json!({ "x-origin-auth": "test-only-secret-header" }));
    let (b, b_store, b_port) = accelerate_node(&env).await;
    assert!(!serde_json::to_string(&b_store.export()).unwrap().contains("test-only-secret"));

    // the zone's rules run here: what its WAF refuses reaches no other node
    let hits = env.hits.load(Ordering::SeqCst);
    let r = ask_at(b_port, "GET", "headers.example", "/blocked", "").await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(env.hits.load(Ordering::SeqCst), hits);
    // the origin gets its credential from the full node, the answer is cached here
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-origin-auth: test-only-secret-header"), "{}", r.body);
    assert!(!r.body.contains("fucf-edge-tier2") && !r.body.contains("fucf-edge-relay2"), "{}", r.body);
    assert!(r.body.contains("cf-connecting-ip: 127.0.0.1"), "the edge's headers as this node set them: {}", r.body);
    assert_eq!(r.header("fcf-cache-status"), Some("MISS"));
    assert!(r.header("fucf-edge-tier2-answer").is_none());
    assert_eq!(env.hits.load(Ordering::SeqCst), hits + 1);

    // a copy it has is served with no full node around
    b.tunnels.addrs.lock().unwrap().insert("a".into(), nowhere().await);
    let again = ask_at(b_port, "GET", "headers.example", "/echo-headers", "").await;
    assert_eq!((again.status, again.header("fcf-cache-status"), again.body.as_str()), (200, Some("HIT"), r.body.as_str()));
    assert_eq!(env.hits.load(Ordering::SeqCst), hits + 1);
    // what it does not have: 502, as for a hand-over
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers?other", "").await;
    assert_eq!(r.status, 502, "{}", r.body);
    assert_eq!(env.hits.load(Ordering::SeqCst), hits + 1);
}

#[tokio::test]
async fn a_tier_fetch_counts_only_from_a_node_with_the_edge_secret_and_never_comes_back() {
    let env = setup().await;
    fleet(&env);
    let zone = origin_header_zone(&env, "headers.example", json!({ "x-origin-auth": "test-only-secret-header" }));
    let (b, _, b_port) = accelerate_node(&env).await;
    let now = chrono::Utc::now().timestamp().to_string();
    let forged = format!("Fucf-Edge-Tier2: {now} 203.0.113.9 1 {zone} - {}\r\n", "ab".repeat(32));

    // a visitor's word: the full node runs the visitor's pipeline (its WAF), the header goes no further
    let r = send(&env, "GET", "headers.example", "/blocked", &forged, "").await;
    assert_eq!(r.status, 403, "{}", r.body);
    let r = send(&env, "GET", "headers.example", "/echo-headers?direct", &forged, "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.header("fucf-edge-tier2-answer").is_none());
    let seen = r.body.to_ascii_lowercase();
    assert!(!seen.contains("fucf-edge-tier2") && !seen.contains("203.0.113.9"), "{}", r.body);
    // the zone's upper tier is now the accelerate node itself (where nothing answers
    // HTTPS here): the full node's visitors go there, its tier fetches never do
    env.store.update_setting(&zone, "cache_tier_node", json!("b")).unwrap();
    // 521 when nothing listens there; 525 when, on a busy test machine, something else
    // has taken that port by then and does not speak TLS: either way, no answer
    let upper = send(&env, "GET", "headers.example", "/echo-headers?upper", "", "").await.status;
    assert!(upper == 521 || upper == 525, "{upper}");
    // the same at the accelerate node, whose own tier fetch does the rest
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers", &forged).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-origin-auth: test-only-secret-header"), "{}", r.body);
    assert!(!r.body.contains("203.0.113.9") && !r.body.to_ascii_lowercase().contains("fucf-edge-tier2"), "{}", r.body);

    // signed with the edge secret, it is still not taken by a node without the secrets: no loop
    let key2 = b.tunnels.key2.get().unwrap();
    let signature = crate::edge::tunnel::sign(key2, &["edge-tier2", &now, "203.0.113.9", "0", &zone, "-", "GET", "headers.example", "/echo-headers?loop"]);
    let extra = format!("Fucf-Edge-Tier2: {now} 203.0.113.9 0 {zone} - {signature}\r\nCDN-Loop: fucf\r\n");
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers?loop", &extra).await;
    assert_eq!(r.status, 508, "{}", r.body);
    assert!(r.header("fucf-edge-tier2-answer").is_none());
}

#[tokio::test]
async fn a_full_node_that_does_not_know_tier_fetches_gets_the_request_whole() {
    let env = setup().await;
    fleet(&env);
    origin_header_zone(&env, "headers.example", json!({ "x-origin-auth": "test-only-secret-header" }));
    let (b, _, b_port) = accelerate_node(&env).await;
    env.edge.tunnels.tier_unknown.store(true, Ordering::Relaxed);
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-origin-auth: test-only-secret-header"), "{}", r.body);
    assert!(!r.body.to_ascii_lowercase().contains("fucf-edge"), "{}", r.body);
    // and the next ones go to it whole straight away, for a while
    assert!(b.tier_declined_by("a"));
    let r = ask_at(b_port, "GET", "headers.example", "/echo-headers", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-origin-auth: test-only-secret-header"), "{}", r.body);
}

#[tokio::test]
async fn headers_the_zone_says_are_no_secret_are_sent_and_need_no_full_node() {
    let env = setup().await;
    fleet(&env);
    let mixed = origin_header_zone(&env, "mixed.example", json!({ "x-origin-auth": "test-only-secret-header", "x-tenant": "acme" }));
    env.store.update_setting(&mixed, "non_secret_request_headers", json!(["X-Tenant"])).unwrap();
    let open = origin_header_zone(&env, "open.example", json!({ "x-tenant": "acme" }));
    let too_many: Vec<String> = (0..65).map(|i| format!("x-h{i}")).collect();
    for bad in [json!(["x tenant"]), json!(["x-tenant", "X-Tenant"]), json!([""]), json!(["x-tenant:"]), json!(too_many), json!("x-tenant")] {
        assert!(env.store.update_setting(&open, "non_secret_request_headers", bad.clone()).is_err(), "{bad}");
    }
    env.store.update_setting(&open, "non_secret_request_headers", json!(["x-tenant"])).unwrap();

    let (b, b_store, b_port) = accelerate_node(&env).await;
    let held = serde_json::to_string(&b_store.export()).unwrap();
    assert!(!held.contains("test-only-secret") && held.contains("acme"), "{held}");
    let snap = b_store.snapshot();
    let needs = |name: &str| crate::withheld::withheld_origin_headers(&snap.zones[name].transforms, &snap.zones[name].zone.settings.non_secret_request_headers);
    assert!(needs("mixed.example") && !needs("open.example"));

    // with no full node around, the zone whose headers are all no secret is served all the same
    let a = b.tunnels.addrs.lock().unwrap().insert("a".into(), nowhere().await).unwrap();
    let r = ask_at(b_port, "GET", "open.example", "/echo-headers", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-tenant: acme"), "{}", r.body);
    assert_eq!(ask_at(b_port, "GET", "mixed.example", "/echo-headers", "").await.status, 502);
    // the other one still needs it: the value this node holds goes along with the one it lacks
    b.tunnels.addrs.lock().unwrap().insert("a".into(), a);
    let r = ask_at(b_port, "GET", "mixed.example", "/echo-headers", "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-tenant: acme") && r.body.contains("x-origin-auth: test-only-secret-header"), "{}", r.body);
}
