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
    assert!(!r.body.contains("fucf-edge-relay2"), "the hand-over's header goes no further: {}", r.body);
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
