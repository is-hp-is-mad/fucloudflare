//! Access end to end: the edge, the test origin and an identity provider
//! of the test's own (discovery, keys, token and userinfo endpoints), with
//! sign-ins run the way a browser runs them.

use super::*;
use crate::edge::access::app::AccessApp;
use crate::edge::access::keys::{b64, AccessSettings, SESSION_TYP};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::Value;
use std::collections::HashMap;

const TEAM: &str = "team.example.com";
const CLIENT: &str = "fucf-access";
const HTML: &str = "Accept: text/html,application/xhtml+xml\r\n";

/// What the test provider hands out for one code: the token answer, and
/// the PKCE challenge the code was issued for.
type Codes = Arc<std::sync::Mutex<HashMap<String, (Value, String)>>>;

struct Provider {
    issuer: String,
    key: EcdsaKeyPair,
    codes: Codes,
    /// Userinfo answers by access token.
    userinfo: Arc<std::sync::Mutex<HashMap<String, Value>>>,
    /// How often the token endpoint was asked.
    asked: Arc<AtomicUsize>,
    /// How long the token endpoint takes to answer, in milliseconds.
    slow_ms: Arc<std::sync::atomic::AtomicU64>,
    /// What the token endpoint answers instead of looking at the code, when set.
    refusal: Arc<std::sync::Mutex<Option<(u16, Value)>>>,
}

impl Provider {
    /// An ID token signed with the provider's key.
    fn id_token(&self, claims: &Value) -> String {
        let input = format!("{}.{}", b64(br#"{"alg":"ES256","kid":"p1","typ":"JWT"}"#), b64(claims.to_string().as_bytes()));
        let sig = self.key.sign(&ring::rand::SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", b64(sig.as_ref()))
    }

    /// The claims of a good ID token for `nonce`.
    fn claims(&self, nonce: &str, email: &str) -> Value {
        let now = crate::edge::access::unix_now();
        json!({ "iss": self.issuer, "aud": CLIENT, "sub": format!("sub-{email}"), "email": email, "email_verified": true, "name": "Test User", "groups": ["staff"], "exp": now + 300, "iat": now, "nonce": nonce })
    }

    fn issue(&self, code: &str, answer: Value, challenge: &str) {
        self.codes.lock().unwrap().insert(code.to_string(), (answer, challenge.to_string()));
    }
}

fn form_param(body: &str, name: &str) -> Option<String> {
    body.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == name).then(|| percent_encoding::percent_decode_str(&v.replace('+', " ")).decode_utf8_lossy().into_owned())
    })
}

async fn provider() -> Provider {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let p = key.public_key().as_ref().to_vec();
    let jwks = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "p1", "use": "sig", "x": b64(&p[1..33]), "y": b64(&p[33..]) }] });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let codes: Codes = Default::default();
    let userinfo: Arc<std::sync::Mutex<HashMap<String, Value>>> = Default::default();
    let discovery = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "end_session_endpoint": format!("{issuer}/logout"),
    });
    let (c, u) = (codes.clone(), userinfo.clone());
    let asked: Arc<AtomicUsize> = Default::default();
    let slow_ms: Arc<std::sync::atomic::AtomicU64> = Default::default();
    let refusal: Arc<std::sync::Mutex<Option<(u16, Value)>>> = Default::default();
    let (a, slow, said) = (asked.clone(), slow_ms.clone(), refusal.clone());
    let app = axum::Router::new()
        .route("/.well-known/openid-configuration", axum::routing::get(move || async move { axum::Json(discovery) }))
        .route("/jwks", axum::routing::get(move || async move { axum::Json(jwks) }))
        .route(
            "/token",
            axum::routing::post(move |body: String| async move {
                use axum::response::IntoResponse;
                let refuse = || (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({ "error": "invalid_grant", "error_description": "invalid or expired code" }))).into_response();
                a.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(slow.load(Ordering::SeqCst))).await;
                if let Some((status, answer)) = said.lock().unwrap().clone() {
                    return (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(answer)).into_response();
                }
                let code = form_param(&body, "code").unwrap_or_default();
                let Some((answer, challenge)) = c.lock().unwrap().remove(&code) else { return refuse() };
                let verifier = form_param(&body, "code_verifier").unwrap_or_default();
                let made = b64(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
                let right = made == challenge
                    && form_param(&body, "client_id").as_deref() == Some(CLIENT)
                    && form_param(&body, "redirect_uri").as_deref() == Some(&format!("https://{TEAM}/cdn-cgi/access/callback"));
                if !right {
                    return refuse();
                }
                axum::Json(answer).into_response()
            }),
        )
        .route(
            "/userinfo",
            axum::routing::get(move |headers: axum::http::HeaderMap| async move {
                use axum::response::IntoResponse;
                let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default().to_string();
                match u.lock().unwrap().get(&token) {
                    Some(v) => axum::Json(v.clone()).into_response(),
                    None => axum::http::StatusCode::UNAUTHORIZED.into_response(),
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Provider { issuer, key, codes, userinfo, asked, slow_ms, refusal }
}

/// The test environment with Access set up: the provider, the settings,
/// and one application on example.com.
async fn setup_access(app: Value) -> (Env, Provider, String) {
    let env = setup().await;
    let p = provider().await;
    let s = AccessSettings { team_host: TEAM.into(), issuer: p.issuer.clone(), client_id: CLIENT.into(), client_secret: "test-client-secret".into(), ..Default::default() };
    env.store.set_access_settings_async(move |_| Ok(s)).await.unwrap();
    let id = env.store.save_item::<AccessApp>(&env.zone, None, app, true).unwrap().meta.id;
    (env, p, id)
}

fn admin_app() -> Value {
    json!({ "name": "admin", "domain": "example.com", "paths": ["/admin", "/echo-headers"], "include": { "email_domains": ["example.com"] }, "exclude": { "emails": ["mallory@example.com"] } })
}

fn set_cookies(r: &Reply) -> Vec<String> {
    r.head.lines().filter_map(|l| l.split_once(':')).filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).map(|(_, v)| v.trim().to_string()).collect()
}

/// The value of cookie `name` that a reply sets.
fn cookie_set(r: &Reply, name: &str) -> Option<String> {
    set_cookies(r).into_iter().find_map(|c| c.split(';').next()?.trim().strip_prefix(&format!("{name}=")).map(str::to_string))
}

fn query_of(url: &str, name: &str) -> String {
    form_param(url.split_once('?').map(|(_, q)| q).unwrap_or(""), name).unwrap_or_default()
}

/// `https://host/path?query` as (host, path and query).
fn split_url(url: &str) -> (String, String) {
    let rest = url.strip_prefix("https://").expect("an https URL");
    let (host, path) = rest.split_once('/').unwrap();
    (host.to_string(), format!("/{path}"))
}

/// What a sign-in got to: the provider's authorize URL and the flow cookie
/// (`name=value`), from a page load of `path` on `host`.
async fn start(env: &Env, host: &str, path: &str) -> (String, String) {
    let r = send(env, "GET", host, path, HTML, "").await;
    assert_eq!(r.status, 302, "{path}: {}", r.head);
    let login = r.header("location").unwrap().to_string();
    let (team, login_path) = split_url(&login);
    assert_eq!(team, TEAM);
    assert!(login_path.starts_with("/cdn-cgi/access/login?request="), "{login}");
    let r = get(env, TEAM, &login_path).await;
    assert_eq!(r.status, 302, "{}", r.body);
    let flow = set_cookies(&r).into_iter().find(|c| c.starts_with("fucf_access_flow_")).expect("a flow cookie");
    assert!(flow.contains("HttpOnly") && flow.contains("Secure") && flow.contains("SameSite=Lax") && flow.contains("Path=/cdn-cgi/access/"), "{flow}");
    (r.header("location").unwrap().to_string(), flow.split(';').next().unwrap().to_string())
}

/// The callback with what the provider answers for this sign-in; the reply.
async fn finish(env: &Env, p: &Provider, authorize: &str, flow: &str, answer: Value) -> Reply {
    let code = format!("code-{}", uuid::Uuid::new_v4().simple());
    p.issue(&code, answer, &query_of(authorize, "code_challenge"));
    let state = query_of(authorize, "state");
    let path = format!("/cdn-cgi/access/callback?code={code}&state={}", percent_encoding::utf8_percent_encode(&state, percent_encoding::NON_ALPHANUMERIC));
    send(env, "GET", TEAM, &path, &format!("Cookie: {flow}\r\n"), "").await
}

/// A whole sign-in as `email` to `path` on example.com: the session cookie.
async fn sign_in(env: &Env, p: &Provider, path: &str, email: &str) -> String {
    let (authorize, flow) = start(env, "example.com", path).await;
    let nonce = query_of(&authorize, "nonce");
    let r = finish(env, p, &authorize, &flow, json!({ "access_token": format!("at-{email}"), "token_type": "Bearer", "id_token": p.id_token(&p.claims(&nonce, email)) })).await;
    assert_eq!(r.status, 302, "{}", r.body);
    let (host, back) = split_url(r.header("location").unwrap());
    assert_eq!(host, "example.com");
    let r = get(env, "example.com", &back).await;
    assert_eq!(r.status, 302, "{}", r.body);
    assert_eq!(r.header("location"), Some(path));
    cookie_set(&r, "fucf_access").expect("the session cookie")
}

#[tokio::test]
async fn a_sign_in_runs_to_the_provider_and_back_and_the_origin_hears_who_signed_in() {
    let (env, p, app_id) = setup_access(admin_app()).await;

    let (authorize, flow) = start(&env, "example.com", "/admin/page?x=1").await;
    // the provider is asked by the book: code flow, PKCE, state and nonce, our redirect
    assert!(authorize.starts_with(&format!("{}/authorize?", p.issuer)), "{authorize}");
    assert_eq!(query_of(&authorize, "response_type"), "code");
    assert_eq!(query_of(&authorize, "client_id"), CLIENT);
    assert_eq!(query_of(&authorize, "redirect_uri"), format!("https://{TEAM}/cdn-cgi/access/callback"));
    assert_eq!(query_of(&authorize, "scope"), "openid email profile");
    assert_eq!(query_of(&authorize, "code_challenge_method"), "S256");
    assert!(!query_of(&authorize, "nonce").is_empty() && !query_of(&authorize, "state").is_empty());
    assert!(!authorize.contains("test-client-secret"));

    let nonce = query_of(&authorize, "nonce");
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at", "id_token": p.id_token(&p.claims(&nonce, "Alice@Example.com")) })).await;
    assert_eq!(r.status, 302, "{}", r.body);
    assert!(set_cookies(&r).iter().any(|c| c.starts_with("fucf_access_flow_") && c.contains("Max-Age=0")), "the flow cookie goes");
    let grant_url = r.header("location").unwrap().to_string();
    assert!(grant_url.starts_with("https://example.com/cdn-cgi/access/authorized?grant="), "{grant_url}");
    let (_, back) = split_url(&grant_url);
    let r = get(&env, "example.com", &back).await;
    assert_eq!((r.status, r.header("location")), (302, Some("/admin/page?x=1")), "{}", r.body);
    let set = set_cookies(&r).into_iter().find(|c| c.starts_with("fucf_access=")).unwrap();
    for part in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=86400"] {
        assert!(set.split(';').any(|p| p.trim() == part), "{part} in {set}");
    }
    assert!(!set.to_ascii_lowercase().contains("domain="), "host-only: {set}");
    let session = cookie_set(&r, "fucf_access").unwrap();
    // the same grant once more (a reload): on to the page it was for, and no second session
    let r = get(&env, "example.com", &back).await;
    assert_eq!((r.status, r.header("location")), (302, Some("/admin/page?x=1")), "{}", r.body);
    assert!(set_cookies(&r).is_empty(), "a grant opens one session: {}", r.head);

    // signed in: the origin gets who it is, never the visitor's own claims or our cookie
    let hits = env.hits.load(Ordering::SeqCst);
    let r = send(&env, "GET", "example.com", "/echo-headers", &format!("Cookie: a=1; fucf_access={session}; b=2\r\nCf-Access-Authenticated-User-Email: root@example.com\r\nCf-Access-Client-Id: forged\r\n"), "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(env.hits.load(Ordering::SeqCst), hits + 1);
    assert!(r.body.contains("cf-access-authenticated-user-email: alice@example.com"), "{}", r.body);
    assert!(r.body.contains(&format!("cf-access-jwt-assertion: {session}")), "{}", r.body);
    assert!(r.body.contains("cookie: a=1; b=2"), "{}", r.body);
    assert!(!r.body.contains("root@example.com") && !r.body.contains("forged") && !r.body.contains("fucf_access="), "{}", r.body);
    // and the assertion checks out against the published keys
    let r = get(&env, "www.example.com", "/cdn-cgi/access/certs").await;
    assert_eq!(r.status, 200);
    let jwks: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(jwks["keys"][0]["alg"], "ES256");
    assert!(!r.body.contains("pkcs8") && !r.body.contains("\"d\""), "no private key: {}", r.body);
    let claims = env.store.snapshot().access_keys.verify_jws(&session, crate::edge::access::unix_now()).unwrap();
    assert_eq!((claims["email"].clone(), claims["host"].clone(), claims["typ"].clone()), (json!("alice@example.com"), json!("example.com"), json!(SESSION_TYP)));
    assert_eq!(claims["aud"], json!([app_id]));

    // the identity, for the site's own scripts
    let r = send(&env, "GET", "example.com", "/cdn-cgi/access/get-identity", &format!("Cookie: fucf_access={session}\r\n"), "").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let id: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!((id["email"].clone(), id["name"].clone(), id["groups"].clone()), (json!("alice@example.com"), json!("Test User"), json!(["staff"])));
    assert_eq!(get(&env, "example.com", "/cdn-cgi/access/get-identity").await.status, 401);
    let r = send(&env, "GET", "www.example.com", "/cdn-cgi/access/get-identity", &format!("Cookie: fucf_access={session}\r\n"), "").await;
    assert_eq!(r.status, 401, "a cookie of one host says nothing on another");

    // signing out clears the cookie, and offers the provider's sign-out
    let r = get(&env, "example.com", "/cdn-cgi/access/logout").await;
    assert_eq!(r.status, 200);
    assert!(set_cookies(&r).iter().any(|c| c.starts_with("fucf_access=;") && c.contains("Max-Age=0")), "{}", r.head);
    assert!(r.body.contains(&format!("{}/logout?client_id=", p.issuer)), "{}", r.body);

    // an ID token without an e-mail address: /userinfo fills it in
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let mut claims = p.claims(&query_of(&authorize, "nonce"), "x@example.com");
    claims.as_object_mut().unwrap().remove("email");
    p.userinfo.lock().unwrap().insert("at-ui".into(), json!({ "sub": claims["sub"], "email": "bob@example.com", "email_verified": true }));
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at-ui", "id_token": p.id_token(&claims) })).await;
    assert_eq!(r.status, 302, "{}", r.body);
    // no ID token at all: /userinfo says who it is
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    p.userinfo.lock().unwrap().insert("at-only".into(), json!({ "sub": "u-only", "email": "carol@example.com", "email_verified": true }));
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at-only" })).await;
    assert_eq!(r.status, 302, "{}", r.body);
    // an address the provider does not say it checked matches no rule on addresses
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    p.userinfo.lock().unwrap().insert("at-unsaid".into(), json!({ "sub": "u-unsaid", "email": "dave@example.com" }));
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at-unsaid" })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let mut claims = p.claims(&query_of(&authorize, "nonce"), "erin@example.com");
    claims.as_object_mut().unwrap().remove("email_verified");
    let r = finish(&env, &p, &authorize, &flow, json!({ "id_token": p.id_token(&claims) })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    // ... unless /userinfo says it checked that same address
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let mut claims = p.claims(&query_of(&authorize, "nonce"), "erin@example.com");
    claims.as_object_mut().unwrap().remove("email_verified");
    p.userinfo.lock().unwrap().insert("at-erin".into(), json!({ "sub": claims["sub"], "email": "erin@example.com", "email_verified": true }));
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at-erin", "id_token": p.id_token(&claims) })).await;
    assert_eq!(r.status, 302, "{}", r.body);
    // ... and not when it says so of another address
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let mut claims = p.claims(&query_of(&authorize, "nonce"), "erin@example.com");
    claims.as_object_mut().unwrap().remove("email_verified");
    p.userinfo.lock().unwrap().insert("at-other".into(), json!({ "sub": claims["sub"], "email": "frank@elsewhere.test", "email_verified": true }));
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at-other", "id_token": p.id_token(&claims) })).await;
    assert_eq!(r.status, 403, "{}", r.body);
}

#[tokio::test]
async fn without_a_cookie_page_loads_are_sent_to_sign_in_and_everything_else_gets_401() {
    let (env, _p, _) = setup_access(admin_app()).await;
    let hits = env.hits.load(Ordering::SeqCst);
    let r = send(&env, "GET", "example.com", "/admin", HTML, "").await;
    assert_eq!(r.status, 302);
    assert!(r.header("location").unwrap().starts_with(&format!("https://{TEAM}/cdn-cgi/access/login?request=")));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(send(&env, "HEAD", "example.com", "/admin", "Sec-Fetch-Mode: navigate\r\n", "").await.status, 302);
    for (method, extra) in [
        ("GET", "Accept: application/json\r\n"),
        ("GET", ""),
        ("POST", HTML),
        ("PUT", "Accept: application/json\r\n"),
        ("DELETE", ""),
        ("GET", "Accept: text/html\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"),
    ] {
        let r = send(&env, method, "example.com", "/admin/api", extra, if method == "GET" || method == "DELETE" { "" } else { "{}" }).await;
        assert_eq!(r.status, 401, "{method} {extra}: {}", r.head);
        assert!(r.header("location").is_none());
        assert!(r.body.contains("access_required"), "{}", r.body);
    }
    // forged identities do not get anybody in
    for cookie in ["fucf_access=garbage", "fucf_access=a.b.c", "fucf_access="] {
        assert_eq!(send(&env, "GET", "example.com", "/admin", &format!("Cookie: {cookie}\r\nAccept: application/json\r\n"), "").await.status, 401);
    }
    assert_eq!(send(&env, "GET", "example.com", "/admin", "Cf-Access-Jwt-Assertion: x\r\nCf-Access-Authenticated-User-Email: a@example.com\r\n", "").await.status, 401);
    assert_eq!(env.hits.load(Ordering::SeqCst), hits, "nothing reached the origin");
    // what no application covers is served as ever
    assert_eq!(get(&env, "example.com", "/public").await.status, 200);
    assert_eq!(get(&env, "www.example.com", "/admin").await.status, 200, "another host");
}

#[tokio::test]
async fn forged_expired_and_foreign_cookies_open_nothing() {
    let (env, p, app_id) = setup_access(admin_app()).await;
    let other = env.store.save_item::<AccessApp>(&env.zone, None, json!({ "name": "billing", "domain": "example.com", "paths": ["/billing"], "include": { "everyone": true } }), true).unwrap().meta.id;
    let session = sign_in(&env, &p, "/admin", "alice@example.com").await;
    let ask = async |path: &str, cookie: &str| send(&env, "GET", "example.com", path, &format!("Cookie: fucf_access={cookie}\r\nAccept: application/json\r\n"), "").await.status;
    assert_eq!(ask("/admin/x", &session).await, 200);
    assert_eq!(ask("/billing", &session).await, 401, "a cookie for one application does not open another");

    let ring = env.store.snapshot().access_keys.clone();
    let now = crate::edge::access::unix_now();
    let mint = |change: &dyn Fn(&mut Value)| {
        let mut c = json!({ "iss": format!("https://{TEAM}"), "aud": [app_id], "sub": "u1", "email": "alice@example.com", "app": app_id, "apps": { app_id.clone(): now + 3600 }, "host": "example.com", "iat": now, "exp": now + 3600, "typ": SESSION_TYP });
        change(&mut c);
        ring.sign_jws(&c).unwrap()
    };
    assert_eq!(ask("/admin", &mint(&|_| {})).await, 200, "the key signs what it signs");
    assert_eq!(ask("/admin", &mint(&|c| c["host"] = json!("www.example.com"))).await, 401, "another host");
    assert_eq!(ask("/admin", &mint(&|c| c["aud"] = json!([other.clone()]))).await, 401, "another application");
    assert_eq!(ask("/admin", &mint(&|c| c["exp"] = json!(now - 1))).await, 401, "expired");
    assert_eq!(ask("/admin", &mint(&|c| c["apps"] = json!({ app_id.clone(): now - 1 }))).await, 401, "its own session over");
    assert_eq!(ask("/admin", &mint(&|c| c["typ"] = json!("grant"))).await, 401, "not a session");
    assert_eq!(ask("/admin", &mint(&|c| c["sub"] = json!(""))).await, 401, "nobody");
    assert_eq!(ask("/admin", &mint(&|c| c["email"] = json!("mallory@example.com"))).await, 403, "excluded");
    // tampered: the claims changed, the signature kept
    let good = mint(&|_| {});
    let parts: Vec<&str> = good.split('.').collect();
    let evil = json!({ "iss": "x", "aud": [app_id], "sub": "root", "email": "root@example.com", "app": app_id, "host": "example.com", "iat": now, "exp": now + 99999, "typ": SESSION_TYP });
    assert_eq!(ask("/admin", &format!("{}.{}.{}", parts[0], b64(evil.to_string().as_bytes()), parts[2])).await, 401);
    // signed by a key that is not ours
    let stranger = crate::edge::access::keys::Keyring::build(Some(&crate::edge::access::keys::AccessKeys { keys: vec![crate::edge::access::keys::new_key("t".into()).unwrap()], ..Default::default() }));
    let c = env.store.snapshot().access_keys.verify_jws(&good, now).unwrap();
    assert_eq!(ask("/admin", &stranger.sign_jws(&c).unwrap()).await, 401);
    // alg none
    assert_eq!(ask("/admin", &format!("{}.{}.", b64(br#"{"alg":"none","kid":"x"}"#), parts[1])).await, 401);

    // a rotated key keeps its sessions for the grace; one rotated with no grace does not
    env.store.rotate_access_keys_async(3600).await.unwrap();
    assert_eq!(ask("/admin", &session).await, 200);
    let second = env.store.snapshot().access_keys.clone();
    let by_second = second.sign_jws(&second.verify_jws(&session, now).unwrap()).unwrap();
    assert_eq!(ask("/admin", &by_second).await, 200);
    env.store.rotate_access_keys_async(0).await.unwrap();
    assert_eq!(ask("/admin", &by_second).await, 401, "retired at once");
    assert_eq!(ask("/admin", &session).await, 200, "the first key is still in its grace");
}

#[tokio::test]
async fn states_grants_and_return_paths_cannot_be_bent() {
    let (env, p, app_id) = setup_access(admin_app()).await;
    let env = &env;
    let callback = async |q: &str, cookie: &str| {
        let extra = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
        send(env, "GET", TEAM, &format!("/cdn-cgi/access/callback?{q}"), &extra, "").await
    };
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let state = query_of(&authorize, "state");
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    // a state that was changed, one without its flow cookie, another browser's cookie
    let (body, tag) = state.split_once('.').unwrap();
    let mut bent: Value = serde_json::from_slice(&crate::edge::access::keys::unb64(body).unwrap()).unwrap();
    bent["host"] = json!("evil.example.com");
    let bent = format!("{}.{tag}", b64(bent.to_string().as_bytes()));
    assert_eq!(callback(&format!("code=c&state={}", enc(&bent)), &flow).await.status, 400);
    assert_eq!(callback(&format!("code=c&state={}", enc(&state)), "").await.status, 400, "no flow cookie");
    let (_, other_flow) = start(&env, "example.com", "/admin").await;
    let other_value = other_flow.split_once('=').unwrap().1;
    let my_name = flow.split_once('=').unwrap().0;
    assert_eq!(callback(&format!("code=c&state={}", enc(&state)), &format!("{my_name}={other_value}")).await.status, 400, "another sign-in's cookie");
    assert_eq!(callback("code=c", &flow).await.status, 400, "no state");
    // the login endpoint only on the team host, only with a request it sealed
    assert_eq!(get(&env, "example.com", "/cdn-cgi/access/login?request=x").await.status, 404);
    assert_eq!(get(&env, TEAM, "/cdn-cgi/access/login?request=x").await.status, 400);
    assert_eq!(get(&env, "example.com", &format!("/cdn-cgi/access/callback?code=c&state={}", enc(&state))).await.status, 404);
    // the provider said no
    let r = callback(&format!("error=access_denied&state={}", enc(&state)), &flow).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("access_denied"));

    // grants: sealed by us, for this host and application, fresh, back to a path of the same host
    let ring = env.store.snapshot().access_keys.clone();
    let now = crate::edge::access::unix_now();
    let grant = |host: &str, ret: &str, iat: u64| {
        let g = crate::edge::access::Grant {
            app: app_id.clone(),
            host: host.into(),
            ret: ret.into(),
            id: crate::edge::access::app::Identity { sub: "u".into(), email: "alice@example.com".into(), ..Default::default() },
            sign: None,
            iat,
            exp: iat + crate::edge::access::GRANT_SECS,
            jti: uuid::Uuid::new_v4().simple().to_string(),
        };
        format!("/cdn-cgi/access/authorized?grant={}", enc(&ring.seal(crate::edge::access::GRANT, &g).unwrap()))
    };
    let r = get(&env, "example.com", &grant("example.com", "/admin/ok", now)).await;
    assert_eq!((r.status, r.header("location")), (302, Some("/admin/ok")));
    let replayed = grant("example.com", "/admin", now);
    assert_eq!(get(&env, "www.example.com", &replayed).await.status, 400, "a grant for one host on another");
    assert_eq!(get(&env, "example.com", &grant("example.com", "/admin", now - 61)).await.status, 400, "older than a minute");
    for ret in ["//evil.example.com/", "/\\evil.example.com", "https://evil.example.com/", "evil.example.com", "/%0d%0aSet-Cookie:x=1\r\n", "/\\/evil.example.com"] {
        let r = get(&env, "example.com", &grant("example.com", ret, now)).await;
        assert_eq!(r.status, 400, "{ret:?}: {:?}", r.header("location"));
        assert!(r.header("location").is_none());
    }
    let sealed = query_of(&replayed, "grant");
    let (body, tag) = sealed.split_once('.').unwrap();
    let mut bent: Value = serde_json::from_slice(&crate::edge::access::keys::unb64(body).unwrap()).unwrap();
    bent["id"]["email"] = json!("root@example.com");
    let bent = format!("{}.{tag}", b64(bent.to_string().as_bytes()));
    assert_eq!(get(&env, "example.com", &format!("/cdn-cgi/access/authorized?grant={}", enc(&bent))).await.status, 400, "tampered");
    // a state is no grant
    assert_eq!(get(&env, "example.com", &format!("/cdn-cgi/access/authorized?grant={}", enc(&state))).await.status, 400);
    // a return path that could leave the host is never put in a sign-in
    let r = send(&env, "GET", "example.com", "//admin/x", HTML, "").await;
    assert_eq!(r.status, 302, "//admin is /admin: {}", r.head);
    let _ = p;
}

#[tokio::test]
async fn the_most_specific_application_decides_segment_by_segment() {
    let (env, _p, _) = setup_access(admin_app()).await;
    let save = |v: Value| env.store.save_item::<AccessApp>(&env.zone, None, v, true).unwrap();
    save(json!({ "name": "health", "domain": "example.com", "paths": ["/admin/healthz"], "decision": "bypass" }));
    save(json!({ "name": "vault", "domain": "example.com", "paths": ["/vault"], "decision": "deny" }));
    save(json!({ "name": "subs", "domain": "*.example.com", "decision": "deny" }));
    save(json!({ "name": "www", "domain": "www.example.com", "paths": ["/open"], "decision": "bypass" }));
    let status = async |host: &str, path: &str| send(&env, "GET", host, path, "Accept: application/json\r\n", "").await.status;
    for (path, want) in [
        ("/admin", 401),
        ("/admin/", 401),
        ("/admin/x", 401),
        ("/administrator", 200),
        ("/Admin", 401),
        ("/ADMIN/x", 401),
        ("/%2e%2e/admin", 401),
        ("/x/..%2Fadmin", 401),
        ("//admin", 401),
        ("/admin/../admin", 401),
        ("/%61dmin", 401),
        ("/admin;x=1", 401),
        ("/admin/healthz", 200),
        ("/admin/healthz/deep", 200),
        ("/admin/healthz/..%2Fsecret", 401),
        ("/vault", 403),
        ("/vault/x", 403),
        ("/public", 200),
    ] {
        let hits = env.hits.load(Ordering::SeqCst);
        let got = status("example.com", path).await;
        if want == 401 {
            // refused: by the gate, or before it by the firewall's own traversal check
            // or the edge's refusal of dot segments (400)
            assert!(got == 401 || got == 403 || got == 400, "{path}: {got}");
            assert_eq!(env.hits.load(Ordering::SeqCst), hits, "{path} reached the origin");
        } else {
            assert_eq!(got, want, "{path}");
        }
    }
    // a wildcard below the zone, and an exact host over it
    assert_eq!(status("www.example.com", "/x").await, 403);
    assert_eq!(status("www.example.com", "/open/x").await, 200);
    assert_eq!(status("WWW.Example.COM", "/x").await, 403, "hosts without regard to case");
    let r = send(&env, "GET", "www.example.com", "/x", HTML, "").await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("Access denied"));
}

#[tokio::test]
async fn protected_answers_stay_out_of_the_cache_and_policy_changes_count_at_once() {
    let (env, p, app_id) = setup_access(admin_app()).await;
    // public before it was protected: cached, then nobody unsigned gets it
    assert_eq!(get(&env, "example.com", "/later/app.js").await.header("fcf-cache-status"), Some("MISS"));
    assert_eq!(get(&env, "example.com", "/later/app.js").await.header("fcf-cache-status"), Some("HIT"));
    env.store.save_item::<AccessApp>(&env.zone, None, json!({ "name": "later", "domain": "example.com", "paths": ["/later"], "include": { "everyone": true } }), true).unwrap();
    assert_eq!(send(&env, "GET", "example.com", "/later/app.js", HTML, "").await.status, 302);
    let r = get(&env, "example.com", "/later/app.js").await;
    assert_eq!(r.status, 401);
    assert_ne!(r.header("fcf-cache-status"), Some("HIT"));

    // signed in: from the origin every time, and never kept for anybody else
    let session = sign_in(&env, &p, "/admin/cached", "alice@example.com").await;
    let hits = env.hits.load(Ordering::SeqCst);
    for _ in 0..2 {
        let r = send(&env, "GET", "example.com", "/admin/cached", &format!("Cookie: fucf_access={session}\r\n"), "").await;
        assert_eq!(r.status, 200);
        assert_ne!(r.header("fcf-cache-status"), Some("HIT"));
    }
    assert_eq!(env.hits.load(Ordering::SeqCst), hits + 2);
    assert_eq!(get(&env, "example.com", "/admin/cached").await.status, 401);

    // the policy changes: the same cookie is refused on the next request, with the account named
    let asked = format!("Cookie: fucf_access={session}\r\nAccept: text/html\r\n");
    let ok = || send(&env, "GET", "example.com", "/admin", &asked, "");
    assert_eq!(ok().await.status, 200);
    env.store.save_item::<AccessApp>(&env.zone, Some(&app_id), json!({ "exclude": { "emails": ["alice@example.com"] } }), false).unwrap();
    let r = ok().await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("alice@example.com") && r.body.contains("/cdn-cgi/access/logout"), "{}", r.body);
    env.store.save_item::<AccessApp>(&env.zone, Some(&app_id), json!({ "exclude": {} }), false).unwrap();
    assert_eq!(ok().await.status, 200);
    env.store.save_item::<AccessApp>(&env.zone, Some(&app_id), json!({ "decision": "deny" }), false).unwrap();
    assert_eq!(ok().await.status, 403);
    env.store.save_item::<AccessApp>(&env.zone, Some(&app_id), json!({ "enabled": false, "decision": "allow" }), false).unwrap();
    assert_eq!(get(&env, "example.com", "/admin").await.status, 200, "a disabled application protects nothing");
}

#[tokio::test]
async fn id_tokens_must_come_from_the_issuer_for_us_with_our_nonce() {
    let (env, p, _) = setup_access(admin_app()).await;
    let attempt = async |change: &dyn Fn(&mut Value)| {
        let (authorize, flow) = start(&env, "example.com", "/admin").await;
        let mut claims = p.claims(&query_of(&authorize, "nonce"), "alice@example.com");
        change(&mut claims);
        finish(&env, &p, &authorize, &flow, json!({ "access_token": "at", "id_token": p.id_token(&claims) })).await
    };
    assert_eq!(attempt(&|_| {}).await.status, 302);
    assert_eq!(attempt(&|c| c["aud"] = json!("someone-else")).await.status, 403, "another client's token");
    assert_eq!(attempt(&|c| c["iss"] = json!("https://evil.example.com")).await.status, 403, "another issuer");
    assert_eq!(attempt(&|c| c["nonce"] = json!("not-ours")).await.status, 403, "another sign-in's token");
    assert_eq!(attempt(&|c| c["exp"] = json!(1)).await.status, 403, "expired");
    // signed by somebody else
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let stranger = provider().await;
    let token = stranger.id_token(&p.claims(&query_of(&authorize, "nonce"), "alice@example.com"));
    assert_eq!(finish(&env, &p, &authorize, &flow, json!({ "access_token": "at", "id_token": token })).await.status, 403);
    // a code the provider does not know, or a verifier that is not the sign-in's
    let (authorize, flow) = start(&env, "example.com", "/admin").await;
    let code = "code-wrong-challenge";
    p.issue(code, json!({ "access_token": "at" }), "not-the-challenge");
    let path = format!("/cdn-cgi/access/callback?code={code}&state={}", percent_encoding::utf8_percent_encode(&query_of(&authorize, "state"), percent_encoding::NON_ALPHANUMERIC));
    // (the first such callback sends the visitor back to start over, signed in to nothing; this is one right after)
    let r = send(&env, "GET", TEAM, &path, &format!("Cookie: {flow}\r\n"), "").await;
    assert_eq!((r.status, r.header("location")), (302, Some("https://example.com/admin")), "{}", r.body);
    assert!(set_cookies(&r).iter().all(|c| !c.starts_with("fucf_access=")), "{}", r.head);
    p.issue(code, json!({ "access_token": "at" }), "not-the-challenge");
    let r = send(&env, "GET", TEAM, &path, &format!("Cookie: {flow}; fucf_access_again=1\r\n"), "").await;
    assert_eq!(r.status, 502, "{}", r.body);
    // the page says what kind of refusal it was, and nothing of the code or the provider's words
    assert!(r.body.contains("授权码无效或已过期"), "{}", r.body);
    assert!(!r.body.contains(code) && !r.body.contains("token_exchange") && !r.body.contains("invalid_grant"), "{}", r.body);
    // signed in fine, but the policy does not let the account through
    let r = attempt(&|c| c["email"] = json!("mallory@example.com")).await;
    assert_eq!(r.status, 403);
    assert!(r.body.contains("mallory@example.com") && r.body.contains("Sign out"), "{}", r.body);
    let r = attempt(&|c| c["email"] = json!("eve@elsewhere.example")).await;
    assert_eq!(r.status, 403);
    // an unverified address counts as none
    let r = attempt(&|c| c["email_verified"] = json!(false)).await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn cdn_cgi_paths_and_dot_segments_do_not_get_round_access() {
    let (env, _p, _) = setup_access(admin_app()).await;
    // a Worker on the whole host that passes everything on, headers and all
    deploy(&env, "pass", "example.com/*", "export default { fetch(request) { return fetch(request); } }");
    let forged = "Cf-Access-Authenticated-User-Email: root@example.com\r\n";
    for path in ["/cdn-cgi/../echo-headers", "/cdn-cgi/x/../../echo-headers", "/public/./echo-headers", "/cdn-cgi/%2e%2e/echo-headers", "/cdn-cgi/.%2E/admin", "/a/%2E/b"] {
        let r = send(&env, "GET", "example.com", path, forged, "").await;
        assert_eq!(r.status, 400, "{path}: {} {}", r.head, r.body);
        assert!(!r.body.contains("root@example.com"), "{path}: {}", r.body);
    }
    // an ordinary route does not take the edge's own endpoints
    let r = get(&env, "example.com", "/cdn-cgi/fucf-trace").await;
    assert!(r.status == 200 && r.body.contains("fl="), "{} {}", r.status, r.body);
    assert_eq!(get(&env, "example.com", "/cdn-cgi/nothing-here").await.status, 404);
    // one written for a /cdn-cgi/ path still runs, behind the zone's rules
    deploy(&env, "hello", "example.com/cdn-cgi/hello*", "export default { fetch(request) { return new Response('hello ' + (request.headers.get('cf-access-authenticated-user-email') || '-')); } }");
    let r = send(&env, "GET", "example.com", "/cdn-cgi/hello", forged, "").await;
    assert_eq!((r.status, r.body.as_str()), (200, "hello -"), "{}", r.head);
    env.store
        .save_item::<FirewallRule>(&env.zone, None, json!({ "expression": "starts_with(http.request.uri.path, \"/cdn-cgi/hello/blocked\")", "action": "block" }), true)
        .unwrap();
    assert_eq!(get(&env, "example.com", "/cdn-cgi/hello/blocked").await.status, 403);
}

/// `fetch(url, { cf: { cacheTtl } })` keeps nothing of a page Access guards,
/// whosever session the fetch had.
#[tokio::test]
async fn what_access_guards_is_not_for_a_workers_own_cache_either() {
    let (env, _, _) = setup_access(admin_app()).await;
    let snap = env.store.snapshot();
    for (url, guarded) in [("http://example.com/admin/x", true), ("http://example.com/admin", true), ("https://EXAMPLE.com/admin/", true), ("http://example.com/open", false), ("http://elsewhere.test/admin/x", false)] {
        assert_eq!(env.edge.guards(&snap, url), guarded, "{url}");
    }
}

#[tokio::test]
async fn a_workers_fetch_reaches_what_access_guards_only_with_its_own_visitors_session() {
    let (env, p, app_id) = setup_access(admin_app()).await;
    let snap = env.store.snapshot();
    let fetch = |parent: ReqInfo, headers: Vec<(String, String)>, path: &'static str| {
        let (edge, snap) = (env.edge.clone(), snap.clone());
        async move { edge.subrequest(&snap, &parent, "GET", &format!("http://example.com{path}"), headers, Bytes::new()).await.unwrap() }
    };
    // no session: a 401 from the edge, neither the cache nor the origin answers
    let hits = env.hits.load(Ordering::SeqCst);
    let (status, _, body) = fetch(ReqInfo::default(), vec![], "/admin/secret").await;
    assert_eq!(status, 401, "{}", String::from_utf8_lossy(&body));
    // an identity of its own making does not open it, and a forged session neither
    let forged = vec![("cf-access-jwt-assertion".to_string(), "forged".to_string()), ("cookie".to_string(), "fucf_access=forged".to_string())];
    assert_eq!(fetch(ReqInfo::default(), forged, "/admin/secret").await.0, 401);
    assert_eq!(env.hits.load(Ordering::SeqCst), hits, "the origin heard nothing");

    // the Worker's visitor signed in: the Worker reaches what they may, uncached,
    // and the origin hears the identity Access found, not one the Worker made up
    let session = sign_in(&env, &p, "/admin", "alice@example.com").await;
    let visitor = ReqInfo { host: "example.com".into(), headers: vec![("cf-access-jwt-assertion".into(), session.clone())], ..Default::default() };
    let claimed = vec![("cf-access-authenticated-user-email".to_string(), "root@example.com".to_string())];
    let (status, headers, body) = fetch(visitor.clone(), claimed, "/echo-headers").await;
    let body = String::from_utf8_lossy(&body).to_string();
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("cf-access-authenticated-user-email: alice@example.com") && !body.contains("root@example.com"), "{body}");
    assert!(headers.iter().all(|(k, v)| k != "fcf-cache-status" || v != "HIT"));
    for _ in 0..2 {
        let hits = env.hits.load(Ordering::SeqCst);
        let (status, headers, _) = fetch(visitor.clone(), vec![], "/admin/cached").await;
        assert_eq!(status, 200);
        assert!(headers.iter().all(|(k, v)| k != "fcf-cache-status" || v != "HIT"), "{headers:?}");
        assert_eq!(env.hits.load(Ordering::SeqCst), hits + 1, "from the origin every time");
    }
    // nor did the signed-in fetch leave a copy for the next one without a session
    assert_eq!(fetch(ReqInfo::default(), vec![], "/admin/cached").await.0, 401);
    // the session as a cookie of the fetch itself does the same
    let cookie = vec![("cookie".to_string(), format!("fucf_access={session}"))];
    assert_eq!(fetch(ReqInfo::default(), cookie, "/admin/x").await.0, 200);

    // an account the policy now excludes: 403, never the page
    env.store.save_item::<AccessApp>(&env.zone, Some(&app_id), json!({ "exclude": { "emails": ["alice@example.com"] } }), false).unwrap();
    let (edge, snap) = (env.edge.clone(), env.store.snapshot());
    let (status, _, _) = edge.subrequest(&snap, &visitor, "GET", "http://example.com/admin/x", vec![], Bytes::new()).await.unwrap();
    assert_eq!(status, 403);
}

/// The callback of a sign-in under way: its path, and what the provider
/// will answer for its code (a good sign-in as `email`).
fn callback_for(p: &Provider, authorize: &str, email: &str) -> String {
    let code = format!("code-{}", uuid::Uuid::new_v4().simple());
    let nonce = query_of(authorize, "nonce");
    p.issue(&code, json!({ "access_token": format!("at-{email}"), "token_type": "Bearer", "id_token": p.id_token(&p.claims(&nonce, email)) }), &query_of(authorize, "code_challenge"));
    let state = query_of(authorize, "state");
    format!("/cdn-cgi/access/callback?code={code}&state={}", percent_encoding::utf8_percent_encode(&state, percent_encoding::NON_ALPHANUMERIC))
}

/// The session a grant's address gives (`None`: none).
async fn session_of(env: &Env, grant_url: &str) -> Option<String> {
    let (host, back) = split_url(grant_url);
    assert_eq!(host, "example.com");
    assert!(back.starts_with("/cdn-cgi/access/authorized?grant="), "{back}");
    cookie_set(&get(env, "example.com", &back).await, "fucf_access")
}

#[tokio::test]
async fn a_callback_asked_again_ends_signed_in_and_its_code_is_traded_once() {
    let (env, p, _) = setup_access(admin_app()).await;
    let env = &env;
    let callback = async |path: &str, cookie: &str| send(env, "GET", TEAM, path, &format!("Cookie: {cookie}\r\n"), "").await;
    let signed_in = async |r: &Reply| {
        assert_eq!(r.status, 302, "{}", r.body);
        let session = session_of(env, r.header("location").unwrap()).await.expect("a session");
        let r = send(env, "GET", "example.com", "/echo-headers", &format!("Cookie: fucf_access={session}\r\n"), "").await;
        assert!(r.body.contains("cf-access-authenticated-user-email: alice@example.com"), "{}", r.body);
    };

    // a reload after the answer was lost on its way: the same callback, the browser's cookie still there
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    let first = callback(&path, &flow).await;
    let again = callback(&path, &flow).await;
    assert_eq!(p.asked.load(Ordering::SeqCst), 1, "the provider is asked once for a code");
    signed_in(&first).await;
    signed_in(&again).await;

    // nobody else gets that answer: not without the cookie of the browser that started the sign-in,
    // not with the cookie of another sign-in, not with a state that was changed
    let (other_authorize, other_flow) = start(env, "example.com", "/admin").await;
    let my_name = flow.split_once('=').unwrap().0;
    let state = query_of(&authorize, "state");
    let code = query_of(&path, "code");
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    for (what, r) in [
        ("no cookie", send(env, "GET", TEAM, &path, "", "").await),
        ("another sign-in's cookie", callback(&path, &other_flow).await),
        ("another sign-in's cookie under this one's name", callback(&path, &format!("{my_name}={}", other_flow.split_once('=').unwrap().1)).await),
        ("another sign-in's state", callback(&format!("/cdn-cgi/access/callback?code={code}&state={}", enc(&query_of(&other_authorize, "state"))), &flow).await),
        ("a state cut short", callback(&format!("/cdn-cgi/access/callback?code={code}&state={}", enc(&state[..state.len() - 2])), &flow).await),
    ] {
        assert_eq!(r.status, 400, "{what}: {}", r.head);
        assert!(r.header("location").is_none(), "{what}");
    }
    // the code under another sign-in of the same browser is another code to the provider, which never issued it for that sign-in
    let r = callback(&format!("/cdn-cgi/access/callback?code={code}&state={}", enc(&query_of(&other_authorize, "state"))), &other_flow).await;
    assert!(r.header("location").is_none_or(|l| !l.contains("grant=")), "{}", r.head);
    assert_eq!(p.asked.load(Ordering::SeqCst), 1 + 1 + CODE_RETRIES, "asked for that one, and found unknown");

    // two at once (a reload while the first is still waiting for the provider): one trade, both signed in
    p.slow_ms.store(300, Ordering::SeqCst);
    let asked = p.asked.load(Ordering::SeqCst);
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    let (a, b) = tokio::join!(callback(&path, &flow), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        callback(&path, &flow).await
    });
    assert_eq!(p.asked.load(Ordering::SeqCst), asked + 1);
    signed_in(&a).await;
    signed_in(&b).await;

    // a visitor who goes away while the provider is asked (the reload closes the first request):
    // the trade is finished all the same, and the reload gets what it came to
    let asked = p.asked.load(Ordering::SeqCst);
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    assert!(tokio::time::timeout(Duration::from_millis(100), callback(&path, &flow)).await.is_err(), "gone before the answer");
    let r = callback(&path, &flow).await;
    assert_eq!(p.asked.load(Ordering::SeqCst), asked + 1);
    signed_in(&r).await;
    p.slow_ms.store(0, Ordering::SeqCst);

    // a sign-in the application does not admit stays one however often it is asked
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let path = callback_for(&p, &authorize, "mallory@example.com");
    for _ in 0..2 {
        let r = callback(&path, &flow).await;
        assert_eq!(r.status, 403, "{}", r.head);
        assert!(r.header("location").is_none());
    }
}

/// How often a provider of this fleet is asked again for a code it does not know.
const CODE_RETRIES: usize = 3;

#[tokio::test]
async fn a_callback_whose_code_the_provider_no_longer_takes_starts_over_once() {
    let (env, p, _) = setup_access(admin_app()).await;
    let env = &env;
    let again_set = |r: &Reply| set_cookies(r).into_iter().find(|c| c.starts_with("fucf_access_again="));

    // the code was traded where this node does not know of it (another node took the first
    // callback): the provider says it is gone, and the visitor is sent to the page they wanted
    let (authorize, flow) = start(env, "example.com", "/admin/page?x=1").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    p.codes.lock().unwrap().clear();
    let r = send(env, "GET", TEAM, &path, &format!("Cookie: {flow}\r\n"), "").await;
    assert_eq!((r.status, r.header("location")), (302, Some("https://example.com/admin/page?x=1")), "{}", r.body);
    assert!(!r.head.contains("grant="), "nothing is granted: {}", r.head);
    assert!(set_cookies(&r).iter().all(|c| !c.starts_with("fucf_access=")), "{}", r.head);
    assert!(set_cookies(&r).iter().any(|c| c.starts_with("fucf_access_flow_") && c.contains("Max-Age=0")), "that sign-in is over: {}", r.head);
    let mark = again_set(&r).expect("marked as started over");
    for part in ["Path=/cdn-cgi/access/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=60"] {
        assert!(mark.split(';').any(|p| p.trim() == part), "{part} in {mark}");
    }
    let mark = mark.split(';').next().unwrap().to_string();
    // there the visitor has no session, so the sign-in starts afresh, and this one goes through
    let (authorize, flow) = start(env, "example.com", "/admin/page?x=1").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    let r = send(env, "GET", TEAM, &path, &format!("Cookie: {flow}; {mark}\r\n"), "").await;
    assert_eq!(r.status, 302, "{}", r.body);
    assert!(again_set(&r).is_some_and(|c| c.contains("Max-Age=0")), "the mark goes with the sign-in: {}", r.head);
    assert!(session_of(env, r.header("location").unwrap()).await.is_some());

    // a second code the provider does not take, right after the first: told, not sent round again
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    p.codes.lock().unwrap().clear();
    let r = send(env, "GET", TEAM, &path, &format!("Cookie: {flow}; {mark}\r\n"), "").await;
    assert_eq!(r.status, 502, "{}", r.head);
    assert!(r.header("location").is_none());
    assert!(r.body.contains("授权码无效或已过期") && !r.body.contains("invalid_grant") && !r.body.contains("code-"), "{}", r.body);
    assert!(again_set(&r).is_some_and(|c| c.contains("Max-Age=0")), "{}", r.head);

    // "used", as this fleet's own provider says of a code spent, and a bare invalid_grant, as others do
    for answer in [json!({ "error": "invalid_grant", "error_description": "code already used" }), json!({ "error": "invalid_grant" })] {
        *p.refusal.lock().unwrap() = Some((400, answer));
        let asked = p.asked.load(Ordering::SeqCst);
        let (authorize, flow) = start(env, "example.com", "/admin").await;
        let r = send(env, "GET", TEAM, &callback_for(&p, &authorize, "alice@example.com"), &format!("Cookie: {flow}\r\n"), "").await;
        assert_eq!((r.status, r.header("location")), (302, Some("https://example.com/admin")), "{}", r.body);
        assert_eq!(p.asked.load(Ordering::SeqCst), asked + 1, "a code said to be spent is not asked for again");
    }
    // a refusal that is not about the code (this site's secret, the callback address) is told at once
    for answer in [(401, json!({ "error": "invalid_client" })), (400, json!({ "error": "invalid_grant", "error_description": "redirect_uri mismatch" })), (500, json!({}))] {
        *p.refusal.lock().unwrap() = Some(answer);
        let (authorize, flow) = start(env, "example.com", "/admin").await;
        let r = send(env, "GET", TEAM, &callback_for(&p, &authorize, "alice@example.com"), &format!("Cookie: {flow}\r\n"), "").await;
        assert_eq!(r.status, 502, "{}", r.head);
        assert!(r.header("location").is_none() && again_set(&r).is_none(), "{}", r.head);
    }
    // a failure is not kept: the same callback again asks the provider again (which has the code still)
    *p.refusal.lock().unwrap() = Some((503, json!({})));
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let path = callback_for(&p, &authorize, "alice@example.com");
    assert_eq!(send(env, "GET", TEAM, &path, &format!("Cookie: {flow}\r\n"), "").await.status, 502);
    *p.refusal.lock().unwrap() = None;
    let r = send(env, "GET", TEAM, &path, &format!("Cookie: {flow}\r\n"), "").await;
    assert_eq!(r.status, 302, "{}", r.body);
    assert!(session_of(env, r.header("location").unwrap()).await.is_some());
}

// ------------------------------------------------- the sign-in rules (crate::edge::access::rules)

/// The test provider as the fleet's own auth service, so that what it says
/// of a sign-in (`fucf`) counts.
async fn as_our_own(env: &Env, p: &Provider) {
    let vars = [("ISSUER".to_string(), p.issuer.clone())].into();
    env.store
        .auth_service_async(move |d, clock, node| {
            let mut s = crate::workers::auth_service::AuthService { id: crate::workers::auth_service::ID.into(), enabled: true, host: "auth.example.com".into(), vars, ..Default::default() };
            s.sync = clock.stamp(node, false, 1);
            d.auth_services.push(s);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(env.store.snapshot().auth_issuer.as_deref(), Some(p.issuer.as_str()));
}

async fn rules_are(env: &Env, rules: Value) {
    let mut list: Vec<crate::edge::access::rules::Rule> = serde_json::from_value(rules).unwrap();
    crate::edge::access::rules::validate(&mut list, &mut vec![]).unwrap();
    env.store
        .change_access_rules("test".into(), move |r| {
            r.rules = list;
            Ok(())
        })
        .await
        .unwrap();
}

/// A rule about the admin application's visitors.
fn rule(more: Value) -> Value {
    let mut r = json!({ "name": "r", "apps": ["*"], "who": ["everyone"], "action": "require" });
    r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    json!([r])
}

/// A sign-in the auth service says was made so; the session, or the page instead.
async fn sign_in_so(env: &Env, p: &Provider, email: &str, first: &str, steps: &[&str], at: u64) -> Result<String, Reply> {
    sign_in_with(env, p, email, first, steps, at, "", 0).await
}

/// ... with the session of the auth service `sid`, that ends at `until`.
#[allow(clippy::too_many_arguments)]
async fn sign_in_with(env: &Env, p: &Provider, email: &str, first: &str, steps: &[&str], at: u64, sid: &str, until: u64) -> Result<String, Reply> {
    let (authorize, flow) = start(env, "example.com", "/admin").await;
    let mut claims = p.claims(&query_of(&authorize, "nonce"), email);
    let steps: serde_json::Map<String, Value> = steps.iter().map(|s| (s.to_string(), json!(at))).collect();
    claims["sub"] = json!(format!("u-{}", email.split('@').next().unwrap()));
    claims["fucf"] = json!({ "first": first, "steps": steps, "at": at, "role": "user", "emails": [email], "sid": sid, "until": until });
    let r = finish(env, p, &authorize, &flow, json!({ "access_token": "at", "id_token": p.id_token(&claims) })).await;
    let Some(to) = r.header("location").map(str::to_string) else { return Err(r) };
    let r = get(env, "example.com", &split_url(&to).1).await;
    cookie_set(&r, "fucf_access").ok_or(r)
}

fn claims_of(session: &str) -> Value {
    serde_json::from_slice(&crate::edge::access::keys::unb64(session.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

#[tokio::test]
async fn a_new_rule_reaches_open_sessions_with_their_next_request() {
    let (env, p, app) = setup_access(admin_app()).await;
    as_our_own(&env, &p).await;
    let t = crate::edge::access::unix_now();
    let session = sign_in_so(&env, &p, "alice@example.com", "password", &[], t).await.unwrap();
    let page = async |s: &str, extra: &str| send(&env, "GET", "example.com", "/admin", &format!("Cookie: fucf_access={s}\r\n{extra}"), "").await;
    let api = "Accept: application/json\r\n";
    assert_eq!(page(&session, HTML).await.status, 200);
    assert_eq!(claims_of(&session)["app"], app.as_str(), "without rules a session is as it always was");

    // a step more after a password: a page load goes to the sign-in, which is
    // told what for; everything else hears it
    rules_are(&env, rule(json!({ "methods": ["password"], "steps": ["totp"] }))).await;
    let hits = env.hits.load(Ordering::SeqCst);
    let r = page(&session, HTML).await;
    assert!(r.status == 302 && r.header("location").unwrap().starts_with(&format!("https://{TEAM}/cdn-cgi/access/login?")), "{}", r.head);
    let r = page(&session, api).await;
    assert_eq!(r.status, 401);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!((v["error"].clone(), v["steps"].clone()), (json!("access_step_required"), json!(["totp"])));
    assert_eq!(env.hits.load(Ordering::SeqCst), hits, "the origin heard nothing");
    let (authorize, _) = start(&env, "example.com", "/admin").await;
    assert_eq!(query_of(&authorize, "fucf_app"), app);

    // a sign-in without it ends on a page that says so, not on another round
    let r = sign_in_so(&env, &p, "alice@example.com", "password", &[], t).await.unwrap_err();
    assert!(r.status == 403 && r.body.contains("验证码") && r.header("location").is_none(), "{} {}", r.head, r.body);
    // with it: in, and in any other way the rule is not about too
    let strong = sign_in_so(&env, &p, "alice@example.com", "password", &["totp"], t).await.unwrap();
    assert_eq!(page(&strong, api).await.status, 200);
    let other = sign_in_so(&env, &p, "alice@example.com", "passkey", &[], t).await.unwrap();
    assert_eq!(page(&other, api).await.status, 200);

    // such a session cannot be read by a build that knows no rules (it wants `app`)
    let claims = claims_of(&strong);
    assert!(claims.get("app").is_none() && claims["typ"] == SESSION_TYP && claims["aud"].to_string().contains(&app), "{claims}");

    // nothing is known of how a session from before was opened: no entry
    let old = sign_in_so(&env, &p, "bob@example.com", "", &[], 0).await;
    assert!(old.is_err());

    // how long ago the step was made
    rules_are(&env, rule(json!({ "steps": ["totp"], "step_max_age": 3600 }))).await;
    assert_eq!(page(&strong, api).await.status, 200);
    let stale = sign_in_so(&env, &p, "alice@example.com", "password", &["totp"], t - 3700).await.unwrap_err();
    assert_eq!(stale.status, 403);

    // refused: this account, this place, this way
    for (r, want) in [
        (json!({ "action": "block", "who": ["email:alice@example.com"] }), 403),
        (json!({ "action": "block", "who": ["user:u-alice"] }), 403),
        (json!({ "action": "block", "who": ["email:bob@example.com"] }), 200),
        (json!({ "action": "block", "from": ["ip:127.0.0.0/8"] }), 403),
        (json!({ "action": "block", "from": ["ip:127.0.0.0/8"], "from_outside": true }), 200),
        (json!({ "action": "block", "from": ["country:CN"] }), 403), // no database: the country is not known
        (json!({ "action": "block", "methods": ["password"] }), 403),
        (json!({ "action": "block", "methods": ["oauth"] }), 200),
        (json!({ "action": "block", "apps": [format!("access:{app}")] }), 403),
        (json!({ "action": "block", "apps": [format!("client:{CLIENT}")] }), 403),
        (json!({ "action": "block", "apps": ["access:another", "client:another", "auth"] }), 200),
        (json!({ "action": "block", "enabled": false }), 200),
    ] {
        rules_are(&env, rule(r.clone())).await;
        for kind in [HTML, api] {
            assert_eq!(page(&strong, kind).await.status, want, "{r} {kind}");
        }
    }
    // the first that fits decides
    let mut two = rule(json!({ "action": "allow", "who": ["email:alice@example.com"] }));
    two.as_array_mut().unwrap().push(rule(json!({ "action": "block" }))[0].clone());
    rules_are(&env, two).await;
    assert_eq!(page(&session, api).await.status, 200);
    let bob = sign_in_so(&env, &p, "bob@example.com", "passkey", &[], t).await.unwrap_err();
    assert_eq!(bob.status, 403);
    // letting in is not letting past the application's own policy
    let m = sign_in_so(&env, &p, "mallory@example.com", "passkey", &["totp"], t).await.unwrap_err();
    assert_eq!(m.status, 403);

    // everything the account had open is over; a sign-in made since is not
    env.store
        .change_access_rules("test".into(), move |r| {
            r.rules.clear();
            r.ended.insert("u-alice".into(), t + 1);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(page(&strong, HTML).await.status, 302);
    assert_eq!(page(&strong, api).await.status, 401);
    assert_eq!(sign_in_so(&env, &p, "alice@example.com", "password", &[], t).await.unwrap_err().status, 400, "the same old sign-in brought again");
    let fresh = sign_in_so(&env, &p, "alice@example.com", "password", &[], t + 2).await.unwrap();
    assert_eq!(page(&fresh, api).await.status, 200);

    let log = env.edge.access_log.lock().unwrap().latest(None, 500);
    let seen = |what: &str, why: &str| log.iter().any(|n| n.what == what && n.why == why);
    assert!(seen("step", "step") && seen("refused", "block") && seen("refused", "unknown:from") && seen("in", ""), "{log:?}");
}

/// The rule asks how the account signed in, and the application's identity
/// provider is somebody else's: it says nothing of that, so nobody gets in.
#[tokio::test]
async fn another_providers_sign_in_says_nothing_of_how_it_was_made() {
    let (env, p, _) = setup_access(admin_app()).await;
    let t = crate::edge::access::unix_now();
    let session = sign_in_so(&env, &p, "alice@example.com", "passkey", &["totp"], t).await.unwrap();
    assert!(claims_of(&session)["fucf"]["first"].as_str().unwrap_or("").is_empty(), "its claims are not taken for ours");
    let api = format!("Cookie: fucf_access={session}\r\nAccept: application/json\r\n");
    rules_are(&env, rule(json!({ "methods": ["passkey"], "action": "allow" }))).await;
    assert_ne!(send(&env, "GET", "example.com", "/admin", &api, "").await.status, 200);
    rules_are(&env, rule(json!({ "who": ["email:alice@example.com"], "action": "allow" }))).await;
    assert_eq!(send(&env, "GET", "example.com", "/admin", &api, "").await.status, 200, "the address it does say");
}

#[tokio::test]
async fn a_rule_holds_for_workers_fetches_websockets_and_accelerate_nodes() {
    let (env, p, _) = setup_access(admin_app()).await;
    as_our_own(&env, &p).await;
    let t = crate::edge::access::unix_now();
    let session = sign_in_so(&env, &p, "alice@example.com", "password", &["totp"], t).await.unwrap();
    let asks = |methods: &str, step: &str| rule(json!({ "methods": [methods], "steps": [step] }));

    // a Worker's fetch with its visitor's session
    let visitor = ReqInfo { host: "example.com".into(), ip: Some("127.0.0.1".parse().unwrap()), headers: vec![("cf-access-jwt-assertion".into(), session.clone())], ..Default::default() };
    let fetch = async || {
        let snap = env.store.snapshot();
        env.edge.subrequest(&snap, &visitor, "GET", "http://example.com/admin/x", vec![], Bytes::new()).await.unwrap().0
    };
    assert_eq!(fetch().await, 200);

    // an accelerate node keeps what the cookie answers, and hands on what needs a sign-in
    let needed = |s: &str| {
        let snap = env.store.snapshot();
        let zone = snap.edge_zone("example.com").unwrap();
        let mut h = axum::http::HeaderMap::new();
        h.insert("cookie", format!("fucf_access={s}").parse().unwrap());
        h.insert("accept", "text/html".parse().unwrap());
        crate::edge::access::sign_in_needed(&snap, zone, "example.com", "/admin", &axum::http::Method::GET, &h, crate::edge::access::From { ip: Some("127.0.0.1".parse().unwrap()), country: "" })
    };
    assert!(!needed(&session));

    // a WebSocket through the gate
    use super::websocket::{echo, read_frame, ws_origin};
    let (port, _) = ws_origin().await;
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "http.request.uri.path eq \"/admin/ws\"", "origin_port": port, "priority": 1 }), true).unwrap();
    let ws = async || {
        let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        let head = format!("GET /admin/ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nCookie: fucf_access={session}\r\n\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
        while !head.ends_with(b"\r\n\r\n") && tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut byte)).await.expect("a head").is_ok() {
            head.push(byte[0]);
        }
        (s, String::from_utf8_lossy(&head).into_owned())
    };
    let (mut open, head) = ws().await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    echo(&mut open, &[b"in"]).await;

    // a rule it meets: all stays as it is
    rules_are(&env, asks("password", "totp")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    echo(&mut open, &[b"still", b"open"]).await;
    assert_eq!((fetch().await, needed(&session)), (200, false));

    // one it does not: the open connection breaks, the next is refused
    rules_are(&env, asks("password", "passkey")).await;
    let end = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut open)).await.expect("cut");
    assert!(end.is_none_or(|(op, _, _)| op == 0x8), "nothing but its end");
    assert!(ws().await.1.starts_with("HTTP/1.1 401"));
    assert_eq!((fetch().await, needed(&session)), (401, true));
    // refused for good: nothing a full node's sign-in could change
    rules_are(&env, rule(json!({ "action": "block" }))).await;
    assert!(ws().await.1.starts_with("HTTP/1.1 403"));
    assert_eq!((fetch().await, needed(&session)), (403, false));
}

/// The user's report of 2026-12-30: signed out at the auth service, the
/// sites behind Access stayed open.
#[tokio::test]
async fn signing_out_at_our_own_auth_service_ends_what_was_opened_with_that_sign_in() {
    let (env, p, _) = setup_access(admin_app()).await;
    as_our_own(&env, &p).await;
    let t = crate::edge::access::unix_now();
    let here = sign_in_with(&env, &p, "alice@example.com", "password", &[], t, "s-here", t + 86_400).await.unwrap();
    let there = sign_in_with(&env, &p, "alice@example.com", "password", &[], t, "s-there", t + 86_400).await.unwrap();
    let get = async |s: &str, kind: &str| send(&env, "GET", "example.com", "/admin", &format!("Cookie: fucf_access={s}\r\n{kind}"), "").await;
    let api = "Accept: application/json\r\n";
    let over = async |sid: &str| env.store.sign_ins_over(vec![(sid.into(), "u-alice".into(), t + 86_400)]).await.unwrap();
    let needed = |s: &str| {
        let snap = env.store.snapshot();
        let mut h = axum::http::HeaderMap::new();
        h.insert("cookie", format!("fucf_access={s}").parse().unwrap());
        h.insert("accept", "text/html".parse().unwrap());
        let from = crate::edge::access::From { ip: Some("127.0.0.1".parse().unwrap()), country: "" };
        crate::edge::access::sign_in_needed(&snap, snap.edge_zone("example.com").unwrap(), "example.com", "/admin", &axum::http::Method::GET, &h, from)
    };

    use super::websocket::{echo, read_frame, ws_origin};
    let (port, _) = ws_origin().await;
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "http.request.uri.path eq \"/admin/ws\"", "origin_port": port, "priority": 1 }), true).unwrap();
    let ws = async |session: &str| {
        let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        let head = format!("GET /admin/ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nCookie: fucf_access={session}\r\n\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
        while !head.ends_with(b"\r\n\r\n") && s.read_exact(&mut byte).await.is_ok() {
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
        echo(&mut s, &[b"in"]).await;
        s
    };
    let (mut mine, mut other) = (ws(&here).await, ws(&there).await);
    assert_eq!((get(&here, HTML).await.status, needed(&here)), (200, false));

    // signed out in this browser: here, on a page, a script's request, an open
    // connection and at an accelerate node; no rule is needed for it
    over("s-here").await;
    assert!(env.store.snapshot().access_rules.is_none());
    let end = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut mine)).await.expect("cut");
    assert!(end.is_none_or(|(op, _, _)| op == 0x8));
    let r = get(&here, HTML).await;
    assert!(r.status == 302 && r.header("location").unwrap().contains("/cdn-cgi/access/login?"), "{}", r.head);
    assert_eq!((get(&here, api).await.status, needed(&here)), (401, true));
    // the other device stays as it is
    echo(&mut other, &[b"still"]).await;
    assert_eq!((get(&there, HTML).await.status, needed(&there)), (200, false));
    // a code of that session still under way opens nothing any more
    let late = sign_in_with(&env, &p, "alice@example.com", "password", &["totp"], t, "s-here", t + 86_400).await.unwrap_err();
    assert!(late.header("location").is_none() && late.body.contains("重新登录"), "{} {}", late.head, late.body);
    // a new sign-in is a new session
    let again = sign_in_with(&env, &p, "alice@example.com", "password", &[], t, "s-again", t + 86_400).await.unwrap();
    assert_eq!(get(&again, api).await.status, 200);

    // it does not outlive the session it stands on
    let short = sign_in_with(&env, &p, "alice@example.com", "password", &[], t, "s-short", t + 100).await.unwrap();
    assert_eq!(claims_of(&short)["exp"], t + 100);
    assert!(claims_of(&again)["exp"].as_u64().unwrap() <= t + 86_400);

    // one of ours that names no session: from an older build, over after some minutes
    let nameless = sign_in_so(&env, &p, "alice@example.com", "password", &[], t).await.unwrap();
    assert_eq!(get(&nameless, api).await.status, 200, "one an older node just gave out, while the nodes are updated");
    let mut old: crate::edge::access::keys::Session = serde_json::from_value(claims_of(&nameless)).unwrap();
    for (sign, iat, issuer, want) in [(true, t - 700, true, 401), (false, t - 700, true, 401), (false, t - 60, true, 200), (false, t - 700, false, 200)] {
        if !sign {
            old.fucf = None;
        }
        old.iat = iat;
        if !issuer {
            // another provider: it tells us of no sessions, so nothing changes for it
            env.store.auth_service_async(|d, _, _| { d.auth_services[0].vars.clear(); Ok(()) }).await.unwrap();
        }
        let token = env.store.snapshot().access_keys.sign_jws(&serde_json::to_value(&old).unwrap()).unwrap();
        assert_eq!(get(&token, api).await.status, want, "{sign} {iat} {issuer}");
    }
}

/// Two applications on one host share a cookie, and it names one sign-in:
/// what the other application was opened with another one does not go with it.
#[tokio::test]
async fn a_cookie_holds_only_what_was_opened_with_the_same_sign_in() {
    let (env, p, admin) = setup_access(admin_app()).await;
    as_our_own(&env, &p).await;
    let mut second = admin_app();
    second["name"] = json!("second");
    second["paths"] = json!(["/second"]);
    env.store.save_item::<AccessApp>(&env.zone, None, second, true).unwrap();
    let t = crate::edge::access::unix_now();
    // ... with the cookie the host has so far
    let open = async |path: &str, sid: &str, cookie: Option<&str>| {
        let (authorize, flow) = start(&env, "example.com", path).await;
        let mut claims = p.claims(&query_of(&authorize, "nonce"), "alice@example.com");
        claims["sub"] = json!("u-alice");
        claims["fucf"] = json!({ "first": "password", "steps": {}, "at": t, "role": "user", "emails": ["alice@example.com"], "sid": sid, "until": t + 86_400 });
        let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at", "id_token": p.id_token(&claims) })).await;
        let to = split_url(r.header("location").unwrap()).1;
        let extra = cookie.map(|c| format!("Cookie: fucf_access={c}\r\n")).unwrap_or_default();
        cookie_set(&send(&env, "GET", "example.com", &to, &extra, "").await, "fucf_access").expect("a session")
    };
    let status = async |s: &str, path: &str| send(&env, "GET", "example.com", path, &format!("Cookie: fucf_access={s}\r\nAccept: application/json\r\n"), "").await.status;
    let one = open("/admin", "s-one", None).await;
    let both = open("/second", "s-one", Some(&one)).await;
    assert_eq!((status(&both, "/admin").await, status(&both, "/second").await), (200, 200), "the same sign-in: both");
    let other = open("/second", "s-two", Some(&one)).await;
    assert_eq!((status(&other, "/admin").await, status(&other, "/second").await), (401, 200), "asked once more: that sign-in could not end it");
    env.store.sign_ins_over(vec![("s-one".into(), "u-alice".into(), t + 86_400)]).await.unwrap();
    assert_eq!((status(&both, "/admin").await, status(&other, "/second").await), (401, 200));
    assert!(claims_of(&both)["aud"].to_string().contains(&admin));
}

/// The site of an account of its own, behind Access: whoever runs it hears
/// who somebody is once they said so, and then their address, not who they
/// are at the provider; nothing of it opens another application.
#[tokio::test]
async fn an_accounts_own_site_hears_who_visits_it_only_from_those_who_say_so() {
    let (env, p, app_id) = setup_access(admin_app()).await;
    env.store.give_zone(&env.zone, "u-tenant");
    let begin = async |email: &str, more: &str| {
        let (authorize, flow) = start(&env, "example.com", "/admin/page").await;
        let code = format!("code-{}", uuid::Uuid::new_v4().simple());
        p.issue(&code, json!({ "access_token": "at", "id_token": p.id_token(&p.claims(&query_of(&authorize, "nonce"), email)) }), &query_of(&authorize, "code_challenge"));
        let path = format!("/cdn-cgi/access/callback?code={code}&state={}", percent_encoding::utf8_percent_encode(&query_of(&authorize, "state"), percent_encoding::NON_ALPHANUMERIC));
        send(&env, "GET", TEAM, &path, &format!("Cookie: {flow}{more}\r\n"), "").await
    };
    let r = begin("alice@example.com", "").await;
    assert_eq!(r.status, 200, "{}", r.head);
    assert!(r.body.contains("<b>example.com</b>") && r.body.contains("<b>alice@example.com</b>") && !r.body.contains("authorized?grant="), "{}", r.body);
    let yes = r.body.split("href=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    assert!(yes.starts_with("/cdn-cgi/access/consent?request="), "{yes}");
    assert_eq!(get(&env, "example.com", &yes).await.status, 404, "only on the team host");
    assert_eq!(get(&env, TEAM, "/cdn-cgi/access/consent?request=made-up").await.status, 400);
    let r = get(&env, TEAM, &yes).await;
    assert_eq!(r.status, 302, "{}", r.body);
    let remembered = set_cookies(&r).into_iter().find(|c| c.starts_with("fucf_access_ok_")).expect("remembered");
    let remembered = remembered.split(';').next().unwrap().to_string();
    let (_, back) = split_url(r.header("location").unwrap());
    let session = cookie_set(&get(&env, "example.com", &back).await, "fucf_access").unwrap();

    // the origin gets the address, and a name that says nothing elsewhere
    let signed_in = format!("Cookie: fucf_access={session}\r\n");
    let r = send(&env, "GET", "example.com", "/echo-headers", &signed_in, "").await;
    assert!(r.body.contains("cf-access-authenticated-user-email: alice@example.com") && !r.body.contains(&session), "{}", r.body);
    let shown = r.body.lines().find_map(|l| l.strip_prefix("cf-access-jwt-assertion: ")).unwrap().trim().to_string();
    assert!(env.store.snapshot().access_keys.verify_jws(&shown, crate::edge::access::unix_now()).is_some());
    let claims = claims_of(&shown);
    assert_eq!((claims["aud"].clone(), claims["email"].clone(), claims["typ"].clone()), (json!([app_id]), json!("alice@example.com"), json!(SESSION_TYP)));
    assert!(claims["sub"] != "sub-alice@example.com" && claims["sub"].as_str().is_some_and(|s| s.len() > 20), "{claims}");
    assert!(claims["fucf"].is_null() && !claims.to_string().contains("Test User") && !claims.to_string().contains("staff"), "{claims}");
    let r = send(&env, "GET", "example.com", "/cdn-cgi/access/get-identity", &signed_in, "").await;
    let id: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!((id["sub"].clone(), id["name"].clone(), id["groups"].clone()), (claims["sub"].clone(), Value::Null, json!([])));

    // asked once: not again in this browser, but for another account, and in another browser
    assert_eq!(begin("alice@example.com", &format!("; {remembered}")).await.status, 302);
    assert_eq!(begin("bob@example.com", &format!("; {remembered}")).await.status, 200);
    assert_eq!(begin("alice@example.com", "").await.status, 200);

    // a node that cannot sign hands such a request on, whatever it is
    let now = env.store.snapshot();
    let snap = crate::store::Snapshot { access_keys: Arc::new(now.access_keys.public_only()), ..Default::default() };
    let zone = now.edge_zone("example.com").unwrap();
    let mut h = axum::http::HeaderMap::new();
    h.insert("cookie", format!("fucf_access={session}").parse().unwrap());
    let from = crate::edge::access::From { ip: None, country: "" };
    assert!(crate::edge::access::sign_in_needed(&snap, zone, "example.com", "/admin", &axum::http::Method::POST, &h, from));
}

/// One session may open several applications of a host: what stands behind
/// one of them is given a token for that one only, and its Worker still
/// reaches the others for the visitor.
#[tokio::test]
async fn the_token_an_application_is_given_opens_no_other_of_the_host() {
    let (env, p, first) = setup_access(json!({ "name": "one", "domain": "example.com", "paths": ["/echo-headers"], "include": { "everyone": true } })).await;
    let second = env.store.save_item::<AccessApp>(&env.zone, None, json!({ "name": "two", "domain": "example.com", "paths": ["/two"], "include": { "everyone": true } }), true).unwrap().meta.id;
    let one = sign_in(&env, &p, "/echo-headers", "alice@example.com").await;
    let (authorize, flow) = start(&env, "example.com", "/two").await;
    let r = finish(&env, &p, &authorize, &flow, json!({ "access_token": "at", "id_token": p.id_token(&p.claims(&query_of(&authorize, "nonce"), "alice@example.com")) })).await;
    let (_, back) = split_url(r.header("location").unwrap());
    let both = cookie_set(&send(&env, "GET", "example.com", &back, &format!("Cookie: fucf_access={one}\r\n"), "").await, "fucf_access").unwrap();
    assert_eq!(claims_of(&both)["aud"].as_array().unwrap().len(), 2);

    let r = send(&env, "GET", "example.com", "/echo-headers", &format!("Cookie: fucf_access={both}\r\n"), "").await;
    let shown = r.body.lines().find_map(|l| l.strip_prefix("cf-access-jwt-assertion: ")).unwrap().trim().to_string();
    let claims = claims_of(&shown);
    assert_eq!((claims["aud"].clone(), claims["sub"].clone(), claims["name"].clone()), (json!([first]), json!("sub-alice@example.com"), json!("Test User")));
    assert_eq!(claims["exp"], claims["apps"][&first]);
    let with = async |token: &str, path: &str| send(&env, "GET", "example.com", path, &format!("Cookie: fucf_access={token}\r\n"), "").await.status;
    assert_eq!((with(&shown, "/echo-headers").await, with(&shown, "/two").await, with(&both, "/two").await), (200, 401, 200));
    assert!(claims_of(&both)["aud"].as_array().unwrap().contains(&json!(second)));

    // the Worker of the first, which was only shown that token
    let snap = env.store.snapshot();
    let visitor = ReqInfo { host: "example.com".into(), headers: vec![("cf-access-jwt-assertion".into(), shown)], access: both.as_str().into(), ..Default::default() };
    assert_eq!(env.edge.subrequest(&snap, &visitor, "GET", "http://example.com/two", vec![], Bytes::new()).await.unwrap().0, 200);
    let alone = ReqInfo { access: "".into(), ..visitor };
    assert_eq!(env.edge.subrequest(&snap, &alone, "GET", "http://example.com/two", vec![], Bytes::new()).await.unwrap().0, 401);
}
