//! What one account's Workers may do at another account's site: no more than
//! any client on the internet.

use super::*;

/// A zone of the account `user-1`, `mine.test`, with this Worker on all of it.
async fn their_worker(env: &Env, script: &str) {
    let zone = env.store.create_zone_owned_async("mine.test", "full", Some("user-1".into()), false).await.unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&zone, r).unwrap();
    crate::workers::check_syntax(script).unwrap();
    let change = crate::store::WorkerChange { script: Some(script.to_string()), ..Default::default() };
    env.store.change_worker_async(Some("user-1".into()), "theirs", change).await.unwrap();
    env.store.save_item::<WorkerRoute>(&zone, None, json!({ "pattern": "mine.test/*", "script": "theirs" }), true).unwrap();
}

/// Fetches what `x-to` says, with the headers of `x-with`.
const FETCHES: &str = r#"export default { async fetch(request) {
    const headers = JSON.parse(request.headers.get("x-with") || "{}");
    try { const r = await fetch(request.headers.get("x-to"), { headers, redirect: "manual" }); return new Response(await r.text(), { status: r.status, headers: { "x-cache": r.headers.get("fcf-cache-status") || "" } }); }
    catch (e) { return new Response("threw: " + e.message, { status: 599 }); }
} }"#;

async fn through(env: &Env, host: &str, to: &str, with: &str) -> Reply {
    send(env, "GET", host, "/", &format!("X-To: {to}\r\nX-With: {with}\r\n"), "").await
}

#[tokio::test]
async fn a_worker_reaches_another_accounts_site_through_its_front_door() {
    let env = setup().await;
    their_worker(&env, FETCHES).await;
    deploy(&env, "ours", "www.example.com/*", FETCHES);
    for rule in ["http.request.uri.path eq \"/closed\"", "http.request.uri.path eq \"/mine-only\" and ip.src ne 127.0.0.1"] {
        env.store.save_item::<FirewallRule>(&env.zone, None, json!({ "expression": rule, "action": "block" }), true).unwrap();
    }
    let limit = json!({ "expression": "http.request.uri.path eq \"/few\"", "threshold": 2, "period": 60, "mitigation_timeout": 120, "characteristics": ["ip"] });
    env.store.save_item::<RateLimit>(&env.zone, None, limit, true).unwrap();

    // what is open is open, and the origin hears neither this visitor's address nor another one of the Worker's choosing
    let r = through(&env, "mine.test", "http://example.com/echo-headers", r#"{"cf-connecting-ip":"192.0.2.77","x-mine":"1"}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("x-mine: 1") && !r.body.contains("192.0.2.77") && !r.body.contains("127.0.0.1") && r.body.contains("cf-connecting-ip: fd"), "{}", r.body);
    // what a rule refuses is refused, to the visitor's address too
    assert_eq!(get(&env, "example.com", "/mine-only").await.status, 200);
    let hits = env.hits.load(Ordering::SeqCst);
    for path in ["/closed", "/mine-only", "/%63losed", "/a/../closed"] {
        for host in ["example.com", "example.com."] {
            let r = through(&env, "mine.test", &format!("http://{host}{path}"), "{}").await;
            assert_eq!(r.status, 403, "{host}{path}: {}", r.body);
        }
    }
    assert_eq!(env.hits.load(Ordering::SeqCst), hits, "the origin heard nothing");
    for status in [200, 200, 429] {
        assert_eq!(through(&env, "mine.test", "http://example.com/few", "{}").await.status, status);
    }
    // a Worker of the same account goes to the origin as before
    assert_eq!(through(&env, "www.example.com", "http://example.com/closed", "{}").await.status, 200);
}

#[tokio::test]
async fn a_worker_has_no_say_in_what_another_accounts_cache_keeps() {
    let env = setup().await;
    super::cdn::site(&env).await;
    their_worker(&env, FETCHES).await;
    let evil = r#"{"x-forwarded-host":"evil.example","x-original-url":"/admin"}"#;
    let r = through(&env, "mine.test", "http://cdn.test/echo/kept", evil).await;
    assert!(r.status == 200 && r.header("x-cache").is_some_and(|c| c.starts_with("MISS")), "{} {}", r.head, r.body);
    assert!(!r.body.contains("evil.example") && !r.body.contains("/admin"), "{}", r.body);
    let r = get(&env, "cdn.test", "/echo/kept").await;
    assert!(r.status == 200 && !r.body.contains("evil.example"), "{}", r.body);
}

#[tokio::test]
async fn workers_of_two_accounts_that_call_each_other_stop() {
    let env = setup().await;
    let calls = |to: &str| format!(r#"export default {{ async fetch() {{ const r = await fetch("{to}"); return new Response("via " + await r.text()); }} }}"#);
    their_worker(&env, &calls("http://www.example.com/ring")).await;
    deploy(&env, "ours", "www.example.com/ring", &calls("http://mine.test/ring"));
    let r = get(&env, "mine.test", "/ring").await;
    assert_eq!(r.body.matches("via ").count(), crate::workers::MAX_WORKER_DEPTH as usize + 1, "{}", r.body);
}

/// A WebSocket to another account's site, and a body that is passed on as it comes.
#[tokio::test]
async fn sockets_and_streams_go_through_the_front_door_too() {
    let env = setup().await;
    deploy(
        &env,
        "sockets",
        "example.com/ws",
        r#"export default { async fetch(request) {
             if (request.method === "POST") return new Response("got " + (await request.text()).length);
             const [client, server] = Object.values(new WebSocketPair());
             server.accept();
             server.addEventListener("message", (e) => server.send("echo " + e.data));
             return new Response(null, { status: 101, webSocket: client });
           } }"#,
    );
    their_worker(
        &env,
        r#"export default { async fetch(request) {
             if (request.method === "POST") return fetch("http://example.com/ws", { method: "POST", body: request.body });
             const there = await fetch("http://example.com/ws", { headers: { Upgrade: "websocket" } });
             if (!there.webSocket) return new Response("no socket: " + there.status + await there.text(), { status: 502 });
             there.webSocket.accept();
             const heard = new Promise((done) => there.webSocket.addEventListener("message", (e) => done(e.data)));
             there.webSocket.send("hi");
             return new Response(await heard);
           } }"#,
    )
    .await;
    let r = get(&env, "mine.test", "/").await;
    assert_eq!((r.status, r.body.as_str()), (200, "echo hi"));
    let r = send(&env, "POST", "mine.test", "/", "", &"x".repeat(50_000)).await;
    assert_eq!((r.status, r.body.as_str()), (200, "got 50000"));
}
