//! What the cache keeps, for how long, and what it says about it: purges
//! that meet a fetch under way, the fields of cache rules, the cache in
//! front of Workers, prefetching, and requests sent to an origin twice.

use super::*;
use std::sync::atomic::AtomicBool;

/// The origin of `shop.test`: what it answers next, by path (the headers of
/// [`Shop::say`]), how often it was asked, and whether it holds its answers.
#[derive(Default)]
struct Shop {
    says: std::sync::Mutex<std::collections::HashMap<String, (u16, Vec<(String, String)>)>>,
    asked: std::sync::Mutex<Vec<String>>,
    hold: AtomicBool,
    go: tokio::sync::Notify,
}

impl Shop {
    fn say(&self, path: &str, status: u16, headers: &[(&str, &str)]) {
        self.says.lock().unwrap().insert(path.into(), (status, headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()));
    }
    fn asked(&self, path: &str) -> usize {
        self.asked.lock().unwrap().iter().filter(|p| *p == path).count()
    }
}

async fn shop(env: &Env) -> (String, Arc<Shop>) {
    let shop = Arc::new(Shop::default());
    let state = shop.clone();
    let app = axum::Router::new().fallback(move |req: AxRequest| {
        let shop = state.clone();
        async move {
            let path = req.uri().path().to_string();
            let n = {
                let mut asked = shop.asked.lock().unwrap();
                asked.push(path.clone());
                asked.iter().filter(|p| **p == path).count()
            };
            if shop.hold.load(Ordering::SeqCst) {
                shop.go.notified().await;
            }
            let (status, headers) = shop.says.lock().unwrap().get(&path).cloned().unwrap_or((200, vec![("cache-control".into(), "public, max-age=600".into())]));
            let mut b = axum::http::Response::builder().status(status);
            for (k, v) in headers {
                b = b.header(k, v);
            }
            let body = if status == 304 { String::new() } else { format!("{path} answer {n}") };
            b.body(axum::body::Body::from(body)).unwrap()
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let zone = env.store.create_zone("shop.test").unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&zone, r).unwrap();
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port, "priority": 100 }), true).unwrap();
    (zone, shop)
}

async fn ask(env: &Env, uri: &str) -> Reply {
    get(env, "shop.test", uri).await
}

fn seen(r: &Reply) -> (u16, &str) {
    (r.status, r.header("fcf-cache-status").unwrap_or("-"))
}

/// Why the newest logged request for `path` was not kept.
fn why(env: &Env, path: &str) -> &'static str {
    let mut last = "never asked";
    env.edge.reqlog.each(|e| {
        if e.path == path {
            last = e.cache_reason;
        }
    });
    last
}

fn rule(env: &Env, zone: &str, fields: serde_json::Value) {
    for old in env.store.items::<CacheRule>(zone).unwrap() {
        env.store.delete_item::<CacheRule>(zone, &old.meta.id).unwrap();
    }
    env.store.save_item::<CacheRule>(zone, None, fields, true).unwrap();
}

/// Copies of the zone made as old as `secs` more than they are.
fn age(env: &Env, key: &str, secs: u64) {
    let e = env.edge.cache.get(key).expect("a copy");
    let entry = cache::Entry { status: e.status, headers: e.headers.clone(), body: e.body.clone(), stored: e.stored.checked_sub(Duration::from_secs(secs)).unwrap(), ttl: e.ttl, zone_id: e.zone_id.clone(), url: e.url.clone(), piece: None };
    env.edge.cache.put_exact(key.to_string(), entry);
}

#[tokio::test]
async fn a_purge_while_the_origin_answers_is_not_undone_by_that_answer() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    shop.hold.store(true, Ordering::SeqCst);
    let (first, _) = tokio::join!(ask(&env, "/a.css"), async {
        while shop.asked("/a.css") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        env.edge.cache.purge_urls(&zone, &["https://shop.test/a.css".into()], false);
        shop.hold.store(false, Ordering::SeqCst);
        shop.go.notify_waiters();
    });
    assert_eq!((seen(&first), why(&env, "/a.css")), ((200, "BYPASS"), "purged"));
    let next = ask(&env, "/a.css").await;
    assert_eq!((seen(&next), next.body.as_str()), ((200, "MISS"), "/a.css answer 2"));
    assert_eq!(seen(&ask(&env, "/a.css").await), (200, "HIT"));
    // another zone's purge is no reason not to keep an answer
    let moment = env.edge.cache.moment();
    env.edge.cache.purge_zone("some-other-zone");
    let e = env.edge.cache.get("http|shop.test/a.css|ae=").unwrap();
    let again = cache::Entry { status: e.status, headers: e.headers.clone(), body: e.body.clone(), stored: Instant::now(), ttl: e.ttl, zone_id: e.zone_id.clone(), url: e.url.clone(), piece: None };
    assert_eq!(env.edge.cache.put_since("http|shop.test/a.css|ae=".into(), again, moment), cache::Kept::Yes);
}

#[tokio::test]
async fn a_copy_the_origin_makes_private_is_not_renewed() {
    let env = setup().await;
    let (_, shop) = shop(&env).await;
    shop.say("/a.css", 200, &[("cache-control", "max-age=60"), ("etag", "\"1\"")]);
    ask(&env, "/a.css").await;
    age(&env, "http|shop.test/a.css|ae=", 61);
    shop.say("/a.css", 304, &[("cache-control", "private"), ("etag", "\"1\"")]);
    let r = ask(&env, "/a.css").await;
    assert_eq!((seen(&r), r.body.as_str(), why(&env, "/a.css")), ((200, "BYPASS"), "/a.css answer 1", "private"));
    assert!(env.edge.cache.get("http|shop.test/a.css|ae=").is_none(), "the copy is gone");
}

#[tokio::test]
async fn the_time_an_answer_spent_in_other_caches_counts() {
    let env = setup().await;
    let (_, shop) = shop(&env).await;
    shop.say("/a.css", 200, &[("cache-control", "max-age=600"), ("age", "500")]);
    ask(&env, "/a.css").await;
    let hit = ask(&env, "/a.css").await;
    assert_eq!(seen(&hit), (200, "HIT"));
    assert!(hit.header("age").unwrap().parse::<u64>().unwrap() >= 500, "{}", hit.head);
    let ttl = env.edge.cache.get("http|shop.test/a.css|ae=").unwrap().ttl;
    assert_eq!(ttl, Duration::from_secs(100));
    // past the lifetime itself: the cache it comes from keeps it by other terms, and it is kept as without
    shop.say("/old.css", 200, &[("cache-control", "max-age=600"), ("age", "700")]);
    ask(&env, "/old.css").await;
    let hit = ask(&env, "/old.css").await;
    assert_eq!((seen(&hit), hit.header("age")), ((200, "HIT"), Some("0")));
}

#[tokio::test]
async fn an_event_stream_is_passed_on_as_it_comes_whatever_the_rule() {
    let env = setup().await;
    let (zone, _) = shop(&env).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nd\r\ndata: first\n\n\r\n").await.unwrap();
        // the stream stays open
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "http.request.uri.path eq \"/events\"", "origin_port": port, "priority": 1 }), true).unwrap();
    rule(&env, &zone, json!({ "expression": "", "cache": true, "edge_ttl": 60 }));
    let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
    s.write_all(raw("GET", "shop.test", "/events", "", "").as_bytes()).await.unwrap();
    let mut got = String::new();
    let mut buf = [0u8; 4096];
    while !got.contains("data: first") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("the first event comes while the stream is open").unwrap();
        assert!(n > 0, "{got}");
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert_eq!(why(&env, "/events"), "stream");
}

#[tokio::test]
async fn the_log_says_why_an_answer_was_not_cached() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    let say = |path: &str, headers: &[(&str, &str)]| shop.say(path, 200, headers);
    say("/page", &[]);
    say("/secret", &[("cache-control", "private")]);
    say("/no.css", &[("cache-control", "no-store")]);
    say("/cookie.css", &[("set-cookie", "a=b")]);
    say("/vary.css", &[("vary", "origin")]);
    say("/html.css", &[("content-type", "text/html")]);
    say("/zipped.css", &[("content-encoding", "deflate")]);
    shop.say("/boom.css", 500, &[]);
    for (path, label, reason) in [
        ("/page", "DYNAMIC", "not_static"),
        ("/secret", "DYNAMIC", "private"),
        ("/no.css", "BYPASS", "no_store"),
        ("/cookie.css", "BYPASS", "set_cookie"),
        ("/vary.css", "BYPASS", "vary"),
        ("/html.css", "DYNAMIC", "page_as_file"),
        ("/zipped.css", "BYPASS", "encoding"),
        ("/boom.css", "DYNAMIC", "status"),
        ("/fine.css", "MISS", ""),
    ] {
        let r = ask(&env, path).await;
        assert_eq!((r.header("fcf-cache-status"), why(&env, path)), (Some(label), reason), "{path}");
        assert!(!r.head.to_ascii_lowercase().contains("reason"), "visitors are not told: {}", r.head);
    }
    send(&env, "GET", "shop.test", "/auth.css", "Authorization: Bearer x\r\n", "").await;
    assert_eq!(why(&env, "/auth.css"), "authorization");
    send(&env, "POST", "shop.test", "/post.css", "", "x").await;
    assert_eq!(why(&env, "/post.css"), "method");
    send(&env, "GET", "shop.test", "/part.css", "Range: bytes=2-3\r\n", "").await;
    assert_eq!(why(&env, "/part.css"), "range");
    rule(&env, &zone, json!({ "expression": "", "cache": false }));
    ask(&env, "/ruled.css").await;
    assert_eq!(why(&env, "/ruled.css"), "rule_bypass");
    env.store.update_setting(&zone, "development_mode", json!(true)).unwrap();
    ask(&env, "/dev.css").await;
    assert_eq!(why(&env, "/dev.css"), "dev_mode");
    let all = cacheanalysis::merge(std::iter::once(&cacheanalysis::view(&env.edge.reqlog, &zone)));
    assert_eq!((all["requests"].clone(), all["hits"].clone(), all["by_reason"]["vary"].clone(), all["by_reason"]["miss"].clone()), (json!(14), json!(0), json!(1), json!(1)));
}

#[tokio::test]
async fn a_rule_says_how_long_copies_go_out_past_their_expiry() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    tokio::spawn(env.edge.clone().refresh_stale());
    let key = "http|shop.test/news|ae=";
    shop.say("/news", 200, &[("cache-control", "max-age=60")]);
    rule(&env, &zone, json!({ "expression": "", "cache": true, "stale_while_revalidate": 3600 }));
    ask(&env, "/news").await;
    // a day of the origin's own directive is not needed: the rule's hour counts
    age(&env, key, 1800);
    let r = ask(&env, "/news").await;
    assert_eq!((seen(&r), r.body.as_str()), ((200, "UPDATING"), "/news answer 1"));
    for _ in 0..200 {
        if shop.asked("/news") == 2 && env.edge.cache.get(key).is_some_and(|e| e.fresh()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let r = ask(&env, "/news").await;
    assert_eq!((seen(&r), r.body.as_str()), ((200, "HIT"), "/news answer 2"));
    age(&env, key, 4000);
    assert_eq!(seen(&ask(&env, "/news").await), (200, "EXPIRED"), "past the hour the origin is waited for");

    // zero: never, whatever the origin says; and the rule is read when the copy is found
    shop.say("/news", 200, &[("cache-control", "max-age=60, stale-while-revalidate=9000")]);
    env.edge.cache.purge_zone(&zone);
    ask(&env, "/news").await;
    age(&env, key, 100);
    rule(&env, &zone, json!({ "expression": "", "cache": true, "stale_while_revalidate": 0 }));
    assert_eq!(seen(&ask(&env, "/news").await), (200, "EXPIRED"));

    // the origin fails: three days, where the usual is one
    shop.say("/news", 200, &[("cache-control", "max-age=60")]);
    env.edge.cache.purge_zone(&zone);
    ask(&env, "/news").await;
    age(&env, key, 3 * 86400);
    rule(&env, &zone, json!({ "expression": "", "cache": true, "stale_if_error": 604_800 }));
    shop.say("/news", 503, &[]);
    assert_eq!(seen(&ask(&env, "/news").await), (200, "STALE"));
    rule(&env, &zone, json!({ "expression": "", "cache": true }));
    assert_eq!(ask(&env, "/news").await.status, 503, "without the rule: a day");

    // must-revalidate stands, unless the rule replaces the lifetimes anyway
    shop.say("/strict", 200, &[("cache-control", "max-age=60, must-revalidate")]);
    rule(&env, &zone, json!({ "expression": "", "cache": true, "stale_if_error": 604_800 }));
    ask(&env, "/strict").await;
    age(&env, "http|shop.test/strict|ae=", 100);
    shop.say("/strict", 503, &[]);
    assert_eq!(ask(&env, "/strict").await.status, 503);
    rule(&env, &zone, json!({ "expression": "", "cache": true, "edge_ttl": 60, "stale_if_error": 604_800 }));
    assert_eq!(seen(&ask(&env, "/strict").await), (200, "STALE"));
}

#[tokio::test]
async fn a_rule_sets_lifetimes_by_status_and_for_browsers() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    // only what the origin gives a lifetime
    rule(&env, &zone, json!({ "expression": "", "cache": true, "bypass_by_default": true }));
    shop.say("/silent", 200, &[]);
    shop.say("/said", 200, &[("cache-control", "max-age=60")]);
    assert_eq!((seen(&ask(&env, "/silent").await), why(&env, "/silent")), ((200, "BYPASS"), "no_lifetime"));
    ask(&env, "/said").await;
    assert_eq!(seen(&ask(&env, "/said").await), (200, "HIT"));

    rule(&env, &zone, json!({ "expression": "", "cache": true, "edge_ttl": 600, "browser_ttl": 30,
        "status_code_ttl": [{ "status_code": 404, "value": 5 }, { "status_code_range": { "from": 500 }, "value": 10 }, { "status_code": 302, "value": 7 }, { "status_code": 410, "value": 0 }] }));
    env.store.update_setting(&zone, "browser_cache_ttl", json!(9000)).unwrap();
    for (path, status, ttl) in [("/ok", 200, Some(600)), ("/gone", 404, Some(5)), ("/broken", 502, Some(10)), ("/moved", 302, Some(7)), ("/never", 410, None), ("/login", 401, None)] {
        shop.say(path, status, &[("expires", "Thu, 01 Jan 2099 00:00:00 GMT"), ("location", "/x")]);
        let r = ask(&env, path).await;
        let kept = env.edge.cache.get(&format!("http|shop.test{path}|ae="));
        assert_eq!(kept.as_ref().map(|e| e.ttl.as_secs()), ttl, "{path}");
        if status == 200 {
            assert_eq!((r.header("cache-control"), r.header("expires")), (Some("public, max-age=30"), None), "the rule before the zone's setting");
            assert!(kept.unwrap().headers.contains_key("expires"), "the copy keeps the origin's");
        }
    }
    let hit = ask(&env, "/ok").await;
    assert_eq!((seen(&hit), hit.header("cache-control"), hit.header("age")), ((200, "HIT"), Some("public, max-age=30"), None));
    // a kept error is not handed out once it is over, and gives way to a good answer
    age(&env, "http|shop.test/broken|ae=", 11);
    shop.say("/broken", 200, &[]);
    assert_eq!(ask(&env, "/broken").await.status, 200);

    rule(&env, &zone, json!({ "expression": "", "cache": true, "browser_ttl": 0 }));
    assert_eq!(ask(&env, "/ok").await.header("cache-control"), Some("public, max-age=0, must-revalidate"));
    // what is refused
    for bad in [
        json!({ "bypass_by_default": true, "edge_ttl": 5 }),
        json!({ "stale_if_error": 604_801 }),
        json!({ "status_code_ttl": [{ "value": 5 }] }),
        json!({ "status_code_ttl": [{ "status_code": 401, "value": 5 }] }),
        json!({ "status_code_ttl": [{ "status_code": 503, "value": 61 }] }),
        json!({ "status_code_ttl": [{ "status_code_range": { "from": 404, "to": 400 }, "value": 5 }] }),
        json!({ "status_code_ttl": [{ "status_code": 404, "status_code_range": { "from": 1 }, "value": 5 }] }),
        json!({ "status_code_ttl": [{ "status_code": 404, "value": -2 }] }),
    ] {
        let mut fields = bad.clone();
        (fields["expression"], fields["cache"]) = (json!(""), json!(true));
        assert!(env.store.save_item::<CacheRule>(&zone, None, fields, true).is_err(), "{bad}");
    }
    // a rule that says nothing new is written as it always was
    rule(&env, &zone, json!({ "expression": "", "cache": true }));
    let old = serde_json::to_value(&env.store.items::<CacheRule>(&zone).unwrap()[0]).unwrap();
    for field in ["bypass_by_default", "stale_while_revalidate", "stale_if_error", "browser_ttl", "status_code_ttl"] {
        assert!(old.get(field).is_none(), "{field}");
    }
}

/// A Worker whose answers count up and carry what the query says.
const COUNTER: &str = r#"let n = 0;
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const from = await fetch("http://shop.test/count" + url.pathname);
    const seen = (await from.text()).split(" ").pop();
    if (url.searchParams.has("throw") && Number(seen) > 1) throw new Error("no");
    const headers = { "content-type": "text/plain", etag: '"' + seen + '"' };
    for (const [k, v] of url.searchParams) if (k !== "throw") headers[k] = v;
    return new Response("run " + seen + " " + request.method + " " + (request.headers.get("range") || "-"), { headers });
  },
};"#;

async fn counter(env: &Env) -> (String, Arc<Shop>) {
    let made = shop(env).await;
    env.store.update_setting(&made.0, "browser_cache_ttl", json!(0)).unwrap();
    deploy(env, "counter", "example.com/c/*", COUNTER);
    env.store.save_item::<CacheRule>(&made.0, None, json!({ "expression": "", "cache": false }), true).unwrap();
    made
}

async fn cache_on(env: &Env, script: &str, cross_version_cache: bool) {
    let change = crate::store::WorkerChange { cache_options: Some(crate::items::WorkerCache { enabled: true, cross_version_cache }), ..Default::default() };
    env.store.change_worker_async(None, script, change).await.unwrap();
}

const PUBLIC: &str = "cache-control=public,max-age%3D60";

#[tokio::test]
async fn a_workers_public_answers_are_kept_once_its_cache_is_on() {
    let env = setup().await;
    let (_, shop) = counter(&env).await;
    let page = |path: &str, says: &str| format!("/c/{path}?{says}");
    // off: as ever
    let a = page("a", PUBLIC);
    for n in 1..=2 {
        let r = get(&env, "example.com", &a).await;
        assert_eq!((seen(&r), r.body.clone()), ((200, "NONE"), format!("run {n} GET -")));
    }
    assert_eq!(why(&env, "/c/a"), "worker");
    cache_on(&env, "counter", false).await;
    assert_eq!(seen(&get(&env, "example.com", &a).await), (200, "MISS"));
    let r = get(&env, "example.com", &a).await;
    assert_eq!((seen(&r), r.body.as_str(), r.header("age").is_some()), ((200, "HIT"), "run 3 GET -", true));
    assert_eq!(shop.asked("/count/c/a"), 3, "a hit does not run the script");
    // parts of it, and what the visitor has already, are cut from the copy
    let r = send(&env, "HEAD", "example.com", &a, "", "").await;
    assert_eq!((seen(&r), r.body.as_str()), ((200, "HIT"), ""));
    let r = send(&env, "GET", "example.com", &a, "Range: bytes=0-2\r\n", "").await;
    assert_eq!((seen(&r), r.body.as_str()), ((206, "HIT"), "run"));
    assert_eq!(send(&env, "GET", "example.com", &a, "If-None-Match: \"3\"\r\n", "").await.status, 304);
    // a first visitor who asks for a part or a head has the script answer whole, once
    let b = page("b", PUBLIC);
    let r = send(&env, "GET", "example.com", &b, "Range: bytes=4-4\r\n", "").await;
    assert_eq!((seen(&r), r.body.as_str()), ((206, "MISS"), "1"));
    assert_eq!(get(&env, "example.com", &b).await.body, "run 1 GET -");

    // what does not say it is for everybody is not kept
    for (i, (says, reason)) in [
        ("x=1", "not_public"),
        ("cache-control=max-age%3D60", "not_public"),
        ("cache-control=private,max-age%3D60", "private"),
        ("cache-control=public", "no_lifetime"),
        ("cache-control=public,max-age%3D60&set-cookie=a%3Db", "set_cookie"),
        ("cache-control=public,max-age%3D60&vary=cookie", "vary"),
    ]
    .into_iter()
    .enumerate()
    {
        let uri = page(&format!("no{i}"), says);
        get(&env, "example.com", &uri).await;
        let r = get(&env, "example.com", &uri).await;
        assert!(r.body.starts_with("run 2 "), "{says}: {}", r.body);
        assert_eq!(why(&env, &format!("/c/no{i}")), reason, "{says}");
    }
    // who comes with credentials, or a body, is answered by the script itself
    for (method, extra, body) in [("GET", "Authorization: Bearer x\r\n", ""), ("POST", "", "x")] {
        let before = shop.asked("/count/c/a");
        let r = send(&env, method, "example.com", &a, extra, body).await;
        assert_eq!((r.header("fcf-cache-status"), shop.asked("/count/c/a")), (Some("DYNAMIC"), before + 1), "{method}");
    }
    assert_eq!(seen(&get(&env, "example.com", &a).await), (200, "HIT"));
    // a cache rule that says no is heard
    rule(&env, &env.zone, json!({ "expression": "http.request.uri.path eq \"/c/a\"", "cache": false }));
    assert_eq!((seen(&get(&env, "example.com", &a).await), why(&env, "/c/a")), ((200, "BYPASS"), "rule_bypass"));
    rule(&env, &env.zone, json!({ "expression": "http.request.uri.path eq \"/nothing\"", "cache": false }));

    // a header for caches alone: a long life here, none at the visitor's; the edge's own is not passed on
    let c = page("c", "cache-control=no-cache&cloudflare-cdn-cache-control=max-age%3D600");
    get(&env, "example.com", &c).await;
    let r = get(&env, "example.com", &c).await;
    assert_eq!((seen(&r), r.header("cache-control"), r.header("cloudflare-cdn-cache-control")), ((200, "HIT"), Some("no-cache"), None));
}

#[tokio::test]
async fn a_new_version_of_a_worker_starts_afresh_and_purges_find_its_copies() {
    let env = setup().await;
    let (_, shop) = counter(&env).await;
    cache_on(&env, "counter", false).await;
    let a = format!("/c/a?{PUBLIC}&cache-tag=news");
    let run = |r: Reply| r.body.split(' ').nth(1).unwrap().to_string();
    get(&env, "example.com", &a).await;
    assert_eq!(run(get(&env, "example.com", &a).await), "1");
    // purged by URL, by tag, and all of the zone
    let purges: [&dyn Fn() -> usize; 3] = [
        &|| env.edge.cache.purge_urls(&env.zone, &["https://example.com/c/a".into()], false),
        &|| env.edge.cache.purge_tags(&env.zone, &["news".into()]),
        &|| env.edge.cache.purge_zone(&env.zone),
    ];
    for (i, purge) in purges.iter().enumerate() {
        assert_eq!(purge(), 1, "{i}");
        assert_eq!(run(get(&env, "example.com", &a).await), (i + 2).to_string());
    }
    let tagged = get(&env, "example.com", &a).await;
    assert_eq!((seen(&tagged), tagged.header("cache-tag")), ((200, "HIT"), None));
    // a new version, or another variable
    env.store.put_worker("counter", Some(format!("{COUNTER}\n// v2")), None).unwrap();
    assert_eq!(seen(&get(&env, "example.com", &a).await), (200, "MISS"));
    env.store.put_worker("counter", None, Some([("A".to_string(), "1".to_string())].into())).unwrap();
    assert_eq!(seen(&get(&env, "example.com", &a).await), (200, "MISS"));
    // unless the versions share what they keep
    cache_on(&env, "counter", true).await;
    get(&env, "example.com", &a).await;
    env.store.put_worker("counter", Some(format!("{COUNTER}\n// v3")), None).unwrap();
    assert_eq!(seen(&get(&env, "example.com", &a).await), (200, "HIT"));
    // ten visitors at once: one run
    env.edge.cache.purge_zone(&env.zone);
    let before = shop.asked("/count/c/a");
    let all = crate::sync::futures_join_all((0..10).map(|_| Box::pin(get(&env, "example.com", &a))).collect::<Vec<_>>()).await;
    assert!(all.iter().all(|r| r.status == 200));
    assert_eq!(shop.asked("/count/c/a"), before + 1);
}

#[tokio::test]
async fn a_worker_that_fails_or_is_slow_is_covered_by_its_last_answer() {
    let env = setup().await;
    let (_, shop) = counter(&env).await;
    cache_on(&env, "counter", true).await;
    tokio::spawn(env.edge.clone().refresh_stale());
    let key = |uri: &str| format!("http|example.com{uri}\u{1e}wcounter|ae=");
    let swr = "/c/swr?cache-control=public,max-age%3D60,stale-while-revalidate%3D604800";
    get(&env, "example.com", swr).await;
    age(&env, &key(swr), 5 * 86400);
    let r = get(&env, "example.com", swr).await;
    assert_eq!((seen(&r), r.body.as_str()), ((200, "UPDATING"), "run 1 GET -"), "days past its expiry, at once");
    for _ in 0..300 {
        if shop.asked("/count/c/swr") == 2 && env.edge.cache.get(&key(swr)).is_some_and(|e| e.fresh()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(get(&env, "example.com", swr).await.body, "run 2 GET -");
    // the script throws
    let bad = format!("/c/bad?{PUBLIC}&throw=1");
    get(&env, "example.com", &bad).await;
    age(&env, &key(&bad), 100);
    let r = get(&env, "example.com", &bad).await;
    assert_eq!((seen(&r), r.body.as_str()), ((200, "STALE"), "run 1 GET -"));
    age(&env, &key(&bad), 2 * 86400);
    assert_eq!(get(&env, "example.com", &bad).await.status, 500, "but not for ever");
}

#[tokio::test]
async fn a_node_fetches_urls_into_its_cache_past_the_firewall_but_not_past_a_sign_in() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    // nobody gets in without the human check, and the prefetch is no visitor
    env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "not http.user_agent contains \"friend\"", "action": "block" }), true).unwrap();
    shop.say("/page", 200, &[]);
    shop.say("/moved.css", 302, &[("location", "/x")]);
    let urls = |list: &[&str]| list.iter().map(|u| format!("http://shop.test{u}")).collect::<Vec<_>>();
    let run = |list: Vec<String>, purges: Vec<String>| env.edge.clone().prefetch(zone.clone(), list, purges);
    let got = run(urls(&["/a.css", "/page", "/moved.css"]), vec![]).await.unwrap();
    let short = |v: &serde_json::Value| (v["url"].as_str().unwrap().to_string(), v["result"].as_str().unwrap().to_string(), v["reason"].as_str().unwrap_or("").to_string());
    assert_eq!(got.iter().map(short).collect::<Vec<_>>(), vec![
        ("http://shop.test/a.css".into(), "stored".into(), "".into()),
        ("http://shop.test/page".into(), "not_cached".into(), "not_static".into()),
        ("http://shop.test/moved.css".into(), "not_cached".into(), "status".into()),
    ]);
    assert_eq!((got[0]["status"].clone(), got[0]["bytes"].clone()), (json!(200), json!("/a.css answer 1".len())));
    assert_eq!(short(&run(urls(&["/a.css"]), vec![]).await.unwrap()[0]).1, "fresh");
    let r = send(&env, "GET", "shop.test", "/a.css", "User-Agent: friend\r\n", "").await;
    assert_eq!((seen(&r), shop.asked("/a.css")), ((200, "HIT"), 1), "the first visitor finds it");
    assert_eq!(why(&env, "/page"), "never asked", "it is not in the log");
    // another zone's name is not fetched
    assert_eq!(run(vec!["http://example.com/a.css".into()], vec![]).await.unwrap()[0]["reason"], "not_this_zone");
    let snap = env.store.snapshot();
    assert!(prefetch::check(&snap, &zone, &urls(&["/a.css"])).is_ok());
    for bad in [vec![], vec!["http://example.com/a.css".to_string()], vec!["/a.css".to_string()], urls(&["/a.css"; 31])] {
        assert!(prefetch::check(&snap, &zone, &bad).is_err(), "{bad:?}");
    }
    // a purge that is still on its way is waited for: then the page is fetched anew
    let (got, _) = tokio::join!(run(urls(&["/a.css"]), vec!["p1".into()]), async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(shop.asked("/a.css"), 1, "nothing is fetched before it is here");
        cache::apply_purge(&env.edge.cache, "p1", &zone, true, &[], &[], &[]);
    });
    assert_eq!((short(&got.unwrap()[0]).1.as_str(), shop.asked("/a.css")), ("stored", 2));

    // one the configuration held already when this node started has nothing to take here: it is not waited for
    env.edge.cache.purges_before(["p0".to_string()].into_iter());
    let started = Instant::now();
    assert_eq!(short(&run(urls(&["/a.css"]), vec!["p0".into(), "p1".into()]).await.unwrap()[0]).1, "fresh");
    assert!(started.elapsed() < Duration::from_secs(5));

    // a zone that takes only visitors with a certificate gives nothing to a prefetch
    env.store.update_setting(&zone, "mtls", json!("on")).unwrap();
    let got = run(urls(&["/b.css"]), vec![]).await.unwrap();
    assert_eq!((got[0]["result"].clone(), got[0]["status"].clone(), shop.asked("/b.css")), (json!("failed"), json!(403), 0));
    // no request from outside passes for one
    let r = send(&env, "GET", "shop.test", "/c.css", "User-Agent: Mozilla/5.0 (compatible; fucf-prefetch/1.0)\r\n", "").await;
    assert_eq!(r.status, 403);

    // a Worker is not run for nothing, and with its cache on its answer is kept
    deploy(&env, "w", "example.com/w/*", r#"export default { fetch() { return new Response("w", { headers: { "cache-control": "public, max-age=60" } }); } };"#);
    let one = || env.edge.clone().prefetch(env.zone.clone(), vec!["http://example.com/w/a".into()], vec![]);
    assert_eq!(one().await.unwrap()[0]["reason"], "worker");
    cache_on(&env, "w", false).await;
    assert_eq!(one().await.unwrap()[0]["result"], "stored");
    assert_eq!(seen(&get(&env, "example.com", "/w/a").await), (200, "HIT"));
}

/// An origin that takes each request and hangs up without a word `lose`
/// times, then answers; the methods it was sent.
async fn quitter(lose: usize) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let got: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let log = got.clone();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let method = String::from_utf8_lossy(&buf[..n]).split(' ').next().unwrap_or("").to_string();
            let seen = {
                let mut log = log.lock().unwrap();
                log.push(method);
                log.len()
            };
            if seen > lose {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            }
        }
    });
    (port, got)
}

#[tokio::test]
async fn a_request_whose_connection_is_lost_is_sent_again_only_when_it_changes_nothing() {
    let env = setup().await;
    let (zone, _) = shop(&env).await;
    let point = |port: u16| {
        env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port, "priority": 1 }), true).unwrap();
    };
    let (port, got) = quitter(1).await;
    point(port);
    assert_eq!(ask(&env, "/x").await.status, 200, "asked once more");
    assert_eq!(*got.lock().unwrap(), ["GET", "GET"]);
    // a visitor's GET as browsers send it: without a length
    for old in env.store.items::<OriginRule>(&zone).unwrap().into_iter().filter(|r| r.priority == 1) {
        env.store.delete_item::<OriginRule>(&zone, &old.meta.id).unwrap();
    }
    let (port, got) = quitter(9).await;
    point(port);
    let s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
    let r = exchange(s, "GET /x HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n".into()).await;
    assert_eq!((r.status, got.lock().unwrap().len()), (502, 2), "but only once");
    // an order placed is not placed twice, on this address or the next
    let mut other = rec("@", "A", "127.0.0.2");
    other.proxied = true;
    env.store.create_record(&zone, other).unwrap();
    got.lock().unwrap().clear();
    let r = send(&env, "POST", "shop.test", "/order", "", "one").await;
    assert_eq!((r.status, got.lock().unwrap().clone()), (502, vec!["POST".to_string()]));
}

#[tokio::test]
async fn a_purge_of_something_else_leaves_a_fetch_under_way_alone() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    shop.say("/t.css", 200, &[("cache-control", "max-age=60"), ("cache-tag", "news, shop")]);
    for (path, purge, kept) in [
        ("/a.css", cache_purge(&["https://shop.test/other.css"], &[], &[]), true),
        ("/b.css", cache_purge(&["https://shop.test/b.css"], &[], &[]), false),
        ("/img/c.css", cache_purge(&[], &["shop.test/img/"], &[]), false),
        ("/d.css", cache_purge(&[], &["shop.test/img/"], &["news"]), true),
        ("/t.css", cache_purge(&[], &[], &["news"]), false),
    ] {
        shop.hold.store(true, Ordering::SeqCst);
        // ten at once: one fetch, and after a purge of it one more, not ten
        let visitors = crate::sync::futures_join_all((0..10).map(|_| Box::pin(ask(&env, path))).collect::<Vec<_>>());
        let ((), all) = tokio::join!(
            async {
                while shop.asked(path) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                purge(&env, &zone);
                shop.hold.store(false, Ordering::SeqCst);
                shop.go.notify_waiters();
            },
            visitors
        );
        assert!(all.iter().all(|r| r.status == 200));
        assert_eq!(shop.asked(path), if kept { 1 } else { 2 }, "{path}");
        assert_eq!(seen(&ask(&env, path).await), (200, "HIT"), "{path}");
    }
}

type Purging = Box<dyn Fn(&Env, &str) + Send + Sync>;
fn cache_purge(files: &[&str], prefixes: &[&str], tags: &[&str]) -> Purging {
    let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (files, prefixes, tags) = (own(files), own(prefixes), own(tags));
    Box::new(move |env, zone| {
        cache::apply_purge(&env.edge.cache, "p", zone, false, &files, &prefixes, &tags);
    })
}

#[tokio::test]
async fn a_copy_that_lived_by_expires_is_renewed_by_a_304_that_says_nothing_of_it() {
    let env = setup().await;
    let (_, shop) = shop(&env).await;
    let at = |secs: i64| (chrono::Utc::now() + chrono::Duration::seconds(secs)).format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    shop.say("/a.css", 200, &[("date", &at(-100)), ("expires", &at(-40)), ("etag", "\"1\"")]);
    ask(&env, "/a.css").await;
    let key = "http|shop.test/a.css|ae=";
    assert_eq!(env.edge.cache.get(key).unwrap().ttl, Duration::from_secs(60));
    age(&env, key, 100);
    shop.say("/a.css", 304, &[("etag", "\"1\"")]);
    assert_eq!(seen(&ask(&env, "/a.css").await), (200, "REVALIDATED"));
    assert_eq!(seen(&ask(&env, "/a.css").await), (200, "HIT"));
}

#[tokio::test]
async fn a_cache_rules_key_and_times_count_for_a_worker_too() {
    let env = setup().await;
    counter(&env).await;
    cache_on(&env, "counter", true).await;
    rule(&env, &env.zone, json!({ "expression": "", "cache": true, "cache_key_cookies": ["variant"], "stale_if_error": 259_200, "stale_while_revalidate": 0 }));
    let a = format!("/c/a?{PUBLIC}&throw=1");
    let of = |cookie: &'static str| send(&env, "GET", "example.com", "/c/v?cache-control=public,max-age%3D60", cookie, "");
    assert_eq!(seen(&of("Cookie: variant=alice\r\n").await), (200, "MISS"));
    assert_eq!(seen(&of("Cookie: variant=bob\r\n").await), (200, "MISS"), "another variant is another copy");
    assert_eq!(seen(&of("Cookie: variant=alice; other=1\r\n").await), (200, "HIT"));
    get(&env, "example.com", &a).await;
    age(&env, &format!("http|example.com{a}\u{1e}wcounter\u{1f}cvariant=|ae="), 2 * 86400);
    assert_eq!(seen(&get(&env, "example.com", &a).await), (200, "STALE"), "three days, as the rule says");
    // one copy whatever the query string
    rule(&env, &env.zone, json!({ "expression": "", "cache": true, "ignore_query": true }));
    get(&env, "example.com", &format!("/c/q?{PUBLIC}&x=1")).await;
    assert_eq!(seen(&get(&env, "example.com", &format!("/c/q?{PUBLIC}&x=2")).await), (200, "HIT"));
}

#[tokio::test]
async fn what_browsers_are_told_is_the_visitors_alone() {
    let env = setup().await;
    let (zone, shop) = shop(&env).await;
    shop.say("/a.css", 200, &[("cache-control", "max-age=60")]);
    rule(&env, &zone, json!({ "expression": "", "cache": true, "browser_ttl": 86400 }));
    assert_eq!(ask(&env, "/a.css").await.header("cache-control"), Some("public, max-age=86400"));
    // a Worker whose cache is on says itself what a browser may do
    env.store.update_setting(&env.zone, "browser_cache_ttl", json!(7200)).unwrap();
    deploy(&env, "own", "example.com/own", r#"export default { fetch() { return new Response("x", { headers: { "cache-control": "private, no-store", "cdn-cache-control": "max-age=600" } }); } };"#);
    cache_on(&env, "own", false).await;
    for label in ["MISS", "HIT"] {
        let r = get(&env, "example.com", "/own").await;
        assert_eq!((seen(&r), r.header("cache-control")), ((200, label), Some("private, no-store")));
    }
    // another node of the fleet gets the origin's lifetime: its own copy lives by it
    env.store.save_node(None, json!({ "name": "lower", "ipv4": "127.0.0.1" })).unwrap();
    let r = ask(&env, "/a.css").await;
    assert_eq!((seen(&r), r.header("cache-control")), ((200, "HIT"), Some("max-age=60")));
}
