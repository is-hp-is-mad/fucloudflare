//! The edge cache against what an outside visitor can send it (cache
//! poisoning and deception, request framing), and how often it has to go
//! to the origin.

use super::*;

/// What the origin of `cdn.test` was asked: method, path and query, and
/// the request headers, one entry a request.
type Asked = Arc<std::sync::Mutex<Vec<(String, String, HeaderMap)>>>;

/// When an object under `/down/` answers 503 instead.
static DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The zone `cdn.test`, its id, and what its origin was asked. The origin:
/// - `/account…`: a signed-in page (HTML, no caching headers), whatever follows the name;
/// - `/echo…`: the request headers back, cacheable;
/// - `/page.html`: the query back in an HTML page, cacheable;
/// - `/asset/…`: 2000 bytes of script fresh for ten minutes, with an entity tag
///   and a date, answering `If-None-Match`, `HEAD` and `Range` as nginx does;
/// - `/expires/…`: an `Expires` an hour ago (`past`) or ahead, no `Cache-Control`;
/// - `/down/…`: fresh for a second and `must-revalidate`, 503 while [`DOWN`].
async fn site(env: &Env) -> (String, Asked) {
    let asked: Asked = Arc::default();
    let log = asked.clone();
    let app = axum::Router::new().fallback(move |req: AxRequest| {
        let log = log.clone();
        async move {
            use axum::response::IntoResponse;
            let path = req.uri().path().to_string();
            let uri = req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default();
            log.lock().unwrap().push((req.method().to_string(), uri.clone(), req.headers().clone()));
            let n = log.lock().unwrap().len();
            if path.starts_with("/account") {
                return ([("content-type", "text/html; charset=utf-8")], format!("<p>signed in as alice, request {n}</p>")).into_response();
            }
            if path.starts_with("/echo") {
                let lines: Vec<String> = req.headers().iter().map(|(k, v)| format!("{k}: {}", v.to_str().unwrap_or("?"))).collect();
                return ([("content-type", "text/plain"), ("cache-control", "public, max-age=60")], format!("{} {n}\n{}", req.method(), lines.join("\n"))).into_response();
            }
            if path == "/page.html" {
                let html = format!("<a href=\"/signup?{}\">sign up</a> {n}", req.uri().query().unwrap_or(""));
                return ([("content-type", "text/html"), ("cache-control", "public, max-age=60")], html).into_response();
            }
            if path.starts_with("/expires/") {
                let when = if path.contains("past") { chrono::Utc::now() - chrono::Duration::hours(1) } else { chrono::Utc::now() + chrono::Duration::hours(1) };
                let date = chrono::Utc::now().to_rfc2822().replace("+0000", "GMT");
                return ([("expires", when.to_rfc2822().replace("+0000", "GMT")), ("date", date)], format!("expires {n}")).into_response();
            }
            if path.starts_with("/down/") {
                if DOWN.load(Ordering::SeqCst) {
                    return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "down").into_response();
                }
                return ([("cache-control", "max-age=1, must-revalidate")], format!("up {n}")).into_response();
            }
            let etag = format!("\"{}\"", path.len());
            let mut b = axum::http::Response::builder()
                .header("etag", &etag)
                .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                .header("cache-control", "public, max-age=600")
                .header("content-type", "text/javascript");
            if req.headers().get("if-none-match").is_some_and(|v| v.as_bytes() == etag.as_bytes()) {
                return b.status(304).body(axum::body::Body::empty()).unwrap().into_response();
            }
            let data: Vec<u8> = (0..2000u32).map(|i| b'a' + (i % 26) as u8).collect();
            let range = req.headers().get("range").and_then(|v| v.to_str().ok()).and_then(|r| r.strip_prefix("bytes=")?.split_once('-').map(|(a, z)| (a.to_string(), z.to_string())));
            let body = match range {
                Some((a, z)) => {
                    let a: usize = a.parse().unwrap_or(0);
                    let z: usize = z.parse().unwrap_or(1999).min(1999);
                    b = b.status(206).header("content-range", format!("bytes {a}-{z}/2000"));
                    data[a..=z].to_vec()
                }
                None => data,
            };
            b.body(axum::body::Body::from(body)).unwrap().into_response()
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let zone = env.store.create_zone("cdn.test").unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&zone, r).unwrap();
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port, "priority": 100 }), true).unwrap();
    (zone, asked)
}

async fn ask(env: &Env, method: &str, uri: &str, extra: &str) -> Reply {
    send(env, method, "cdn.test", uri, extra, "").await
}

fn status(r: &Reply) -> (u16, Option<&str>) {
    (r.status, r.header("fcf-cache-status"))
}

/// A path that only looks like a file (`/account/x.css`, `/account;x.css`,
/// `/account%2fx.css`) is the visitor's own page at an origin that reads it
/// as `/account`: kept for its extension, the next visitor would get it.
#[tokio::test]
async fn a_page_under_a_path_that_looks_like_a_file_is_not_kept_for_the_next_visitor() {
    let env = setup().await;
    let (zone, asked) = site(&env).await;
    for path in ["/account/x.css", "/account;x.css", "/account.php/logo.png", "/account%2fx.css", "/account%3Bx.js"] {
        let first = ask(&env, "GET", path, "Cookie: session=alice\r\n").await;
        assert!(first.body.contains("alice"), "{path}: {}", first.body);
        let next = ask(&env, "GET", path, "").await;
        assert_eq!(status(&next), (200, Some("DYNAMIC")), "{path}");
    }
    assert_eq!(asked.lock().unwrap().len(), 10, "every one went to the origin");
    // a real file still is kept
    assert_eq!(status(&ask(&env, "GET", "/asset/app.js", "").await), (200, Some("MISS")));
    assert_eq!(status(&ask(&env, "GET", "/asset/app.js", "").await), (200, Some("HIT")));
    // with the armor off, as before (and as Cloudflare's default)
    env.store.update_setting(&zone, "cache_deception_armor", json!("off")).unwrap();
    ask(&env, "GET", "/account/y.css", "").await;
    assert_eq!(status(&ask(&env, "GET", "/account/y.css", "").await), (200, Some("HIT")));
    assert!(env.store.update_setting(&zone, "cache_deception_armor", json!("sometimes")).is_err());
}

/// Tracking parameters stay in the key unless the zone says otherwise: the
/// origin gets them, and a page that shows them would be everybody's.
#[tokio::test]
async fn tracking_parameters_leave_the_key_only_where_the_zone_asks() {
    let env = setup().await;
    let (zone, asked) = site(&env).await;
    let poisoned = ask(&env, "GET", "/page.html?utm_source=crafted", "").await;
    assert!(poisoned.body.contains("utm_source"), "{}", poisoned.body);
    let clean = ask(&env, "GET", "/page.html", "").await;
    assert_eq!(status(&clean), (200, Some("MISS")));
    assert!(!clean.body.contains("utm_source"), "{}", clean.body);
    // opted in: one copy whatever the campaign, and the origin still hears of it
    env.store.update_setting(&zone, "cache_ignore_tracking_params", json!(true)).unwrap();
    env.edge.cache.purge_zone(&zone);
    assert_eq!(status(&ask(&env, "GET", "/page.html?utm_source=a&fbclid=1", "").await), (200, Some("MISS")));
    assert_eq!(status(&ask(&env, "GET", "/page.html?utm_source=b", "").await), (200, Some("HIT")));
    assert_eq!(status(&ask(&env, "GET", "/page.html", "").await), (200, Some("HIT")));
    assert!(asked.lock().unwrap().last().unwrap().1.contains("utm_source=a"));
}

/// Headers frameworks build links and methods from never reach the origin
/// with a request the cache may answer, unless a cache rule keys on them;
/// other requests keep them.
#[tokio::test]
async fn headers_that_would_poison_a_kept_page_do_not_reach_the_origin() {
    let env = setup().await;
    let (zone, asked) = site(&env).await;
    let evil = "X-Forwarded-Host: evil.example\r\nX-HTTP-Method-Override: DELETE\r\nX-Original-URL: /admin\r\nForwarded: host=evil.example\r\nX-Kept: 1\r\n";
    let r = ask(&env, "GET", "/echo/a", evil).await;
    assert_eq!(r.status, 200);
    let seen = r.body.to_ascii_lowercase();
    assert!(!seen.contains("evil.example") && !seen.contains("method-override") && !seen.contains("/admin"), "{}", r.body);
    assert!(seen.contains("x-kept: 1"), "{}", r.body);
    // a request that is never answered from the cache keeps them
    let post = send(&env, "POST", "cdn.test", "/echo/b", evil, "x").await;
    assert!(post.body.contains("evil.example"), "{}", post.body);
    // a cache rule keying on one keeps that one: each value has its own copy
    env.store
        .save_item::<CacheRule>(&zone, None, json!({ "expression": "starts_with(http.request.uri.path, \"/echo/keyed\")", "cache": true, "cache_key_headers": ["X-Forwarded-Host"] }), true)
        .unwrap();
    let keyed = ask(&env, "GET", "/echo/keyed", evil).await;
    assert!(keyed.body.contains("x-forwarded-host: evil.example"), "{}", keyed.body);
    assert!(!keyed.body.to_ascii_lowercase().contains("method-override"), "{}", keyed.body);
    let other = ask(&env, "GET", "/echo/keyed", "").await;
    assert_eq!(status(&other), (200, Some("MISS")), "another copy for another value");
    assert_eq!(asked.lock().unwrap().len(), 4);
}
