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
pub(super) async fn site(env: &Env) -> (String, Asked) {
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

/// A visitor who claims an Access sign-in (only the edge can say so, and it
/// takes the claim off) does not get those headers past the cache's filter,
/// nor does one whose `Authorization` a rule of the zone takes off.
#[tokio::test]
async fn a_claimed_sign_in_does_not_let_such_headers_into_a_kept_page() {
    let env = setup().await;
    let (zone, asked) = site(&env).await;
    let evil = "X-Forwarded-Host: evil.example\r\nX-Original-URL: /admin\r\n";
    let r = ask(&env, "GET", "/echo/claimed", &format!("{evil}Cf-Access-Jwt-Assertion: x\r\n")).await;
    assert_eq!(status(&r), (200, Some("MISS")));
    assert!(!r.body.contains("evil.example") && !r.body.contains("/admin") && !r.body.to_ascii_lowercase().contains("cf-access"), "{}", r.body);
    assert_eq!(status(&ask(&env, "GET", "/echo/claimed", "").await), (200, Some("HIT")));

    env.store
        .save_item::<crate::items::TransformRule>(
            &zone,
            None,
            json!({ "expression": "starts_with(http.request.uri.path, \"/echo/t\")", "remove_request_headers": ["Authorization"], "set_request_headers": { "X-Forwarded-Port": "8443" } }),
            true,
        )
        .unwrap();
    let r = ask(&env, "GET", "/echo/t", &format!("{evil}Authorization: Bearer x\r\n")).await;
    assert_eq!(status(&r), (200, Some("MISS")));
    assert!(!r.body.contains("evil.example") && !r.body.contains("/admin"), "{}", r.body);
    assert!(r.body.contains("x-forwarded-port: 8443"), "what the rule sets stays: {}", r.body);
    assert_eq!(asked.lock().unwrap().len(), 2);
}

/// A body that holds nothing and says so only when it ends, as HTTP/3's do.
fn late_end() -> Body {
    Outbound(tokio::sync::mpsc::channel(1).1).boxed()
}

/// The answer to a GET that brings a body is that visitor's alone: an origin
/// may have read the body, which is no part of the cache's key.
#[tokio::test]
async fn a_get_with_a_body_has_no_part_in_the_cache() {
    let env = setup().await;
    let (_, asked) = site(&env).await;
    for extra in ["", "Content-Type: application/x-www-form-urlencoded\r\n"] {
        let r = send(&env, "GET", "cdn.test", "/echo/form", extra, "q=evil").await;
        assert_eq!(status(&r), (200, Some("DYNAMIC")), "{}", r.body);
        assert!(r.body.contains("content-length: 6"), "the origin still gets it: {}", r.body);
    }
    assert_eq!(status(&ask(&env, "GET", "/echo/form", "").await), (200, Some("MISS")), "nothing of it was kept");
    assert_eq!(status(&send(&env, "GET", "cdn.test", "/echo/form", "", "q=evil").await), (200, Some("DYNAMIC")), "nor is it answered from there");
    // over HTTP/3 whether there is a body is known only when the stream ends: an empty one is none
    let empty = || late_end();
    for want in ["MISS", "HIT"] {
        let req = Request::builder().method("GET").version(hyper::Version::HTTP_3).uri("https://cdn.test/echo/h3").body(empty()).unwrap();
        let resp = respond(env.edge.clone(), "127.0.0.1:4000".parse().unwrap(), true, req).await;
        assert_eq!(resp.headers().get("fcf-cache-status").unwrap(), want);
    }
    assert_eq!(asked.lock().unwrap().len(), 5);
}

/// What a visitor says an edge in front of the origin said never reaches it.
#[tokio::test]
async fn the_origin_hears_the_scheme_from_the_edge() {
    let env = setup().await;
    site(&env).await;
    let r = ask(&env, "GET", "/echo/v", "CF-Visitor: {\"scheme\":\"gopher\"}\r\nCF-Ray: theirs\r\nCF-Connecting-IPv6: 2001:db8::1\r\nCF-Pseudo-IPv4: 240.1.2.3\r\n").await;
    assert!(r.body.contains("cf-visitor: {\"scheme\":\"http\"}"), "{}", r.body);
    for theirs in ["gopher", "cf-ray", "2001:db8::1", "240.1.2.3"] {
        assert!(!r.body.contains(theirs), "{theirs}: {}", r.body);
    }
}

/// A request over HTTP/2 or HTTP/3 (whose parsers leave `Content-Length`
/// to the server) says one length, and its body is that long; else 400,
/// and the origin never hears of it.
#[tokio::test]
async fn a_request_whose_length_is_not_one_thing_never_reaches_the_origin() {
    let env = setup().await;
    let (_, asked) = site(&env).await;
    let ask = |lengths: &[&str], body: &'static str| {
        let mut b = Request::builder().method("POST").version(hyper::Version::HTTP_3).uri("https://cdn.test/echo/post");
        for l in lengths {
            b = b.header("content-length", *l);
        }
        let req = b.header("transfer-encoding", "chunked").body(full(body)).unwrap();
        respond(env.edge.clone(), "127.0.0.1:4000".parse().unwrap(), true, req)
    };
    for (lengths, body) in [(&["5", "10"][..], "hello"), (&["5"][..], "hello\r\n\r\nGET /admin HTTP/1.1"), (&["+5"][..], "hello"), (&["5"][..], "hi")] {
        let resp = ask(lengths, body).await;
        assert_eq!(resp.status(), 400, "{lengths:?} {body:?}");
    }
    assert!(asked.lock().unwrap().is_empty());
    let resp = ask(&["5", "5"], "hello").await;
    assert_eq!(resp.status(), 200);
    let seen = asked.lock().unwrap()[0].2.clone();
    assert_eq!(seen.get_all("content-length").iter().collect::<Vec<_>>(), vec!["5"]);
    assert!(seen.get("transfer-encoding").is_none());
}

/// The edge's own pages are not framed by other sites nor read as another type.
#[tokio::test]
async fn the_edges_own_pages_carry_their_security_headers() {
    let env = setup().await;
    let error = send(&env, "GET", "nowhere.test", "/", "Accept: text/html\r\n", "").await;
    assert_eq!(error.status, 404);
    assert_eq!((error.header("x-frame-options"), error.header("x-content-type-options")), (Some("SAMEORIGIN"), Some("nosniff")));
    assert_eq!(error.header("referrer-policy"), Some("same-origin"));
    env.store.update_setting(&env.zone, "security_level", json!("under_attack")).unwrap();
    let challenge = send(&env, "GET", "example.com", "/", "Accept: text/html\r\nUser-Agent: Mozilla/5.0\r\n", "").await;
    assert_eq!((challenge.status, challenge.header("x-content-type-options")), (403, Some("nosniff")), "{}", challenge.head);
}

/// A compressed page that unpacks to more than the edge rewrites is passed
/// on as it came: never cut short with the script put in.
#[tokio::test]
async fn a_page_too_large_to_rewrite_is_passed_on_whole() {
    use std::io::Write;
    let mut page = b"<html><head></head><body>".to_vec();
    page.resize(17 << 20, b'a');
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&page).unwrap();
    let packed = gz.finish().unwrap();
    let mut resp = Response::new(full(packed.clone()));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    resp.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let out = rewrite_page(resp, with_script).await;
    assert_eq!(out.headers().get(header::CONTENT_ENCODING).map(|v| v.as_bytes()), Some(&b"gzip"[..]));
    assert_eq!(out.into_body().collect().await.unwrap().to_bytes(), packed);
}

/// What the origin said must be revalidated is not answered stale when the
/// origin fails; `stale-if-error=N` bounds how long anything else is.
#[tokio::test]
async fn a_copy_that_must_be_revalidated_is_not_served_stale() {
    let env = setup().await;
    site(&env).await;
    assert_eq!(status(&ask(&env, "GET", "/down/x.js", "").await), (200, Some("MISS")));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    DOWN.store(true, Ordering::SeqCst);
    let r = ask(&env, "GET", "/down/x.js", "").await;
    DOWN.store(false, Ordering::SeqCst);
    assert_eq!(r.status, 503, "{}", r.head);
    let h = |cc: &'static str| {
        let mut h = HeaderMap::new();
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
        h
    };
    assert_eq!(cache::stale_if_error(&h("max-age=60")), cache::STALE_IF_ERROR);
    assert_eq!(cache::stale_if_error(&h("max-age=60, stale-if-error=30")), Duration::from_secs(30));
    assert_eq!(cache::stale_if_error(&h("max-age=60, stale-if-error=999999")), cache::STALE_IF_ERROR);
    assert_eq!(cache::stale_if_error(&h("max-age=60, proxy-revalidate")), Duration::ZERO);
}

/// A compressed copy the origin sent without `Vary` is served with
/// `Vary: Accept-Encoding`: a cache after the edge does not hand it to a
/// client that cannot read it.
#[tokio::test]
async fn a_compressed_copy_tells_caches_after_the_edge_that_it_varies() {
    let env = setup().await;
    for label in ["MISS", "HIT"] {
        let r = send(&env, "GET", "example.com", "/zstd-origin/always/a.css", "Accept-Encoding: zstd\r\n", "").await;
        assert_eq!((r.header("fcf-cache-status"), r.header("content-encoding")), (Some(label), Some("zstd")), "{}", r.head);
        assert_eq!(r.header("vary"), Some("accept-encoding"), "{}", r.head);
    }
}

/// An origin that only sends `Expires` is heard: one in the past is not
/// kept for the default two hours, one ahead is kept.
#[tokio::test]
async fn an_expires_in_the_past_is_not_kept_and_one_ahead_is() {
    let env = setup().await;
    let (_, asked) = site(&env).await;
    for _ in 0..2 {
        assert_eq!(status(&ask(&env, "GET", "/expires/past.js", "").await), (200, Some("BYPASS")));
    }
    assert_eq!(status(&ask(&env, "GET", "/expires/future.js", "").await), (200, Some("MISS")));
    assert_eq!(status(&ask(&env, "GET", "/expires/future.js", "").await), (200, Some("HIT")));
    assert_eq!(asked.lock().unwrap().len(), 3);
}

/// What the origin was asked last: method and the headers named.
fn last_asked(asked: &Asked, names: &[&str]) -> (String, Vec<Option<String>>) {
    let log = asked.lock().unwrap();
    let (method, _, headers) = log.last().unwrap();
    (method.clone(), names.iter().map(|n| headers.get(*n).map(|v| v.to_str().unwrap().to_string())).collect())
}

/// A browser revalidating a file the edge does not have yet, asking for
/// its headers alone, or for all of it as a range (as for media), gets
/// what it asked for, and the file is fetched whole and kept: the next
/// visitor gets it from the cache instead of the origin.
#[tokio::test]
async fn a_miss_that_asks_for_less_than_the_file_still_keeps_it() {
    let env = setup().await;
    let (_, asked) = site(&env).await;
    // "/asset/a.js" is 11 bytes long: its entity tag is "11"
    let r = ask(&env, "GET", "/asset/a.js", "If-None-Match: \"11\"\r\n").await;
    assert_eq!(status(&r), (304, Some("MISS")));
    assert_eq!(last_asked(&asked, &["if-none-match"]), ("GET".to_string(), vec![None]));
    let r = ask(&env, "GET", "/asset/a.js", "").await;
    assert_eq!((status(&r), r.body.len()), ((200, Some("HIT")), 2000));
    // an older version: the whole file, from the cache
    let r = ask(&env, "GET", "/asset/a.js", "If-None-Match: \"old\"\r\n").await;
    assert_eq!((status(&r), r.body.len()), ((200, Some("HIT")), 2000));

    let r = ask(&env, "HEAD", "/asset/b.js", "").await;
    assert_eq!((status(&r), r.header("content-length"), r.body.as_str()), ((200, Some("MISS")), Some("2000"), ""));
    assert_eq!(last_asked(&asked, &[]).0, "GET");
    assert_eq!(status(&ask(&env, "GET", "/asset/b.js", "").await), (200, Some("HIT")));

    let r = ask(&env, "GET", "/asset/c.js", "Range: bytes=0-\r\n").await;
    assert_eq!((status(&r), r.header("content-range"), r.body.len()), ((206, Some("MISS")), Some("bytes 0-1999/2000"), 2000));
    assert_eq!(last_asked(&asked, &["range"]), ("GET".to_string(), vec![None]));
    let r = ask(&env, "GET", "/asset/c.js", "Range: bytes=0-\r\n").await;
    assert_eq!((status(&r), r.header("content-range")), ((206, Some("HIT")), Some("bytes 0-1999/2000")));
    assert_eq!(asked.lock().unwrap().len(), 3, "one trip to the origin a file");

    // any other range still goes to the origin as asked, and is not kept
    let r = ask(&env, "GET", "/asset/d.js", "Range: bytes=10-19\r\n").await;
    assert_eq!((r.status, r.header("content-range"), r.body.len()), (206, Some("bytes 10-19/2000"), 10));
    assert_eq!(last_asked(&asked, &["range"]).1, vec![Some("bytes=10-19".to_string())]);
    assert_eq!(status(&ask(&env, "GET", "/asset/d.js", "").await), (200, Some("MISS")));
    // a page (no file's path, no cache rule) is revalidated at the origin as the visitor asked
    ask(&env, "GET", "/account", "If-None-Match: \"x\"\r\n").await;
    assert_eq!(last_asked(&asked, &["if-none-match"]).1, vec![Some("\"x\"".to_string())]);
    ask(&env, "HEAD", "/account", "").await;
    assert_eq!(last_asked(&asked, &[]).0, "HEAD");
}
