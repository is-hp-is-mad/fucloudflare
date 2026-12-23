//! The scraping limit (crate::edge::scrapelimit) through the edge: who is
//! held back, with what, and who never is.

use super::*;
use axum::response::IntoResponse;

/// How often a link good for one visit was opened.
static ONE_VISIT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// An origin of pages (`/p/...`), an API (`/api/...`, `/v1/...`), files and a WebSocket.
async fn site(env: &Env) -> String {
    let app = axum::Router::new().fallback(|req: AxRequest| async move {
        let path = req.uri().path().to_string();
        if path.starts_with("/new/verify/") {
            ONE_VISIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if path.starts_with("/ws") {
            return StatusCode::SWITCHING_PROTOCOLS.into_response();
        }
        if path.starts_with("/v1/") || path.starts_with("/api/data") {
            return ([("content-type", "application/json")], "{}").into_response();
        }
        if path.starts_with("/img/") {
            return ([("content-type", "image/png")], "png").into_response();
        }
        let status = if path.starts_with("/gone/") { StatusCode::NOT_FOUND } else { StatusCode::OK };
        (status, [("content-type", "text/html; charset=utf-8")], format!("<p>{path}</p>")).into_response()
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let zone = env.store.create_zone("pages.test").unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&zone, r).unwrap();
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port }), true).unwrap();
    env.store.update_setting(&zone, "scrape_limit", json!("on")).unwrap();
    zone
}

const CURL: &str = "User-Agent: curl/8.5.0\r\nAccept: */*\r\n";
const CHROME: &str = "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html\r\nAccept-Language: zh-CN\r\nAccept-Encoding: gzip\r\n";

/// A client with an address of its own: what an address tried lately (the
/// managed ruleset's memory) is one for all the tests of the process.
struct Client<'a>(&'a Env, [u8; 4]);

impl Client<'_> {
    async fn ask(&self, method: &str, path: &str, headers: &str, body: &str) -> Reply {
        ask_from(self.1, self.0.port, raw(method, "pages.test", path, headers, body)).await
    }
    async fn get(&self, path: &str, headers: &str) -> Reply {
        self.ask("GET", path, headers, "").await
    }
}

async fn ask_from(ip: [u8; 4], port: u16, request: String) -> Reply {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.set_reuseaddr(true).unwrap();
    s.bind((ip, 0).into()).unwrap();
    exchange(s.connect(([127, 0, 0, 1], port).into()).await.unwrap(), request).await
}

#[tokio::test]
async fn a_program_that_reads_page_after_page_is_held_back_and_its_api_calls_go_on() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 1]);
    // what is no page never counts, however much of it
    for i in 0..80 {
        assert_eq!(me.get(&format!("/v1/items/{i}"), CURL).await.status, 200);
        assert_eq!(me.get(&format!("/img/{i}"), CURL).await.status, 200);
        assert_eq!(me.ask("POST", &format!("/p/{i}"), CURL, "x").await.status, 200);
    }
    // nor a file that is not there, whatever the site says so with
    for i in 0..60 {
        assert_eq!(me.get(&format!("/gone/{i}.jar.sha512"), CURL).await.status, 404);
    }
    // nor does looking at one page again and again
    for _ in 0..40 {
        assert_eq!(me.get("/p/status", CURL).await.status, 200);
    }
    let mut read = 0;
    let stopped = loop {
        let r = me.get(&format!("/p/{read}?a=1"), CURL).await;
        if r.status != 200 {
            break r;
        }
        read += 1;
        assert!(read < 40, "never held back");
    };
    // 31 pages: the status page once, and 30 of these, the last of which goes over
    assert_eq!((read, stopped.status), (30, 429), "{}", stopped.head);
    let wait: u64 = stopped.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&wait));
    let said = env.edge.waf.events(&zone, 10);
    assert_eq!((said.len(), said[0].source.as_str(), said[0].rule_id.as_str(), said[0].action.as_str()), (1, "scraping", "program", "block"), "once, not for each request");
    assert_eq!(said[0].description, "Page scraping (program): 31 new pages in 5 minutes, limit 30 (base 30): held back for 60 s");
    // what is no page goes on, whatever it looks like: an agent, an API client, a download behind the same address
    let okhttp = "User-Agent: okhttp/4.12\r\n";
    assert_eq!(me.get("/v1/items/7", okhttp).await.status, 200);
    assert_eq!(me.get("/v1/new/items/7", okhttp).await.status, 200);
    assert_eq!(me.get("/img/new.png", CURL).await.status, 200);
    assert_eq!(me.get("/api/data/1", CURL).await.status, 200);
    let ws = "User-Agent: Go-http-client/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    assert_ne!(me.get("/ws", ws).await.status, 429);
    assert_eq!(me.ask("POST", "/p/1", CURL, "x").await.status, 200);
    assert_eq!(me.get("/gone/new.jar.sha512", CURL).await.status, 404);
    // so does a monitor's page, and a browser at the same address
    assert_eq!(me.get("/p/status", "User-Agent: Uptime-Kuma/1.23\r\n").await.status, 200);
    assert_eq!(me.get("/p/1", CHROME).await.status, 200);
    // new pages do not: where the site has only pages, where nobody looked yet, by another name, as an API call or an upgrade
    for (path, headers) in [
        ("/p/77", CURL),
        ("/never/seen", CURL),
        ("/p/77", "User-Agent: python-requests/2.32\r\n"),
        ("/p/77", "User-Agent: curl/8.5.0\r\nAccept: application/json\r\n"),
        ("/p/77", "User-Agent: curl/8.5.0\r\nUpgrade: x\r\n"),
    ] {
        let r = me.get(path, headers).await;
        assert!(r.status == 429 && r.header("retry-after").is_some() && !r.body.contains("<p>/"), "{path} {headers}: {}", r.status);
    }
    // an attack is the managed ruleset's all the same
    env.store.update_setting(&zone, "waf", json!("block")).unwrap();
    assert_eq!(me.get("/p/9?id=1%27%20union%20select%20password%20from%20users--", CURL).await.status, 403);
    env.store.update_setting(&zone, "waf", json!("off")).unwrap();
    // the automatic firewall does not ban an address for it
    assert!(!env.edge.waf.events(&zone, 10).iter().filter(|e| e.source == "scraping").any(super::super::autofw::counts));
    // whoever a skip rule lets through is not asked
    env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "http.request.uri.path wildcard \"/p/*\"", "action": "skip" }), true).unwrap();
    assert_eq!(me.get("/p/78", CURL).await.status, 200);
}

#[tokio::test]
async fn an_upgrade_or_an_accept_for_json_is_no_way_to_read_pages_uncounted() {
    let env = setup().await;
    site(&env).await;
    for (n, header) in ["Upgrade: h2c", "Upgrade: websocket", "Accept: application/json"].into_iter().enumerate() {
        let me = Client(&env, [127, 0, 7, 20 + n as u8]);
        let mut read = 0;
        while me.get(&format!("/p/{n}/{read}"), &format!("User-Agent: curl/8.5.0\r\n{header}\r\n")).await.status == 200 {
            read += 1;
            assert!(read < 40, "never held back: {header}");
        }
        assert_eq!(read, 31, "{header}");
        assert_eq!(me.get("/api/data/1", CURL).await.status, 200);
    }
}

/// Many at once: over the limit once, not once for each answer under way.
#[tokio::test]
async fn a_burst_is_one_time_over_the_limit() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 30]);
    let mut all = tokio::task::JoinSet::new();
    for i in 0..90 {
        all.spawn(ask_from(me.1, env.port, raw("GET", "pages.test", &format!("/p/{i}"), CURL, "")));
    }
    while all.join_next().await.is_some() {}
    let v = env.edge.waf.scrape_view(&zone, "on");
    assert!(v["held"].as_array().unwrap().len() == 1 && v["held"][0]["seconds"].as_u64().unwrap() <= 60, "{v}");
}

#[tokio::test]
async fn a_browser_reads_on_after_the_check_and_clicks_when_it_goes_on_too_long() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 3]);
    for i in 0..91 {
        assert_eq!(me.get(&format!("/p/{i}"), CHROME).await.status, 200, "{i}");
    }
    // the styles and pictures of the page it got to see last still come
    let part = CHROME.replace("Accept: text/html", "Accept: image/avif,*/*;q=0.8");
    assert_eq!(me.get("/img/91.png", &part).await.status, 200);
    // a page load is stopped before the origin sees it, where nobody looked yet too: a link good for one visit stays good
    let r = me.get("/new/verify/token", CHROME).await;
    assert_eq!((r.status, ONE_VISIT.load(std::sync::atomic::Ordering::Relaxed)), (403, 0));
    let r = me.get("/p/91", CHROME).await;
    assert!(r.status == 403 && r.header("fcf-mitigated") == Some("challenge") && r.body.contains("\"c\":false"), "the check in the background: {} {}", r.status, r.head);
    assert_eq!(env.edge.waf.events(&zone, 1)[0].action, "js_challenge");
    // another browser of the address has pages of its own
    let other = CHROME.replace("131.0", "130.0");
    assert_eq!(me.get("/o/1", &other).await.status, 200);
    let ua = CHROME.lines().next().unwrap().trim_start_matches("User-Agent: ").to_string();
    let with = |click: bool| format!("{CHROME}Cookie: {}={}\r\n", waf::CLEARANCE_COOKIE, env.edge.waf.clearance_for(&zone, me.1.into(), &ua, click));
    let passed = with(false);
    // (three times as many with the pass, half for having been held back once)
    let mut read = 0;
    let r = loop {
        let r = me.get(&format!("/q/{read}"), &passed).await;
        if r.status != 200 {
            break r;
        }
        read += 1;
        assert!(read < 300, "never held back");
    };
    assert_eq!(read, 136);
    assert!(r.status == 403 && r.body.contains("\"c\":true"), "now with a click: {}", r.status);
    let clicked = with(true);
    for i in 0..150 {
        assert_eq!(me.get(&format!("/r/{i}"), &clicked).await.status, 200, "{i}");
    }
}

#[tokio::test]
async fn a_new_browser_name_for_every_page_does_not_help_and_logging_stops_nobody() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 4]);
    env.store.update_setting(&zone, "scrape_limit", json!("log")).unwrap();
    for i in 0..60 {
        assert_eq!(me.get(&format!("/p/{i}"), CURL).await.status, 200, "{i}");
    }
    let said = env.edge.waf.events(&zone, 10);
    assert_eq!((said.len(), said[0].action.as_str()), (1, "log"));
    env.store.update_setting(&zone, "scrape_limit", json!("on")).unwrap();
    let mut read = 0;
    while me.get(&format!("/n/{read}"), &CHROME.replace("131.0.0", &format!("131.0.{read}"))).await.status == 200 {
        read += 1;
        assert!(read < 500, "never held back");
    }
    assert_eq!(read, 361);
    assert_eq!(env.edge.waf.events(&zone, 1)[0].rule_id, "address");
    assert!(env.store.update_setting(&zone, "scrape_limit", json!("strict")).is_err());
    env.store.update_setting(&zone, "scrape_limit", json!("off")).unwrap();
    assert_eq!(me.get("/n/1", CHROME).await.status, 200);
}

/// A client held back on one node is on the others; its counts add up.
#[tokio::test]
async fn the_nodes_tell_each_other_who_is_held_back() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 5]);
    env.edge.waf.set_reporting();
    while me.get(&format!("/p/{}", env.edge.waf.events(&zone, 10).len() * 1000 + uuid::Uuid::new_v4().as_u128() as usize % 1000), CURL).await.status == 200 {}
    let blocks = env.edge.waf.take_blocks();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].key, "p|127.0.7.5");
    let there = Waf::new();
    there.absorb_blocks(&blocks);
    let v = there.scrape_view(&zone, "on");
    assert_eq!((v["held"][0]["address"].clone(), v["held"][0]["class"].clone()), (json!("127.0.7.5"), json!("program")));
    assert_eq!(v["limits"], json!({ "program": 30, "browser": 90, "address": 360 }));
}
