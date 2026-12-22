//! The scraping limit (crate::edge::scrapelimit) through the edge: who is
//! held back, with what, and who never is.

use super::*;
use axum::response::IntoResponse;

/// An origin of pages (`/p/...`), an API (`/api/...`, `/v1/...`), files and a WebSocket.
async fn site(env: &Env) -> String {
    let app = axum::Router::new().fallback(|req: AxRequest| async move {
        let path = req.uri().path().to_string();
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
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_reuseaddr(true).unwrap();
        s.bind((self.1, 0).into()).unwrap();
        exchange(s.connect(([127, 0, 0, 1], self.0.port).into()).await.unwrap(), raw(method, "pages.test", path, headers, body)).await
    }
    async fn get(&self, path: &str, headers: &str) -> Reply {
        self.ask("GET", path, headers, "").await
    }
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
    // 30 pages: the status page, one for its repeats, 28 of these, and one that goes over
    assert_eq!((read, stopped.status), (29, 429), "{}", stopped.head);
    let wait: u64 = stopped.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=60).contains(&wait));
    let said = env.edge.waf.events(&zone, 10);
    assert_eq!((said.len(), said[0].source.as_str(), said[0].rule_id.as_str(), said[0].action.as_str()), (1, "scraping", "program", "block"), "once, not for each request");
    assert_eq!(said[0].description, "Page scraping (program): 30 different pages and 39 repeats in 5 minutes, limit 30 (base 30): held back for 60 s");
    // its API calls, WebSocket and POSTs go on; so does a browser at the same address
    assert_eq!(me.get("/api/data/1", CURL).await.status, 200);
    assert_eq!(me.get("/x", "User-Agent: komari-agent/1.0\r\nAccept: application/json\r\n").await.status, 200);
    let ws = "User-Agent: Go-http-client/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    assert_ne!(me.get("/ws", ws).await.status, 429);
    assert_eq!(me.ask("POST", "/p/1", CURL, "x").await.status, 200);
    assert_eq!(me.get("/p/1", CHROME).await.status, 200);
    assert_eq!(me.get("/p/1", "User-Agent: python-requests/2.32\r\n").await.status, 429, "a new name is no way out");
    // the automatic firewall does not ban an address for it
    assert!(!env.edge.waf.events(&zone, 10).iter().any(super::super::autofw::counts));
    // whoever a skip rule lets through is not asked
    env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "http.request.uri.path wildcard \"/p/*\"", "action": "skip" }), true).unwrap();
    assert_eq!(me.get("/p/1", CURL).await.status, 200);
}

#[tokio::test]
async fn pages_fetched_as_if_they_were_an_api_are_held_back_too() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 2]);
    let json = "User-Agent: curl/8.5.0\r\nAccept: application/json\r\n";
    let read = {
        let mut n = 0;
        while me.get(&format!("/gone/{n}"), json).await.status == 404 {
            n += 1;
            assert!(n < 40, "never held back");
        }
        n
    };
    assert_eq!(read, 31);
    assert_eq!(me.get("/api/data/1", json).await.status, 429, "asking for JSON is believed no more");
    assert_eq!(env.edge.waf.events(&zone, 10).len(), 1);
}

#[tokio::test]
async fn a_browser_reads_on_after_the_check_and_clicks_when_it_goes_on_too_long() {
    let env = setup().await;
    let zone = site(&env).await;
    let me = Client(&env, [127, 0, 7, 3]);
    for i in 0..91 {
        assert_eq!(me.get(&format!("/p/{i}"), CHROME).await.status, 200, "{i}");
    }
    let r = me.get("/p/91", CHROME).await;
    assert!(r.status == 403 && r.header("fcf-mitigated") == Some("challenge") && r.body.contains("\"c\":false"), "the check in the background: {} {}", r.status, r.head);
    assert_eq!(env.edge.waf.events(&zone, 1)[0].action, "js_challenge");
    // another browser of the address has pages of its own
    let other = CHROME.replace("131.0", "130.0");
    assert_eq!(me.get("/p/1", &other).await.status, 200);
    let ua = CHROME.lines().next().unwrap().trim_start_matches("User-Agent: ").to_string();
    let with = |click: bool| format!("{CHROME}Cookie: {}={}\r\n", waf::CLEARANCE_COOKIE, env.edge.waf.clearance_for(&zone, me.1.into(), &ua, click));
    let passed = with(false);
    // (three times as many with the pass, half for having been held back once, less as the site gets busy)
    let mut read = 0;
    let r = loop {
        let r = me.get(&format!("/q/{read}"), &passed).await;
        if r.status != 200 {
            break r;
        }
        read += 1;
        assert!(read < 200, "never held back");
    };
    assert!((60..=136).contains(&read), "{read}");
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
    // 60 pages before and these: the site gets busy, and the limit of an address (360) comes down with it
    assert!((100..=360).contains(&read), "{read}");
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
