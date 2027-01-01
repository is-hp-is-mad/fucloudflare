//! The pentest guard (crate::edge::pentestguard) and the check before a
//! sign-in at the built-in site (crate::edge::signin), through the edge.

use super::oncepass::{answer_at, ask_host, node, OTHER_V4, UA, V4};
use super::*;
use crate::edge::pentestguard::{CONFIRMED_COOKIE, NOTICE_ID};
use axum::response::IntoResponse;

const PAGE: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>x</title><script>var a = '</head>';</script></head><body><main>hello</main></body></html>";
const LOADS: [(&str, &str); 3] = [("accept", "text/html,*/*;q=0.8"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];

/// A body sent piece by piece.
struct Sent(tokio::sync::mpsc::Receiver<Result<&'static str, std::io::Error>>);

impl hyper::body::Body for Sent {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        self.0.poll_recv(cx).map(|piece| piece.map(|p| p.map(|p| hyper::body::Frame::data(Bytes::from(p)))))
    }
}

/// A site of `PAGE` under any path, but for some that answer something else.
async fn site(env: &Env) -> (String, Arc<Edge>) {
    let app = axum::Router::new().fallback(|req: AxRequest| async move {
        let html = [("content-type", "text/html; charset=utf-8")];
        match req.uri().path() {
            "/fragment" => (html, "<li>one</li><li>two</li>").into_response(),
            "/sub" => (html, "dmxlc3M6Ly9leGFtcGxl").into_response(),
            "/api" => ([("content-type", "application/json")], "{\"page\":\"<html></html>\"}").into_response(),
            "/strict" => ([("content-type", "text/html"), ("content-security-policy", "default-src 'self'; style-src 'self' 'nonce-abc' 'unsafe-inline'")], PAGE).into_response(),
            "/loose" => ([("content-type", "text/html"), ("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'")], PAGE).into_response(),
            "/kept" => ([("content-type", "text/html"), ("cache-control", "public, max-age=60, no-transform")], PAGE).into_response(),
            "/cached" => ([("content-type", "text/html"), ("cache-control", "public, max-age=60"), ("etag", "\"v1\"")], PAGE).into_response(),
            "/save" => ([("content-type", "text/html"), ("content-disposition", "attachment; filename=a.html")], PAGE).into_response(),
            "/gbk" => ([("content-type", "text/html; charset=gbk")], PAGE).into_response(),
            // the start of a page at once, the rest when it is done
            "/slow" | "/broken" => {
                let broken = req.uri().path() == "/broken";
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<&'static str, std::io::Error>>(4);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(PAGE.split("</main>").next().unwrap())).await;
                    if broken {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let _ = tx.send(Err(std::io::Error::other("gone"))).await;
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(3500)).await;
                    let _ = tx.send(Ok("</main></body></html>")).await;
                });
                (html, axum::body::Body::new(Sent(rx))).into_response()
            }
            "/none" => (StatusCode::NOT_FOUND, html, PAGE).into_response(),
            "/gz" => {
                let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                std::io::Write::write_all(&mut w, PAGE.as_bytes()).unwrap();
                ([("content-type", "text/html"), ("content-encoding", "gzip")], w.finish().unwrap()).into_response()
            }
            _ => (html, PAGE).into_response(),
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let zone = env.store.create_zone("guard.test").unwrap().id;
    for name in ["@", "app", "a.app"] {
        let mut r = rec(name, "A", "127.0.0.1");
        r.proxied = true;
        env.store.create_record(&zone, r).unwrap();
    }
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port }), true).unwrap();
    // (the fcf script goes into pages of its own accord)
    env.store.update_setting(&zone, "challenge_script", json!(false)).unwrap();
    let edge = node(env, "guard-node").await;
    (zone, edge)
}

fn said(body: &str) -> usize {
    body.matches(&format!("id=\"{NOTICE_ID}\"")).count()
}

#[tokio::test]
async fn pages_carry_the_notice_and_nothing_else_does() {
    let env = setup().await;
    let (zone, edge) = site(&env).await;
    let get = |host: &'static str, path: &'static str, headers: Vec<(&'static str, &'static str)>| {
        let edge = edge.clone();
        async move { ask_host(&edge, host, V4, "GET", path, &headers, String::new()).await }
    };
    // a browser's page load, an agent with curl, error pages, a compressed page; before the end of the body, and in the head
    let curl = vec![("user-agent", "curl/8.5.0"), ("accept", "*/*")];
    for (path, headers) in [("/", LOADS.to_vec()), ("/", curl.clone()), ("/none", curl.clone()), ("/gz", curl.clone()), ("/loose", curl.clone())] {
        let (_, head, body) = get("guard.test", path, headers).await;
        assert_eq!(said(&body), 1, "{path}: {body}");
        assert!(body.contains("nobody has been authorized") && body.contains("未授权任何人进行渗透测试") && body.contains("against guard.test"), "{body}");
        assert!(body.contains("style=\"position:fixed") && !body.contains(" hidden>") && body.contains("</p></div></body></html>"), "{path}: {body}");
        assert!(body.contains("var a = '</head>';</script><meta name=\"security-notice\"") && body.contains("</main><div id="), "{body}");
        assert!(head.get("content-length").is_none_or(|n| n.to_str().unwrap() == body.len().to_string()), "{head:?}");
    }
    // where styles of ours would not take, or be reported, it is hidden another way
    let (_, _, body) = get("guard.test", "/strict", curl.clone()).await;
    assert!(said(&body) == 1 && body.contains("data-nosnippet hidden>") && !body.contains("position:fixed"), "{body}");
    // in another charset: nothing but ASCII goes in
    let (_, _, body) = get("guard.test", "/gbk", curl.clone()).await;
    assert!(said(&body) == 1 && body.is_ascii() && body.contains("&#23433;&#20840;"), "{body}");
    // a page sent as it is made comes as it comes; one that breaks off is not passed off as whole
    let peer: SocketAddr = format!("{V4}:40000").parse().unwrap();
    let raw = |path: &str| respond(edge.clone(), peer, true, Request::get(format!("https://guard.test{path}")).header("host", "guard.test").header("user-agent", "curl/8.5.0").body(full(Bytes::new())).unwrap());
    let started = std::time::Instant::now();
    let mut slow = raw("/slow").await.into_body();
    let first = slow.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(first.ends_with(b"hello") && started.elapsed() < Duration::from_millis(3200), "{:?}", started.elapsed());
    let rest = slow.collect().await.unwrap().to_bytes();
    assert_eq!(&rest[..], b"</main></body></html>");
    let mut broken = raw("/broken").await.into_body();
    assert!(broken.frame().await.unwrap().unwrap().into_data().unwrap().ends_with(b"hello") && broken.frame().await.unwrap().is_err());
    // what is no page, no page load, or is not to be changed
    let with = |more: &[(&'static str, &'static str)]| [&[("accept", "*/*")], more].concat();
    for (path, headers) in [
        ("/fragment", curl.clone()),
        ("/sub", curl.clone()),
        ("/api", curl.clone()),
        ("/kept", curl.clone()),
        ("/save", curl.clone()),
        ("/", with(&[("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")])),
        ("/", with(&[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")])),
        ("/", with(&[("x-requested-with", "XMLHttpRequest")])),
    ] {
        let (status, _, body) = get("guard.test", path, headers).await;
        assert!(status == 200 && !body.contains(NOTICE_ID) && !body.contains("security-notice"), "{path}: {body}");
    }
    // the cache keeps the site's page; a copy is not the site's byte for byte
    for _ in 0..2 {
        let (_, head, body) = get("guard.test", "/cached", curl.clone()).await;
        assert!(said(&body) == 1 && head["etag"] == "W/\"v1\"", "{head:?}");
    }
    let (status, _, _) = get("guard.test", "/cached", [curl.clone(), vec![("if-none-match", "W/\"v1\"")]].concat()).await;
    assert_eq!(status, 304);
    // what the edge refuses says it too: that is where a scanner reads it
    let (status, _, body) = get("guard.test", "/?id=1%20UNION%20SELECT%20password%20FROM%20users", curl.clone()).await;
    assert!(status == 403 && said(&body) == 1, "{status} {body}");

    // by host name: its own choice, the closest *. above, the zone's
    let hosts = json!({ "app.guard.test": "off", "*.app.guard.test": "on" });
    env.store.update_setting(&zone, "pentest_guard_hosts", hosts).unwrap();
    env.store.update_setting(&zone, "pentest_guard", json!("off")).unwrap();
    for (host, n) in [("guard.test", 0), ("app.guard.test", 0), ("a.app.guard.test", 1)] {
        assert_eq!(said(&get(host, "/", curl.clone()).await.2), n, "{host}");
    }
    env.store.update_setting(&zone, "pentest_guard", json!("on")).unwrap();
    assert_eq!((said(&get("guard.test", "/", curl.clone()).await.2), said(&get("app.guard.test", "/", curl.clone()).await.2)), (1, 0));
    env.store.update_setting(&zone, "pentest_guard_visible", json!(true)).unwrap();
    assert!(get("guard.test", "/", curl.clone()).await.2.contains("data-nosnippet style=\"margin:0;"));
    for wrong in [json!({ "app.guard.test": "maybe" }), json!({ "App.guard.test": "on" }), json!({ "x": "on" }), json!(["app.guard.test"])] {
        assert!(env.store.update_setting(&zone, "pentest_guard_hosts", wrong.clone()).is_err(), "{wrong}");
    }
}

fn field(body: &str, name: &str) -> String {
    let at = body.find(&format!("name=\"{name}\" value=\"")).unwrap_or_else(|| panic!("{name}: {body}"));
    body[at..].split('"').nth(3).unwrap().replace("&amp;", "&")
}

fn form(body: &str, agree: &str) -> String {
    let enc = |v: String| percent_encoding::utf8_percent_encode(&v, percent_encoding::NON_ALPHANUMERIC).to_string();
    format!("agree={agree}&t={}&to={}", enc(field(body, "t")), enc(field(body, "to")))
}

#[tokio::test]
async fn who_attacked_confirms_before_the_next_page_and_nobody_else_does() {
    let env = setup().await;
    let (zone, edge) = site(&env).await;
    env.store.update_setting(&zone, "bot_fight_mode", json!("off")).unwrap();
    let load = |from: &'static str, path: &'static str, cookie: String| {
        let edge = edge.clone();
        async move { ask_host(&edge, "guard.test", from, "GET", path, &[&LOADS[..], &[("cookie", &cookie)]].concat(), String::new()).await }
    };
    assert_eq!(load(V4, "/shop?a=1&b=2", String::new()).await.0, 200);
    // an attack that was stopped: from then on a browser of that address is asked
    assert_eq!(load(V4, "/?id=1%20UNION%20SELECT%20password%20FROM%20users", String::new()).await.0, 403);
    let (status, head, asked) = load(V4, "/shop?a=1&b=2", String::new()).await;
    assert_eq!((status.as_u16(), head["fcf-mitigated"].to_str().unwrap(), head["cache-control"].to_str().unwrap()), (403, "confirm", "private, no-store, max-age=0"));
    assert!(asked.contains("role=\"dialog\"") && asked.contains("type=\"checkbox\"") && asked.contains("确认并继续") && !asked.contains("hello") && said(&asked) == 1, "{asked}");
    let e = &edge.waf.events(&zone, 1)[0];
    assert_eq!((e.source.as_str(), e.rule_id.as_str(), e.action.as_str()), ("pentest_guard", "attack", "confirm"));
    // not another address, not what is no page load of a browser
    assert_eq!(load(OTHER_V4, "/shop", String::new()).await.0, 200);
    let others: [(&str, &str, &[(&str, &str)]); 6] = [
        ("GET", "/shop", &[("user-agent", "komari-agent/1.0")]),
        ("GET", "/api", &[("accept", "application/json"), ("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")]),
        ("GET", "/api", &[("accept", "*/*")]),
        ("POST", "/form", &LOADS),
        ("GET", "/", &[("accept", "text/html"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")]),
        ("GET", "/.well-known/security.txt", &LOADS),
    ];
    for (method, path, headers) in others {
        assert_eq!(ask_host(&edge, "guard.test", V4, method, path, headers, String::new()).await.0, 200, "{method} {path} {headers:?}");
    }
    // without the tick, or with a form of another browser: asked again
    let send = |ua: &'static str, body: String| {
        let edge = edge.clone();
        async move { ask_host(&edge, "guard.test", V4, "POST", "/cdn-cgi/pentest-guard/confirm", &[("user-agent", ua), ("content-type", "application/x-www-form-urlencoded")], body).await }
    };
    for (ua, body) in [(UA, form(&asked, "")), ("Mozilla/5.0 Firefox/133.0", form(&asked, "on")), (UA, form(&asked, "on").replace("t=1", "t=2")), (UA, "agree=on".into())] {
        let (status, head, _) = send(ua, body).await;
        assert!(status == 303 && head.get("set-cookie").is_none(), "{ua}");
    }
    // ticked: back to the page with the cookie, which gets it
    let (status, head, _) = send(UA, form(&asked, "on")).await;
    assert_eq!((status.as_u16(), head["location"].to_str().unwrap()), (303, "/shop?a=1&b=2"));
    let cookie = head["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    assert!(cookie.starts_with(CONFIRMED_COOKIE) && head["set-cookie"].to_str().unwrap().ends_with("HttpOnly; SameSite=Lax"));
    let (status, _, body) = load(V4, "/shop?a=1&b=2", cookie.clone()).await;
    assert!(status == 200 && body.contains("hello"), "{body}");
    // another attack within the hour does not ask again; a cookie made up does not count
    assert_eq!(load(V4, "/?id=1%20UNION%20SELECT%20password%20FROM%20users", cookie.clone()).await.0, 403);
    assert_eq!(load(V4, "/shop", cookie.clone()).await.0, 200);
    let forged = cookie.replacen('.', "0.", 1);
    assert_eq!(load(V4, "/shop", forged).await.0, 403);
    // the whole address comes back, however long, and as it was asked for
    let long: &'static str = Box::leak(format!("/sso?state={}", "x".repeat(3000)).into_boxed_str());
    assert_eq!(field(&load(V4, long, String::new()).await.2, "to"), long);
    // a link elsewhere is no place to go back to
    let (_, head, _) = send(UA, format!("{}&x=1", form(&asked, "on").split("&to=").next().unwrap()) + "&to=%2F%2Fevil.example").await;
    assert_eq!(head["location"], "/");
    // a skip rule lets a visitor by; so does the switch
    let rule = env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "http.request.uri.path eq \"/open\"", "action": "skip" }), true).unwrap();
    assert_eq!((load(V4, "/open", String::new()).await.0.as_u16(), load(V4, "/shut", String::new()).await.0.as_u16()), (200, 403));
    env.store.delete_item::<FirewallRule>(&zone, &rule.meta.id).unwrap();
    env.store.update_setting(&zone, "pentest_guard_confirm", json!(false)).unwrap();
    let (status, _, body) = load(V4, "/shut", String::new()).await;
    assert!(status == 200 && said(&body) == 1);
}

#[tokio::test]
async fn a_listed_address_is_asked_and_the_human_check_is_on_the_same_page() {
    let env = setup().await;
    let (zone, edge) = site(&env).await;
    let lists = crate::edge::reputation::Reputation::new(None);
    lists.set_list("firehol_level2", "198.51.100.7\n");
    lists.set_list("vpn", "198.51.100.8\n");
    let _ = edge.reputation.set(Arc::new(lists));
    let load = |from: &'static str, cookie: String| {
        let edge = edge.clone();
        async move { ask_host(&edge, "guard.test", from, "GET", "/shop", &[&LOADS[..], &[("cookie", &cookie)]].concat(), String::new()).await }
    };
    // a VPN is no reason
    assert_eq!(load(OTHER_V4, String::new()).await.0, 200);
    // the security level asks that address for the check: one page for both, with a box and a button
    let (status, head, body) = load(V4, String::new()).await;
    assert_eq!((status.as_u16(), head["fcf-mitigated"].to_str().unwrap()), (403, "challenge"));
    assert!(body.contains("id=\"box\"") && body.contains("id=\"go\" disabled") && body.contains("我确认：我没有") && field(&body, "to") == "/shop", "{body}");
    let config = body.split("id=\"fc\">").nth(1).unwrap().split("</script>").next().unwrap();
    let config: serde_json::Value = serde_json::from_str(config).unwrap();
    assert_eq!(config["c"], true, "a box to tick, though the level asks for none");
    let (_, passed) = answer_at(&edge, "guard.test", V4, &config, &[("content-type", "application/json")]).await;
    // the check alone does not do
    assert_eq!(load(V4, passed.clone()).await.1["fcf-mitigated"], "confirm");
    let (_, head, _) = ask_host(&edge, "guard.test", V4, "POST", "/cdn-cgi/pentest-guard/confirm", &[], form(&body, "on")).await;
    let cookie = format!("{passed}; {}", head["set-cookie"].to_str().unwrap().split(';').next().unwrap());
    let (status, _, body) = load(V4, cookie.clone()).await;
    assert!(status == 200 && body.contains("hello"), "{status} {body}");
    // without a check in the way, the dialog alone
    env.store.update_setting(&zone, "security_level", json!("off")).unwrap();
    assert_eq!(load(V4, String::new()).await.1["fcf-mitigated"], "confirm");
}

/// The panel's page carries the notice, by the setting of the zone its name is in, and asks a risky visitor.
#[tokio::test]
async fn the_panel_has_the_guard_of_its_zone() {
    const PANEL: &str = "panel.guard.test";
    let env = setup().await;
    let (zone, edge) = site(&env).await;
    let api = axum::Router::new().fallback(|| async { ([("content-type", "text/html"), ("etag", "W/\"p\"")], PAGE) });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, api).await.unwrap() });
    let _ = edge.panel.set((PANEL.to_string(), at));
    let lists = crate::edge::reputation::Reputation::new(None);
    lists.set_list("tor_exits", "198.51.100.7\n");
    let _ = edge.reputation.set(Arc::new(lists));
    let load = |from: &'static str, cookie: String| {
        let edge = edge.clone();
        async move { ask_host(&edge, PANEL, from, "GET", "/", &[&LOADS[..], &[("cookie", &cookie)]].concat(), String::new()).await }
    };
    let (status, _, body) = load(OTHER_V4, String::new()).await;
    assert!(status == 200 && said(&body) == 1, "{body}");
    let (_, head, body) = load(V4, String::new()).await;
    assert!(head["fcf-mitigated"] == "confirm" && said(&body) == 1);
    let (_, head, _) = ask_host(&edge, PANEL, V4, "POST", "/cdn-cgi/pentest-guard/confirm", &[], form(&body, "on")).await;
    let cookie = head["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    assert_eq!(load(V4, cookie).await.0, 200);
    env.store.update_setting(&zone, "pentest_guard_hosts", json!({ PANEL: "off" })).unwrap();
    let (status, _, body) = load(V4, String::new()).await;
    assert!(status == 200 && said(&body) == 0);
}

/// Every way into the built-in sign-in site that a stranger can try again and again asks for the check.
#[tokio::test]
async fn sign_ins_at_the_built_in_site_take_a_check_each() {
    use crate::workers::auth_service as svc;
    const AUTH: &str = "auth.guard.test";
    let env = setup().await;
    let (zone, edge) = site(&env).await;
    let on = svc::parse_update(&json!({ "enabled": true, "host": AUTH })).unwrap();
    env.store.auth_service_async(move |d, clock, node| svc::apply_update(d, clock, node, on, Some(("kv".into(), "d1".into())), None)).await.unwrap();
    let post = |path: &'static str, cookie: String| {
        let edge = edge.clone();
        async move { ask_host(&edge, AUTH, V4, "POST", path, &[("content-type", "application/json"), ("sec-fetch-mode", "cors"), ("cookie", &cookie)], "{}".into()).await }
    };
    let asks = |r: &(StatusCode, hyper::HeaderMap, String)| r.1.get("fcf-mitigated").is_some();
    for path in ["/login/password", "/register", "/login/qr/begin", "/login/qr/scan", "/qr/k/ask", "/login/%70assword", "/login\\password", "/login\\qr/begin"] {
        assert!(asks(&post(path, String::new()).await), "{path}");
    }
    // (a script reads the method in capitals)
    let (_, head, _) = ask_host(&edge, AUTH, V4, "post", "/login/password", &[("content-type", "application/json")], "{}".into()).await;
    assert!(head.contains_key("fcf-mitigated"));
    for path in ["/login/passkey/begin", "/login/passkey/finish", "/login/qr/poll", "/login/qr/finish", "/qr/k/look", "/token", "/mfa/verify", "/logout"] {
        assert!(!asks(&post(path, String::new()).await), "{path}");
    }
    // sign-ins begun, for which the site keeps something: so many a minute from one address
    let begin = |from: &'static str, method: &'static str, path: &'static str| {
        let edge = edge.clone();
        async move { ask_host(&edge, AUTH, from, method, path, &[], String::new()).await.0 }
    };
    let begun = crate::edge::signin::BEGUN_A_MINUTE as usize;
    for (i, path) in ["/authorize?client_id=a", "/login/oauth/github", "/authorize?client_id=b"].iter().cycle().take(begun).enumerate() {
        assert_ne!(begin("2001:470:5::1", "GET", path).await, 429, "{i}");
    }
    for (method, path) in [("GET", "/authorize?client_id=a"), ("GET", "/authorize?pending=&client_id=a"), ("GET", "/login/oauth/github"), ("POST", "/login/passkey/begin")] {
        assert_eq!(begin("2001:470:5::2", method, path).await, 429, "{path}");
    }
    for (method, path) in [("GET", "/authorize?pending=abc"), ("GET", "/login/oauth/github/callback?code=1"), ("GET", "/login"), ("POST", "/login/passkey/finish")] {
        assert_ne!(begin("2001:470:5::2", method, path).await, 429, "{path}");
    }
    // one check, one sign-in
    let config: serde_json::Value = serde_json::from_str(&post("/login/password", String::new()).await.2).unwrap();
    let (_, cookie) = answer_at(&edge, AUTH, V4, &config["challenge"], &[("content-type", "application/json")]).await;
    assert!(!asks(&post("/login/password", cookie.clone()).await) && asks(&post("/login/password", cookie).await));
    // a rule of the owner's that asks for a click, for half an hour, asks alone; one that skips lets it by
    let rule = env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "http.host eq \"auth.guard.test\"", "action": "managed_challenge" }), true).unwrap();
    let config: serde_json::Value = serde_json::from_str(&post("/login/password", String::new()).await.2).unwrap();
    assert!(config["challenge"]["o"].is_null());
    let (_, cookie) = answer_at(&edge, AUTH, V4, &config["challenge"], &[("content-type", "application/json")]).await;
    assert!(!asks(&post("/login/password", cookie.clone()).await) && !asks(&post("/login/password", cookie).await));
    env.store.delete_item::<FirewallRule>(&zone, &rule.meta.id).unwrap();
    let rule = env.store.save_item::<FirewallRule>(&zone, None, json!({ "expression": "http.host eq \"auth.guard.test\"", "action": "skip" }), true).unwrap();
    assert!(!asks(&post("/login/password", String::new()).await));
    env.store.delete_item::<FirewallRule>(&zone, &rule.meta.id).unwrap();
    // a rule that asks without a click is met by the one check
    let rule = json!({ "expression": "http.host eq \"auth.guard.test\"", "action": "js_challenge", "challenge_every_time": true });
    let rule = env.store.save_item::<FirewallRule>(&zone, None, rule, true).unwrap();
    let config: serde_json::Value = serde_json::from_str(&post("/login/password", String::new()).await.2).unwrap();
    assert_eq!(config["challenge"]["o"], "fucf_sign_in");
    let (_, cookie) = answer_at(&edge, AUTH, V4, &config["challenge"], &[("content-type", "application/json")]).await;
    assert!(!asks(&post("/login/password", cookie).await));
    env.store.delete_item::<FirewallRule>(&zone, &rule.meta.id).unwrap();
    // another site's /login/password is its own matter, and so is this one with the check off
    let (_, head, _) = ask_host(&edge, "guard.test", V4, "POST", "/login/password", &[], "{}".into()).await;
    assert!(head.get("fcf-mitigated").is_none());
    let script = || env.store.snapshot().workers.get(svc::SCRIPT_NAME).unwrap().vars.get(svc::CHECK_VAR).cloned();
    assert_eq!(script().as_deref(), Some("on"));
    env.store.set_deployment_async(|_, dep| Ok(crate::deployment::Deployment { sign_in_check_off: true, ..dep }), false).await.unwrap();
    assert!(!asks(&post("/login/password", String::new()).await) && script().is_none());
}
