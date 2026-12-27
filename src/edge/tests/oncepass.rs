//! The passes of the human check (crate::edge::passes), as a browser on a
//! network with IPv4 and IPv6 comes by them: its pages over HTTP/3 on one
//! family, its WebSocket over TCP on the other, to another node even.

use super::*;
use crate::edge::challenge::{work_done, Ticket, ANSWER_BASE};
use crate::edge::waf::{Waf, CLEARANCE_COOKIE};

const FLEET_TOKEN: &str = "test-only-fleet-token";
pub(super) const UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
/// The visitor, over IPv4 and over IPv6, and others.
pub(super) const V4: &str = "198.51.100.7";
const V6: &str = "2001:db8:1::7";
pub(super) const OTHER_V4: &str = "198.51.100.8";
const OTHER_V6: &str = "2001:db8:1::8";

/// A node named `name` of the test's fleet, reachable by the others; what
/// it remembers is its own.
pub(super) async fn node(env: &Env, name: &str) -> Arc<Edge> {
    node_with(env, name, env.store.clone()).await
}

async fn node_with(env: &Env, name: &str, store: Arc<Store>) -> Arc<Edge> {
    let edge = Arc::new(Edge::new(store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::with_secret(b"test-only-edge-secret")), vec![]).unwrap());
    let _ = edge.node_name.set(name.into());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, edge.clone(), Some(tls::server_config(store).unwrap()), false));
    edge.use_fleet_token(FLEET_TOKEN);
    if !env.store.list_nodes().iter().any(|n| n.name == name) {
        // (asks come from 127.0.0.1, which has to be a node's address)
        let ip = if env.store.list_nodes().is_empty() { "127.0.0.1".to_string() } else { format!("127.0.1.{}", env.store.list_nodes().len()) };
        env.store.save_node(None, json!({ "name": name, "ipv4": ip })).unwrap();
    }
    edge.tunnels.addrs.lock().unwrap().insert(name.into(), at);
    edge
}

fn knows(edge: &Edge, name: &str, at: SocketAddr) {
    edge.tunnels.addrs.lock().unwrap().insert(name.into(), at);
}

fn address(edge: &Edge, name: &str) -> SocketAddr {
    edge.tunnels.addrs.lock().unwrap()[name]
}

/// Two nodes that know each other, and a rule for WebSockets: on every one, or once passed no more.
async fn fleet(every: bool) -> (Env, Arc<Edge>, Arc<Edge>) {
    let env = setup().await;
    env.store.update_setting(&env.zone, "security_level", json!("low")).unwrap();
    let rule = json!({ "expression": "http.request.headers[\"upgrade\"] eq \"websocket\"", "action": "managed_challenge", "challenge_every_time": every });
    env.store.save_item::<FirewallRule>(&env.zone, None, rule, true).unwrap();
    let (a, b) = (node(&env, "a").await, node(&env, "b").await);
    knows(&a, "b", address(&b, "b"));
    knows(&b, "a", address(&a, "a"));
    (env, a, b)
}

async fn ask(edge: &Arc<Edge>, from: &str, method: &str, path: &str, headers: &[(&str, &str)], body: String) -> (StatusCode, hyper::HeaderMap, String) {
    ask_host(edge, "example.com", from, method, path, headers, body).await
}

pub(super) async fn ask_host(edge: &Arc<Edge>, host: &str, from: &str, method: &str, path: &str, headers: &[(&str, &str)], body: String) -> (StatusCode, hyper::HeaderMap, String) {
    let mut req = Request::builder().method(method).uri(path).header("host", host).header("accept-language", "zh-CN");
    if !headers.iter().any(|(n, _)| *n == "user-agent") {
        req = req.header("user-agent", UA);
    }
    for (n, v) in headers {
        req = req.header(*n, *v);
    }
    let peer = SocketAddr::new(from.parse().unwrap(), 40000);
    let (parts, body) = respond(edge.clone(), peer, true, req.body(full(body)).unwrap()).await.into_parts();
    let body = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
    (parts.status, parts.headers, String::from_utf8_lossy(&body).into_owned())
}

/// What the page's script asks ahead of a WebSocket: the check it gets, if any.
async fn ahead(edge: &Arc<Edge>, from: &str, cookie: &str) -> Option<serde_json::Value> {
    asked_why(edge, from, cookie, "").await
}

async fn asked_why(edge: &Arc<Edge>, from: &str, cookie: &str, refused: &str) -> Option<serde_json::Value> {
    let (status, _, body) = ask(edge, from, "GET", &format!("/cdn-cgi/challenge-platform/check?u=%2Fsocket{refused}"), &[("sec-fetch-mode", "cors"), ("cookie", cookie)], String::new()).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status == 200, v["ok"] == json!(true), "{body}");
    (status == 403).then(|| v["challenge"].clone())
}

/// The answer to the check `config`, sent from `from`: the status and the cookies set.
async fn answer(edge: &Arc<Edge>, from: &str, config: &serde_json::Value, cookie: &str) -> (StatusCode, String) {
    answer_at(edge, "example.com", from, config, &[("content-type", "application/json"), ("cookie", cookie)]).await
}

pub(super) async fn answer_at(edge: &Arc<Edge>, host: &str, from: &str, config: &serde_json::Value, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let waf = &edge.waf;
    let signals = json!({ "wd": false, "auto": [], "ua": UA, "uad": null, "langs": 2, "plug": 5, "hc": 8, "scr": [1512, 982, 1512, 944, 30],
        "win": [1512, 860, 1512, 944], "tz": "Asia/Shanghai", "touch": 0, "chrome": false, "own": 0, "wdp": true, "nat": 0,
        "gl": "Apple Inc. / Apple GPU", "cdp": false, "notif": "default", "perm": "prompt" });
    let mut sealed = config["t"].as_str().unwrap().to_string();
    // one script after the other, until there is an answer
    for _ in 0..4 {
        let ticket = Ticket::open(waf, &sealed).unwrap();
        let plan = crate::edge::check::Plan::of(waf, &ticket.nonce, ticket.level.probe_steps()).remove(0);
        let report = crate::edge::check::persons_report(&plan, &sealed, ticket.bits, &signals);
        let (status, set, body) = ask_host(edge, host, from, "POST", &plan.path(ANSWER_BASE, &sealed), headers, plan.seal_report(&report, None).to_string()).await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        if let Some(more) = v["more"].as_str() {
            assert_eq!((status, set.get("set-cookie")), (StatusCode::OK, None), "{body}");
            sealed = more.strip_prefix(&format!("{}/", crate::edge::challenge::SCRIPT_BASE)).unwrap().to_string();
            continue;
        }
        assert_eq!(status == 200, v["ok"] == json!(true), "{status} {body}");
        return (status, set.get_all("set-cookie").iter().map(|c| c.to_str().unwrap().split(';').next().unwrap()).collect::<Vec<_>>().join("; "));
    }
    panic!("the check does not end")
}

/// The visitor at `from` passes the check with a click, and gets this `Cookie`.
async fn pass(edge: &Arc<Edge>, from: &str) -> String {
    let config = ahead(edge, from, "").await.expect("a check");
    let (status, cookie) = answer(edge, from, &config, "").await;
    assert_eq!(status, 200);
    cookie
}

/// Is the visitor's WebSocket let on to the origin?
async fn socket(edge: &Arc<Edge>, from: &str, cookie: &str) -> bool {
    socket_as(edge, from, cookie, UA).await
}

async fn socket_as(edge: &Arc<Edge>, from: &str, cookie: &str, ua: &str) -> bool {
    socket_at(edge, "example.com", from, cookie, ua).await
}

async fn socket_at(edge: &Arc<Edge>, host: &str, from: &str, cookie: &str, ua: &str) -> bool {
    let headers =
        [("upgrade", "websocket"), ("connection", "Upgrade"), ("sec-websocket-version", "13"), ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="), ("cookie", cookie), ("user-agent", ua)];
    let (status, headers, _) = ask_host(edge, host, from, "GET", "/socket", &headers, String::new()).await;
    let stopped = headers.get("fcf-mitigated").is_some();
    assert_eq!(stopped, status == 403, "{status}");
    !stopped
}

#[tokio::test]
async fn a_pass_earned_over_one_family_lets_the_visitors_one_socket_in_over_the_other() {
    let (env, a, b) = fleet(true).await;
    // the node of the page and that of the socket: the same, and two
    for (page, ws, at) in [(V4, V4, &a), (V4, V6, &a), (V6, V4, &a), (V4, V6, &b), (V6, V4, &b), (V4, V4, &b)] {
        let cookie = pass(&a, page).await;
        let before = at.waf.events(&env.zone, 100).len();
        assert!(!cookie.contains(page) && !cookie.contains("127.0.0.1"), "{cookie}");
        assert!(socket(at, ws, &cookie).await, "the page over {page}, the socket over {ws}");
        assert_eq!(at.waf.events(&env.zone, 100).len(), before, "not an event: it was let in");
        // it was good for one: on no node and neither address again
        for (edge, from) in [(&a, V4), (&a, V6), (&b, V4), (&b, V6)] {
            assert!(!socket(edge, from, &cookie).await, "used over {ws}, again over {from}");
        }
    }
    assert_eq!(a.waf.events(&env.zone, 100)[0].rule_id, env.store.snapshot().edge_zone("example.com").unwrap().firewall[0].0.meta.id, "a refusal is written down once");
}

#[tokio::test]
async fn a_pass_is_no_good_to_anybody_else() {
    let (_env, a, b) = fleet(true).await;
    let cookie = pass(&a, V4).await;
    for (edge, from) in [(&a, OTHER_V4), (&b, OTHER_V4)] {
        assert!(!socket(edge, from, &cookie).await, "another address of the same family");
    }
    for from in [V4, V6] {
        assert!(!socket_as(&b, from, &cookie, "Mozilla/5.0 Firefox/133.0").await, "another browser");
    }
    // made up from a good one: another number, another node, another family, another time
    let (name, token) = cookie.split("; ").find(|c| c.starts_with("fucf_once_")).unwrap().split_once('=').unwrap();
    let forged = |from: &str, to: &str| format!("{name}={}", token.replacen(from, to, 1));
    let part = |n: usize| token.split(['.', '-']).nth(n).unwrap();
    let other = uuid::Uuid::new_v4().simple().to_string();
    for wrong in [forged(part(1), &other), forged(part(2), &a.waf.node_mark("b")), forged("-4-", "-6-"), forged(part(0), &(part(0).parse::<u64>().unwrap() + 1).to_string())] {
        assert!(!socket(&a, V4, &wrong).await && !socket(&a, V6, &wrong).await && !socket(&b, V6, &wrong).await, "{wrong}");
    }
    // none of that used it up
    assert!(socket(&b, V6, &cookie).await);
}

#[tokio::test]
async fn of_two_nodes_asking_at_once_one_gets_the_pass() {
    let (env, a, b) = fleet(true).await;
    let c = node(&env, "c").await;
    knows(&c, "a", address(&a, "a"));
    for _ in 0..3 {
        let cookie = pass(&a, V4).await;
        let let_in = tokio::join!(socket(&b, V6, &cookie), socket(&c, V6, &cookie), socket(&b, V4, &cookie), socket(&a, V6, &cookie), socket(&c, OTHER_V6, &cookie));
        let n = [let_in.0, let_in.1, let_in.2, let_in.3, let_in.4].into_iter().filter(|x| *x).count();
        assert_eq!(n, 1, "{let_in:?}");
    }
}

#[tokio::test]
async fn when_the_node_that_made_it_does_not_say_only_the_first_address_is_taken() {
    let (env, a, b) = fleet(true).await;
    // gone; one that takes the connection and says nothing; of an older build (it has no such
    // path, and does not know the question); started again since
    let gone = withheld::nowhere().await;
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let older = node_with(&env, "a", temp_store().into()).await;
    let restarted = node(&env, "a").await;
    for (what, at) in [("gone", gone), ("silent", silent.local_addr().unwrap()), ("older", address(&older, "a")), ("restarted", address(&restarted, "a"))] {
        let (cookie, other) = (pass(&a, V4).await, pass(&a, V4).await);
        b.waf.passes.forget_misses();
        knows(&b, "a", at);
        let started = Instant::now();
        assert!(!socket(&b, V6, &cookie).await, "{what}: a new check for the other family");
        assert!(started.elapsed() < Duration::from_secs(4), "{what}: {:?}", started.elapsed());
        let started = Instant::now();
        assert!(!socket(&b, V6, &other).await);
        assert!(started.elapsed() < Duration::from_secs(1), "{what}: not waited for again: {:?}", started.elapsed());
        // as before there were two places
        assert!(socket(&b, V4, &cookie).await, "{what}");
        assert!(!socket(&b, V4, &cookie).await, "{what}: once");
    }
}

#[tokio::test]
async fn passes_of_nodes_of_the_build_before_are_taken_from_their_address() {
    let (env, a, b) = fleet(true).await;
    let rule = env.store.snapshot().edge_zone("example.com").unwrap().firewall[0].0.meta.id.clone();
    let expiry = crate::edge::waf::unix_now() + 120;
    let ua = crate::edge::challenge::ua_digest(UA);
    let old = format!("fucf_once_{rule}={expiry}.0123456789abcdef.{}", a.waf.mac(&format!("fcf-once|{}|{rule}|{V4}|{ua}|{expiry}|0123456789abcdef", env.zone)));
    assert!(!socket(&b, V6, &old).await);
    assert!(socket(&b, V4, &old).await && !socket(&b, V4, &old).await);
    // and such a node reads a new one as it read its own: expiry, a nonce, a MAC over both and the address
    let cookie = pass(&a, V4).await;
    let token = cookie.split("; ").find_map(|c| c.strip_prefix(&format!("fucf_once_{rule}="))).unwrap();
    let f: Vec<&str> = token.splitn(3, '.').collect();
    assert!(a.waf.mac_ok(&format!("fcf-once|{}|{rule}|{V4}|{ua}|{}|{}", env.zone, f[0], f[1]), f[2]));
}

#[tokio::test]
async fn an_accelerate_node_asks_and_is_asked_like_any_other() {
    let (env, a, _) = fleet(true).await;
    let c = Arc::new(Edge::new(env.store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::with_secret(b"test-only-edge-secret")), vec![]).unwrap());
    let _ = c.node_name.set("c".into());
    env.store.save_node(None, json!({ "name": "c", "ipv4": "127.0.0.9", "role": "accelerate" })).unwrap();
    let secrets = crate::fleetkey::Secrets::new(&crate::fleetkey::issue(FLEET_TOKEN, "c").unwrap());
    c.use_edge_secret(&secrets.edge);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    knows(&a, "c", listener.local_addr().unwrap());
    knows(&c, "a", address(&a, "a"));
    tokio::spawn(serve(listener, c.clone(), Some(tls::server_config(env.store.clone()).unwrap()), false));
    let (from_a, from_c) = (pass(&a, V4).await, pass(&c, V4).await);
    assert!(socket(&c, V6, &from_a).await && !socket(&c, V6, &from_a).await);
    // (its list of host names holds none of the zone's: a visitor is refused there, a node's question is not)
    c.accelerate.store(true, Ordering::Relaxed);
    let refused = ask(&c, V4, "GET", "/", &[], String::new()).await;
    assert!(refused.0 == 403 && refused.2.contains("allowlist"), "{}", refused.2);
    assert!(socket(&a, V6, &from_c).await && !socket(&a, V6, &from_c).await);
}

#[tokio::test]
async fn a_question_counts_only_from_a_node_and_signed() {
    let (env, a, _) = fleet(true).await;
    let id = a.waf.passes.issue(V4.parse().unwrap(), None, crate::edge::waf::unix_now() + 60, true);
    let question = |key: &str, at: i64| {
        let edge = crate::fleetkey::edge_secret(key);
        let probe = Edge::new(env.store.clone(), Arc::new(Cache::new(1 << 20)), Arc::new(Waf::new()), vec![]).unwrap();
        probe.tunnels.set_edge_secret(&edge);
        let (at, id) = (at.to_string(), id.simple().to_string());
        let signature = crate::edge::tunnel::sign(probe.tunnels.key2.get().unwrap(), &["edge-pass", &at, &id, V6]);
        format!("{at} {id} {V6} {signature}")
    };
    let now = crate::edge::tunnel::unix();
    for (from, value) in [("127.0.0.1", question("another-fleet", now)), ("127.0.0.1", question(FLEET_TOKEN, now - 3600)), ("203.0.113.9", question(FLEET_TOKEN, now)), ("127.0.0.1", "x".into())] {
        let (status, headers, _) = ask(&a, from, "POST", "/cdn-cgi/challenge-platform/pass", &[("fucf-edge-pass", &value)], String::new()).await;
        assert!(status == 404 && !headers.contains_key("fucf-edge-pass-answer"), "{from} {value}");
    }
    let (_, headers, _) = ask(&a, "127.0.0.1", "POST", "/cdn-cgi/challenge-platform/pass", &[("fucf-edge-pass", &question(FLEET_TOKEN, now))], String::new()).await;
    assert_eq!(headers["fucf-edge-pass-answer"], "yes");
}

#[tokio::test]
async fn a_lasting_pass_has_the_same_two_addresses() {
    let (_env, a, b) = fleet(false).await;
    let cookie = pass(&a, V4).await;
    // asked ahead, the answer is the socket's
    assert!(ahead(&b, V6, &cookie).await.is_none());
    for _ in 0..3 {
        assert!(socket(&b, V6, &cookie).await && socket(&a, V6, &cookie).await && socket(&b, V4, &cookie).await);
    }
    // the place is taken
    assert!(!socket(&b, OTHER_V6, &cookie).await && !socket(&a, OTHER_V6, &cookie).await && !socket(&a, OTHER_V4, &cookie).await);
    assert!(ahead(&b, OTHER_V6, &cookie).await.is_some());
    // what was heard is kept, without the node it came from
    knows(&b, "a", withheld::nowhere().await);
    b.waf.passes.forget_misses();
    assert!(socket(&b, V6, &cookie).await && !socket(&b, OTHER_V6, &cookie).await);
    // the build before knows only the clearance itself: good as ever, alone
    let alone = cookie.split("; ").find(|c| c.starts_with(&format!("{CLEARANCE_COOKIE}="))).unwrap();
    assert!(socket(&b, V4, alone).await && !socket(&b, V6, alone).await);
    // whoever comes first over the other family has the place
    let cookie = pass(&a, V6).await;
    assert!(socket(&a, OTHER_V4, &cookie).await && !socket(&a, V4, &cookie).await);
}

#[tokio::test]
async fn a_check_begun_on_one_family_may_be_answered_from_the_other() {
    let (_env, a, b) = fleet(true).await;
    let config = ahead(&a, V4, "").await.unwrap();
    let script = config["s"].as_str().unwrap();
    assert_eq!(ask(&a, V6, "GET", script, &[], String::new()).await.0, 200);
    assert_eq!(ask(&a, OTHER_V4, "GET", script, &[], String::new()).await.0, 403);
    assert_eq!(answer(&a, OTHER_V4, &config, "").await.0, 403, "another visitor of the same family");
    let (status, cookie) = answer(&a, V6, &config, "").await;
    assert_eq!(status, 200);
    // both places are filled
    assert!(!socket(&b, OTHER_V4, &cookie).await);
    assert!(socket(&b, V4, &cookie).await && !socket(&b, V6, &cookie).await);
}

#[tokio::test]
async fn a_quiet_pass_takes_no_click_away_that_was_made_over_the_other_family() {
    let (_env, a, _) = fleet(false).await;
    let clicked = pass(&a, V4).await;
    let (_, _, body) = ask(&a, V6, "GET", "/cdn-cgi/challenge-platform/ticket", &[], String::new()).await;
    let config: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!((&config["c"], &config["o"]), (&json!(false), &serde_json::Value::Null));
    let (_, quiet) = answer(&a, V6, &config, &clicked).await;
    assert!(quiet.split("; ").all(|c| c.starts_with("fucf_clearance_js")), "{quiet}");
    assert!(socket(&a, V6, &format!("{clicked}; {quiet}")).await);
}

/// (Found in review: such a name goes with a wildcard record, and no TLS
/// handshake can carry it.)
#[tokio::test]
async fn an_odd_host_name_does_not_make_a_node_pass_for_silent() {
    let (env, a, b) = fleet(true).await;
    let mut r = rec("*", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&env.zone, r).unwrap();
    let cookie = pass(&a, V4).await;
    assert!(socket_at(&b, "a-.example.com", V6, &cookie, UA).await, "the ask goes under the zone's name");
    let cookie = pass(&a, V4).await;
    assert!(socket(&b, V6, &cookie).await);
}

#[tokio::test]
async fn a_page_whose_socket_was_turned_away_on_the_other_address_gets_a_new_check() {
    let (env, a, b) = fleet(false).await;
    // the other place was taken by somebody (or the visitor's address there changed)
    let cookie = pass(&a, V4).await;
    assert!(asked_why(&b, V4, &cookie, "&r=1").await.is_none(), "a clearance nothing is wrong with: the socket failed for another reason");
    // (nor from the pass's second address, once it has its place)
    let both = pass(&a, V4).await;
    assert!(socket(&b, V6, &both).await);
    assert!(asked_why(&b, V6, &both, "&r=1").await.is_none() && asked_why(&a, V6, &both, "&r=1").await.is_none());
    b.waf.passes.asked.store(0, Ordering::SeqCst);
    for _ in 0..5 {
        asked_why(&b, V6, &[both.as_str(); 4].join("; "), "&r=1").await;
    }
    assert!(b.waf.passes.asked.load(Ordering::SeqCst) <= 1);
    b.waf.passes.forget_misses();
    assert!(socket(&b, OTHER_V6, &cookie).await && !socket(&b, V6, &cookie).await);
    assert!(ahead(&b, V4, &cookie).await.is_none(), "from here nothing is in the way");
    for edge in [&a, &b] {
        let config = asked_why(edge, V4, &cookie, "&r=1").await.expect("a new check");
        assert_eq!(config["c"], json!(true));
    }
    // a rule of the site that looks at a cookie of its own still sees it
    let member = json!({ "expression": "http.request.headers[\"upgrade\"] eq \"websocket\" and http.cookie contains \"member=1\"", "action": "skip", "priority": -1 });
    let member = env.store.save_item::<FirewallRule>(&env.zone, None, member, true).unwrap();
    assert!(asked_why(&b, V4, &format!("{cookie}; member=1"), "&r=1").await.is_none());
    env.store.delete_item::<FirewallRule>(&env.zone, &member.meta.id).unwrap();
    let config = asked_why(&b, V4, &cookie, "&r=1").await.unwrap();
    let (_, anew) = answer(&b, V4, &config, &cookie).await;
    assert!(socket(&a, V6, &anew).await && asked_why(&a, V4, &anew, "&r=1").await.is_none());
    // the node that made it was started again since
    let cookie = pass(&a, V4).await;
    let restarted = node(&env, "a").await;
    knows(&b, "a", address(&restarted, "a"));
    assert!(!socket(&b, V6, &cookie).await);
    assert!(asked_why(&b, V4, &cookie, "&r=1").await.is_some() && asked_why(&restarted, V4, &cookie, "&r=1").await.is_some());
}

#[tokio::test]
async fn a_node_is_not_asked_about_the_same_pass_over_and_over() {
    let asked = |edge: &Edge| edge.waf.passes.asked.swap(0, Ordering::SeqCst);
    let (_env, a, b) = fleet(true).await;
    let cookie = pass(&a, V4).await;
    // the same cookie four times, used up already: its browser sends it for two minutes more
    let once = cookie.split("; ").find(|c| c.starts_with("fucf_once_")).unwrap();
    let four = [once; 4].join("; ");
    assert!(socket(&a, V4, once).await);
    for _ in 0..5 {
        assert!(!socket(&b, V4, &four).await);
    }
    assert_eq!(asked(&b), 1);
    // a lasting one of a node that knows it no more, brought by many requests at once
    let (env, a, b) = fleet(false).await;
    let cookie = pass(&a, V4).await;
    let restarted = node(&env, "a").await;
    knows(&b, "a", address(&restarted, "a"));
    let all: Vec<_> = (0..20).map(|_| { let (b, cookie) = (b.clone(), cookie.clone()); tokio::spawn(async move { socket(&b, V6, &cookie).await }) }).collect();
    for one in all {
        assert!(!one.await.unwrap());
    }
    assert_eq!(asked(&b), 1);
    // a good one, by a page's requests together: asked once, all let in
    knows(&b, "a", address(&a, "a"));
    let cookie = pass(&a, V4).await;
    let all: Vec<_> = (0..20).map(|_| { let (b, cookie) = (b.clone(), cookie.clone()); tokio::spawn(async move { socket(&b, V6, &cookie).await }) }).collect();
    for one in all {
        assert!(one.await.unwrap());
    }
    assert_eq!(asked(&b), 1);
}

#[tokio::test]
async fn many_rules_that_ask_every_time_can_all_be_met() {
    let (env, a, _) = fleet(true).await;
    let mut cookies = Vec::new();
    let mut rules: Vec<String> = vec![env.store.snapshot().edge_zone("example.com").unwrap().firewall[0].0.meta.id.clone()];
    for _ in 0..6 {
        let rule = json!({ "expression": "http.request.uri.path eq \"/socket\"", "action": "js_challenge", "challenge_every_time": true });
        rules.push(env.store.save_item::<FirewallRule>(&env.zone, None, rule, true).unwrap().meta.id);
    }
    for rule in &rules {
        let (name, value) = a.waf.once_cookie(&env.zone, rule, V4.parse().unwrap(), None, UA, "a");
        cookies.push(format!("{name}={value}"));
    }
    assert!(socket(&a, V6, &cookies.join("; ")).await);
}

#[tokio::test]
async fn a_failed_answer_counts_against_the_address_the_check_was_begun_from_too() {
    let (_env, a, _) = fleet(true).await;
    let config = ahead(&a, V4, "").await.unwrap();
    let sealed = config["t"].as_str().unwrap();
    let ticket = Ticket::open(&a.waf, sealed).unwrap();
    let plan = crate::edge::check::Plan::of(&a.waf, &ticket.nonce, ticket.level.probe_steps()).remove(0);
    let wrong = plan.seal_report(&json!({ "n": 1 }), Some(&[7; 8])).to_string();
    let (status, _, _) = ask(&a, V6, "POST", &plan.path(ANSWER_BASE, sealed), &[("content-type", "application/json")], wrong).await;
    assert_eq!(status, 403);
    for ip in [V4, V6] {
        assert_eq!(crate::edge::challenge::strikes(&a.waf, ip.parse().unwrap()), 1, "{ip}");
    }
}

/// An accelerate node ran the rules, and used the pass up, before it found
/// that the full node has to serve the request whole.
#[tokio::test]
async fn a_pass_used_up_before_a_hand_over_is_good_at_the_full_node() {
    let (env, a, _) = fleet(true).await;
    env.store.save_item::<TransformRule>(&env.zone, None, json!({ "expression": "", "set_request_headers": { "x-origin-auth": "test-only-secret-header" } }), true).unwrap();
    let rule = json!({ "expression": "http.request.uri.path eq \"/echo-headers\"", "action": "js_challenge", "challenge_every_time": true });
    let rule = env.store.save_item::<FirewallRule>(&env.zone, None, rule, true).unwrap().meta.id;
    env.store.save_node(None, json!({ "name": "c", "ipv4": "127.0.0.9", "role": "accelerate" })).unwrap();
    let store = Arc::new(Store::open_ephemeral(vec![]));
    store.set_read_only(true);
    store.merge_delta_async(&env.store.export_withheld_since_async(0, None).await.unwrap()).await.unwrap();
    let c = Arc::new(Edge::new(store.clone(), Arc::new(Cache::new(16 << 20)), Arc::new(Waf::with_secret(b"test-only-edge-secret")), vec![]).unwrap());
    let _ = c.node_name.set("c".into());
    c.use_edge_secret(&crate::fleetkey::Secrets::new(&crate::fleetkey::issue(FLEET_TOKEN, "c").unwrap()).edge);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    knows(&a, "c", listener.local_addr().unwrap());
    knows(&c, "a", address(&a, "a"));
    tokio::spawn(serve(listener, c.clone(), Some(tls::server_config(store).unwrap()), false));
    let get = async |from: &str| {
        let (name, value) = a.waf.once_cookie(&env.zone, &rule, V4.parse().unwrap(), None, UA, "a");
        let r = ask(&c, from, "GET", "/echo-headers", &[("cookie", &format!("session=abc; {name}={value}"))], String::new()).await;
        assert!(r.0 == 200 && r.2.contains("x-origin-auth: test-only-secret-header") && r.2.contains("session=abc"), "{from}: {} {}", r.0, r.2);
    };
    // what the site's own cookies hold stays as it is
    let info = crate::expr::ReqInfo { ip: Some(V4.parse().unwrap()), passes: vec![rule.clone()], ..Default::default() };
    let mut headers = hyper::HeaderMap::new();
    let (name, value) = c.waf.once_cookie(&env.zone, &rule, V4.parse().unwrap(), None, UA, "c");
    headers.insert("cookie", hyper::header::HeaderValue::from_bytes(format!("session=abc; name=小明; {name}={value}").as_bytes()).unwrap());
    c.renew_passes(&env.zone, &info, &mut headers);
    let sent = String::from_utf8(headers["cookie"].as_bytes().to_vec()).unwrap();
    assert!(sent.starts_with(&format!("session=abc; name=小明; {name}=")) && !sent.contains(&value), "{sent}");
    // the full node takes the tier fetch; then it does not (an older build), and gets the request whole
    get(V4).await;
    a.tunnels.tier_unknown.store(true, Ordering::Relaxed);
    get(V6).await;
}

// ---- a WebSocket that broke comes back (crate::edge::reopen) ----

/// An origin that accepts every WebSocket and keeps it until the visitor's side ends.
async fn accepting() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let _ = s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n").await;
                let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
            });
        }
    });
    port
}

/// The fleet of two, its rule letting a WebSocket come back for `seconds`.
async fn fleet_that_lets_back(seconds: u32) -> (Env, Arc<Edge>, Arc<Edge>, String) {
    let (env, a, b) = fleet(true).await;
    let rule = env.store.snapshot().edge_zone("example.com").unwrap().firewall[0].0.meta.id.clone();
    env.store.save_item::<FirewallRule>(&env.zone, Some(&rule), json!({ "reconnect_seconds": seconds }), false).unwrap();
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "http.request.uri.path eq \"/socket\"", "origin_port": accepting().await }), true).unwrap();
    (env, a, b, rule)
}

/// Opens a WebSocket: the status, and the cookie to come back with.
async fn open(edge: &Arc<Edge>, from: &str, cookie: &str, ua: &str) -> (u16, String) {
    let headers = [("upgrade", "websocket"), ("connection", "Upgrade"), ("sec-websocket-version", "13"), ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="), ("cookie", cookie), ("user-agent", ua)];
    let (status, headers, _) = ask(edge, from, "GET", "/socket", &headers, String::new()).await;
    (status.as_u16(), headers.get_all("set-cookie").iter().map(|c| c.to_str().unwrap().split(';').next().unwrap()).find(|c| c.starts_with("fucf_back_")).unwrap_or("").to_string())
}

/// (No connection is behind the requests of these tests, so a WebSocket is broken as soon as it is
/// accepted: how a real one ends is `websocket.rs`'s.)
#[tokio::test]
async fn a_websocket_that_broke_comes_back_without_a_new_check() {
    let (env, a, b, _) = fleet_that_lets_back(600).await;
    let cookie = pass(&a, V4).await;
    let (status, back) = open(&a, V4, &cookie, UA).await;
    assert_eq!(status, 101);
    assert!(!back.contains(V4) && !back.contains("127.0.0.1"), "{back}");
    // at the node that let it in and at the other, over either family, each time with the newest cookie
    let mut back = back;
    tokio::time::sleep(Duration::from_millis(150)).await;
    for (n, (edge, from)) in [(&a, V4), (&b, V4), (&a, V6), (&b, V6), (&a, "2001:db8:1::1:2:3"), (&b, V4)].into_iter().enumerate() {
        let (status, next) = open(edge, from, &back, UA).await;
        assert_eq!(status, 101, "{n}: over {from}");
        assert_ne!(next, back);
        tokio::time::sleep(Duration::from_millis(150)).await;
        // the one before is done with
        assert_eq!(open(&a, from, &back, UA).await.0, 403, "{n}: an old cookie");
        back = next;
    }
    // to nobody else
    for (from, ua) in [(OTHER_V4, UA), ("2001:db8:2::7", UA), (V4, "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")] {
        for edge in [&a, &b] {
            assert_eq!(open(edge, from, &back, ua).await.0, 403, "{from} {ua}");
        }
    }
    let (name, token) = back.split_once('=').unwrap();
    let until = token.split('.').next().unwrap();
    for wrong in [token.replacen(until, &(until.parse::<u64>().unwrap() + 1).to_string(), 1), token.replacen(&token[token.len() - 4..], "0000", 1)] {
        assert_eq!(open(&a, V4, &format!("{name}={wrong}"), UA).await.0, 403);
    }
    // what is no WebSocket is not let in by it, nor another rule's
    let other = json!({ "expression": "http.request.uri.path eq \"/login\"", "action": "managed_challenge", "challenge_every_time": true });
    env.store.save_item::<FirewallRule>(&env.zone, None, other, true).unwrap();
    assert_eq!(ask(&a, V4, "GET", "/login", &[("cookie", &back)], String::new()).await.0, 403);
    assert_eq!(open(&a, V4, &back, UA).await.0, 101, "none of that used it up");
}

#[tokio::test]
async fn a_new_websocket_asks_and_a_lost_one_does_not() {
    let (_env, a, b, _) = fleet_that_lets_back(600).await;
    let (_, back) = open(&a, V4, &pass(&a, V4).await, UA).await;
    for edge in [&a, &b] {
        assert!(asked_why(edge, V4, &back, "").await.is_some(), "a page about to open a new one: a check");
        assert!(asked_why(edge, V4, &back, "&r=1").await.is_none(), "one that was refused: it only has to try again");
        assert!(asked_why(edge, OTHER_V4, &back, "&r=1").await.is_some());
    }
}

#[tokio::test]
async fn without_the_option_nothing_comes_back() {
    let (env, a, _, rule) = fleet_that_lets_back(0).await;
    let (status, back) = open(&a, V4, &pass(&a, V4).await, UA).await;
    assert_eq!((status, back.as_str()), (101, ""));
    // switched on, and off again: a cookie from in between is worth nothing
    env.store.save_item::<FirewallRule>(&env.zone, Some(&rule), json!({ "reconnect_seconds": 60 }), false).unwrap();
    let (_, back) = open(&a, V4, &pass(&a, V4).await, UA).await;
    assert_eq!(open(&a, V4, &back, UA).await.0, 101);
    env.store.save_item::<FirewallRule>(&env.zone, Some(&rule), json!({ "reconnect_seconds": 0 }), false).unwrap();
    assert_eq!(open(&a, V4, &back, UA).await.0, 403);
    assert!(env.store.save_item::<FirewallRule>(&env.zone, Some(&rule), json!({ "reconnect_seconds": 3601 }), false).is_err());
}

#[tokio::test]
async fn it_comes_back_after_the_node_that_knows_started_again() {
    let (env, a, b, _) = fleet_that_lets_back(600).await;
    let file = std::env::temp_dir().join(format!("fucf-websockets-{}.json", uuid::Uuid::new_v4()));
    a.waf.reopen.keep_in(file.clone());
    let (_, back) = open(&a, V4, &pass(&a, V4).await, UA).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    a.waf.reopen.save();
    // while it is away, the other node cannot say: refused, and the page waits for it before it shows a check
    knows(&b, "a", withheld::nowhere().await);
    assert_eq!(open(&b, V6, &back, UA).await.0, 403);
    let (next, waited) = (node(&env, "a").await, Instant::now());
    next.waf.reopen.keep_in(file.clone());
    let (back2, b2) = (back.clone(), b.clone());
    let asks = tokio::spawn(async move { asked_why(&b2, V6, &back2, "&r=1").await });
    tokio::time::sleep(Duration::from_millis(1200)).await;
    knows(&b, "a", address(&next, "a"));
    assert!(asks.await.unwrap().is_none());
    assert!(waited.elapsed() >= Duration::from_millis(1200) && waited.elapsed() < Duration::from_secs(5), "{:?}", waited.elapsed());
    assert_eq!(open(&b, V6, &back, UA).await.0, 101);
    // it never comes back: a check, after a while
    let (_, back) = open(&next, V4, &pass(&next, V4).await, UA).await;
    knows(&b, "a", withheld::nowhere().await);
    let waited = Instant::now();
    assert!(asked_why(&b, V4, &back, "&r=1").await.is_some());
    assert!(waited.elapsed() < Duration::from_secs(12), "{:?}", waited.elapsed());
    let _ = std::fs::remove_file(file);
}

/// Who asks has to be a node.
#[tokio::test]
async fn a_visitor_cannot_ask_about_websockets() {
    let (_env, a, _, _) = fleet_that_lets_back(600).await;
    let now = crate::edge::tunnel::unix().to_string();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let good = crate::edge::tunnel::sign(a.tunnels.key2.get().unwrap(), &["edge-reopen", &now, "may", &id, V4, "600"]);
    for (from, value, answered) in [
        ("127.0.0.1", format!("{now} may {id} {V4} 600 {good}"), true),
        (V4, format!("{now} may {id} {V4} 600 {good}"), false),
        ("127.0.0.1", format!("{now} did {id} {V4} 600 {good}"), false),
        ("127.0.0.1", format!("{now} may {id} {V4} 600"), false),
    ] {
        let (_, headers, _) = ask(&a, from, "POST", "/cdn-cgi/challenge-platform/pass", &[("fucf-edge-reopen", &value)], String::new()).await;
        assert_eq!(headers.get("fucf-edge-pass-answer").is_some(), answered, "{from} {value}");
    }
}

#[tokio::test]
async fn each_tab_of_a_browser_comes_back() {
    let (_env, a, b, _) = fleet_that_lets_back(600).await;
    let (_, one) = open(&a, V4, &pass(&a, V4).await, UA).await;
    // a second tab, with a check of its own, at the other node
    let (status, both) = open(&b, V4, &format!("{}; {one}", pass(&b, V4).await), UA).await;
    assert_eq!((status, both.matches('~').count()), (101, 1), "{both}");
    // the visitor closes the second: the first still comes back
    let id = |cookie: &str| uuid::Uuid::try_parse(cookie.split(['=', '.', '-']).nth(2).unwrap()).unwrap();
    b.waf.reopen.forget(id(&both));
    let (status, next) = open(&b, V4, &both, UA).await;
    assert_eq!(status, 101);
    assert_eq!(open(&a, V6, &next, UA).await.0, 101);
}

/// A rule of the zone that changes what goes to the origin changes nothing here.
#[tokio::test]
async fn it_comes_back_whatever_the_origin_gets_to_see() {
    let (env, a, _, _) = fleet_that_lets_back(600).await;
    let change = json!({ "expression": "", "set_request_headers": { "user-agent": "the edge" }, "remove_request_headers": ["cookie"] });
    env.store.save_item::<TransformRule>(&env.zone, None, change, true).unwrap();
    let (_, one) = open(&a, V4, &pass(&a, V4).await, UA).await;
    let (_, two) = open(&a, V4, &format!("{}; {one}", pass(&a, V4).await), UA).await;
    assert_eq!(two.matches('~').count(), 1, "{two}");
    assert_eq!(open(&a, V4, &two, UA).await.0, 101);
}

/// The pass that let it in knew the page's address and the socket's: nobody else fills a place.
#[tokio::test]
async fn the_places_of_the_pass_go_along() {
    let (_env, a, b, _) = fleet_that_lets_back(600).await;
    for at in [&a, &b] {
        let (status, back) = open(at, V6, &pass(&a, V4).await, UA).await;
        assert_eq!(status, 101);
        for edge in [&a, &b] {
            assert_eq!(open(edge, OTHER_V4, &back, UA).await.0, 403);
        }
        assert_eq!(open(&a, V4, &back, UA).await.0, 101);
    }
}

/// With a real connection: one the visitor closes is over, one that breaks comes back.
#[tokio::test]
async fn how_a_websocket_ended_says_whether_it_comes_back() {
    let env = setup().await;
    let _ = env.edge.node_name.set("a".into());
    let rule = json!({ "expression": "http.request.headers[\"upgrade\"] eq \"websocket\"", "action": "managed_challenge", "challenge_every_time": true, "reconnect_seconds": 600 });
    env.store.save_item::<FirewallRule>(&env.zone, None, rule, true).unwrap();
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "http.request.uri.path eq \"/socket\"", "origin_port": accepting().await }), true).unwrap();
    let connect = async |cookie: &str| {
        let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        let head = format!("GET /socket HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {UA}\r\nCookie: {cookie}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let back = head.lines().find_map(|l| l.split_once(": ").filter(|(n, v)| n.eq_ignore_ascii_case("set-cookie") && v.starts_with("fucf_back_")).map(|(_, v)| v.split(';').next().unwrap().to_string()));
        let open = head.starts_with("HTTP/1.1 101");
        (s, open, back.unwrap_or_else(|| head.clone()))
    };
    let had = pass(&env.edge, "127.0.0.1").await;
    let (first, open, back) = connect(&had).await;
    assert!(open, "{back}");
    // still open: it may be lost on the visitor's side alone
    let (second, open, newer) = connect(&format!("{had}; {back}")).await;
    assert!(open, "{newer}");
    drop(first);
    // the connection breaks, and comes back
    drop(second);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (third, open, back) = connect(&format!("{had}; {newer}")).await;
    assert!(open, "{back}");
    drop(third);
    let had = pass(&env.edge, "127.0.0.1").await;
    let (mut third, open, back) = connect(&had).await;
    assert!(open, "{back}");
    // the page closes it: `sock.close()`, or the tab is closed
    third.write_all(&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8]).await.unwrap();
    drop(third);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, open, _) = connect(&format!("{had}; {back}")).await;
    assert!(!open, "the visitor was done with it");
}

/// A sign-in with a password at the panel meets the challenges of its zone's rules, however the
/// path is written, and nothing else at the panel does.
#[tokio::test]
async fn a_password_sign_in_at_the_panel_can_ask_for_the_check() {
    const PANEL: &str = "panel.example.com";
    const SIGN_IN: &str = "/client/v4/auth/login";
    let env = setup().await;
    let edge = node(&env, "a").await;
    let _ = edge.panel.set((PANEL.to_string(), ([127, 0, 0, 1], env.origin_port).into()));
    let sign_in = |path: &'static str, cookie: String| {
        let edge = edge.clone();
        async move { ask_host(&edge, PANEL, V4, "POST", path, &[("content-type", "application/json"), ("sec-fetch-mode", "cors"), ("cookie", &cookie)], "{}".into()).await }
    };
    // without a rule the check is there all the same, for a sign-in and for nothing else (crate::edge::signin)
    let (status, headers, body) = sign_in(SIGN_IN, String::new()).await;
    assert_eq!((status.as_u16(), headers.get("fcf-mitigated").and_then(|v| v.to_str().ok())), (403, Some("challenge")), "{body}");
    let config: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!((config["challenge"]["o"].as_str(), config["challenge"]["c"].as_bool()), (Some("fucf_sign_in"), Some(true)));
    let (_, cookie) = answer_at(&edge, PANEL, V4, &config["challenge"], &[("content-type", "application/json")]).await;
    assert_eq!(sign_in(SIGN_IN, cookie.clone()).await.0, 200);
    assert_eq!(sign_in(SIGN_IN, cookie).await.0, 403, "every time");
    assert_eq!(edge.waf.events(&env.zone, 1)[0].source, "sign_in");
    assert_eq!(ask_host(&edge, PANEL, V4, "GET", SIGN_IN, &[], String::new()).await.0, 200, "no sign-in");
    env.store.set_deployment_async(|_, dep| Ok(crate::deployment::Deployment { sign_in_check_off: true, ..dep }), false).await.unwrap();
    // switched off and no rule: straight to the API; one that blocks counts for nothing here
    let block = json!({ "expression": "http.host eq \"panel.example.com\"", "action": "block" });
    let block = env.store.save_item::<FirewallRule>(&env.zone, None, block, true).unwrap();
    assert_eq!(sign_in(SIGN_IN, String::new()).await.0, 200);
    env.store.delete_item::<FirewallRule>(&env.zone, &block.meta.id).unwrap();

    let rule = json!({ "expression": "http.host eq \"panel.example.com\"", "action": "managed_challenge", "challenge_every_time": true });
    env.store.save_item::<FirewallRule>(&env.zone, None, rule, true).unwrap();
    // (with both, the rule alone asks)
    env.store.set_deployment_async(|_, dep| Ok(crate::deployment::Deployment { sign_in_check_off: false, ..dep }), false).await.unwrap();
    for path in [SIGN_IN, "/client/v4/auth/%6cogin", "/client/v4//auth/login", "/client/v4/auth/login/", "/client/v4/auth/login?x=1"] {
        let (status, headers, body) = sign_in(path, String::new()).await;
        assert_eq!((status.as_u16(), headers.get("fcf-mitigated").and_then(|v| v.to_str().ok())), (403, Some("challenge")), "{path}: {body}");
    }
    // every other way in and everything else of the panel goes on, whatever the rule would match
    for path in ["/", "/client/v4/auth/status", "/client/v4/auth/passkey/begin", "/client/v4/auth/oauth/login", "/client/v4/zones"] {
        let (status, _, body) = ask_host(&edge, PANEL, V4, "GET", path, &[], String::new()).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    // passed once: one sign-in, no more
    let config: serde_json::Value = serde_json::from_str(&sign_in(SIGN_IN, String::new()).await.2).unwrap();
    let headers = [("content-type", "application/json")];
    let (status, cookie) = answer_at(&edge, PANEL, V4, &config["challenge"], &headers).await;
    assert_eq!(status, 200);
    let (status, _, body) = sign_in(SIGN_IN, cookie.clone()).await;
    assert!(status == 200 && body.contains("POST /client/v4/auth/login"), "{status} {body}");
    assert_eq!(sign_in(SIGN_IN, cookie).await.0, 403, "a pass is for one sign-in");
}
