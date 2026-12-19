//! Measurements behind the performance round (cache hit rate, dashboard and
//! configuration loading, fleet sync). Not run by default:
//!
//! ```text
//! cargo test --release perf_ -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Each prints a table; the numbers in the commit messages come from here.

use crate::api::tests::{call_raw, make_test_state};
use crate::api::{router, ApiState};
use crate::auth::{Client, Login, Role};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A configuration about the size of a real fleet's: `zones` zones of
/// `per_zone` records each, a few rules per zone, ten nodes, and Workers
/// the size of the auth and mail Workers.
pub(crate) async fn fleet_sized(dir: &std::path::Path, zones: usize, per_zone: usize) -> (Arc<ApiState>, String) {
    let st = make_test_state(dir, crate::sync::NodeRole::Peer);
    st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
    let bearer = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
        Login::Session(token, _) => format!("Bearer {token}"),
        _ => panic!("signed in"),
    };
    for i in 0..10 {
        st.store.save_node(None, json!({ "name": format!("n{i}"), "ipv4": format!("198.51.100.{}", i + 1), "colo": "NRT" })).unwrap();
    }
    let mut template = None;
    let mut ids = Vec::new();
    for z in 0..zones {
        let zone = st.store.create_zone(&format!("site{z}.example")).unwrap();
        let input = crate::store::RecordInput {
            name: format!("www.site{z}.example"),
            rtype: "A".into(),
            content: "192.0.2.10".into(),
            ttl: 1,
            priority: None,
            proxied: true,
            comment: None,
            origin: None,
        };
        let (_, rec) = st.store.create_record(&zone.id, input).unwrap();
        template.get_or_insert(rec);
        ids.push(zone.id);
    }
    let template = template.unwrap();
    let mut records = Vec::new();
    for (z, id) in ids.iter().enumerate() {
        for r in 1..per_zone {
            let mut rec = template.clone();
            rec.id = uuid::Uuid::new_v4().simple().to_string();
            rec.zone_id = id.clone();
            rec.name = format!("h{r}.site{z}.example");
            rec.proxied = r % 3 != 0;
            records.push(rec);
        }
    }
    st.store.add_records_for_test(records);
    let mut app = router(st.clone());
    for id in &ids {
        for (path, body) in [
            ("firewall/rules", json!({ "expression": "http.request.uri.path contains \"/wp-admin\"", "action": "block" })),
            ("firewall/rules", json!({ "expression": "ip.geoip.country in {\"KP\" \"RU\"}", "action": "managed_challenge" })),
            ("cache_rules", json!({ "expression": "http.request.uri.path matches \"^/static/\"", "cache": true, "edge_ttl": 86400 })),
        ] {
            let (sc, _, b) = call_raw(&mut app, "POST", &format!("/client/v4/zones/{id}/{path}"), vec![("authorization", &bearer), ("content-type", "application/json")], body.to_string().into_bytes()).await;
            assert!(sc.is_success(), "{}", String::from_utf8_lossy(&b));
        }
    }
    // Workers the size of the fleet's own (auth ~200 KB, mail ~140 KB, flutify ~150 KB)
    for (name, kb) in [("auth", 200), ("mail", 140), ("flutify", 150), ("w4", 20), ("w5", 20), ("w6", 10)] {
        let line = "export default { async fetch(req, env) { return new Response('x'.repeat(10)); } };\n";
        let script = line.repeat(kb * 1024 / line.len());
        st.store.put_worker(name, Some(script), None).unwrap();
    }
    (st, bearer)
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

#[tokio::test]
#[ignore]
async fn perf_config_mutation_steps() {
    let dir = std::env::temp_dir().join(format!("fucf-perf-mut-{}", uuid::Uuid::new_v4().simple()));
    let (st, _) = fleet_sized(&dir, 20, 60).await;
    println!("\n== one configuration change, step by step (20 zones, 1200 records, 6 Workers) ==");
    for _ in 0..2 {
        st.store.mutation_steps_for_test();
    }
    let mut rows: Vec<(&str, Vec<Duration>, usize)> = Vec::new();
    for _ in 0..9 {
        for (i, (name, took, size)) in st.store.mutation_steps_for_test().into_iter().enumerate() {
            if rows.len() <= i {
                rows.push((name, Vec::new(), size));
            }
            rows[i].1.push(took);
        }
    }
    for (name, took, size) in rows {
        println!("{name:<24} {:>9.2?}  {size}", median(took));
    }
    // a whole change, end to end (what the panel waits for on every save)
    let zone = st.store.list_zones().into_iter().next().unwrap();
    let mut took = Vec::new();
    for i in 0..9 {
        let start = Instant::now();
        st.store.update_setting_async(&zone.id, "browser_cache_ttl", json!(1000 + i)).await.unwrap();
        took.push(start.elapsed());
    }
    println!("{:<24} {:>9.2?}", "update_setting_async", median(took));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
#[ignore]
async fn perf_dashboard_api() {
    let dir = std::env::temp_dir().join(format!("fucf-perf-api-{}", uuid::Uuid::new_v4().simple()));
    let (st, bearer) = fleet_sized(&dir, 20, 60).await;
    let mut app = router(st.clone());
    let zone = st.store.list_zones().into_iter().next().unwrap().id;
    println!("\n== dashboard API, one request each (median of 15) ==");
    let paths = [
        "/".to_string(),
        "/client/v4/account".into(),
        "/client/v4/system".into(),
        "/client/v4/zones?per_page=1000".into(),
        "/client/v4/fleet".into(),
        "/client/v4/steering".into(),
        "/client/v4/nodes".into(),
        format!("/client/v4/zones/{zone}"),
        format!("/client/v4/zones/{zone}/analytics"),
        format!("/client/v4/zones/{zone}/dns_records?per_page=5000"),
        "/client/v4/workers/scripts".into(),
        "/client/v4/analytics".into(),
    ];
    for path in paths {
        let mut took = Vec::new();
        let mut size = 0;
        for _ in 0..15 {
            let start = Instant::now();
            let (sc, _, b) = call_raw(&mut app, "GET", &path, vec![("authorization", &bearer)], vec![]).await;
            took.push(start.elapsed());
            assert!(sc.is_success(), "{path}: {sc}");
            size = b.len();
        }
        println!("{path:<56} {:>9.2?} {size:>8} B", median(took));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// What a look at the views every node keeps for itself (crate::fleetview)
/// puts on the wire per node asked, and, beside it, what the standing sync
/// of a quiet node weighs: its status and its usage, as its reports carry
/// them (see crate::sync).
#[tokio::test]
#[ignore]
async fn perf_fleet_view_sizes() {
    let dir = std::env::temp_dir().join(format!("fucf-perf-views-{}", uuid::Uuid::new_v4().simple()));
    let (st, _) = fleet_sized(&dir, 20, 60).await;
    let mut app = router(st.clone());
    let zone = st.store.list_zones().into_iter().next().unwrap().id;
    for (qtype, n) in [("A", 90_000), ("AAAA", 40_000), ("HTTPS", 20_000), ("MX", 300), ("TXT", 900), ("NS", 50), ("SOA", 20)] {
        crate::dns::resolver::counted_for_test(&zone, qtype, n);
    }
    for i in 0..8 {
        st.edge.origins.settled_for_test(&zone, &format!("app{i}.example.com"), &format!("192.0.2.{i}"), if i % 3 == 0 { Err("timed out".into()) } else { Ok(200) });
    }
    println!("\n== one node's answer to GET /replication/view, as JSON and packed (zstd, as sync packs) ==");
    for kind in crate::fleetview::Kind::ALL.into_iter().filter(|k| *k != crate::fleetview::Kind::AnalyticsEngineSql) {
        let path = format!("/client/v4/replication/view?kind={}&zone={zone}", kind.as_str());
        let (sc, _, b) = call_raw(&mut app, "GET", &path, vec![("authorization", "Bearer test-token")], vec![]).await;
        assert!(sc.is_success(), "{path}: {sc}");
        let packed = crate::sync::wire::pack(&b, crate::sync::wire::JSON_LEVEL).map_or(b.len(), |p| p.len());
        println!("{:<22} {:>7} B   packed {:>6} B   (asked with about {} B of path and headers)", kind.as_str(), b.len(), packed, path.len() + 220);
    }
    println!("\n== what a report carries all day: the status and the usage of a node ==");
    for (name, v) in [("status", st.info.status()), ("usage", serde_json::to_value(st.limits.usage()).unwrap())] {
        let raw = serde_json::to_vec(&v).unwrap();
        let packed = crate::sync::wire::pack(&raw, crate::sync::wire::JSON_LEVEL).map_or(raw.len(), |p| p.len());
        println!("{name:<22} {:>7} B   packed {:>6} B", raw.len(), packed);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
#[ignore]
fn perf_panel_page() {
    use crate::edge::compress::{encode, Encoding};
    let page = include_str!("panel.html").as_bytes();
    println!("\n== the panel page ({} B) ==", page.len());
    for enc in [Encoding::Brotli, Encoding::Gzip, Encoding::Zstd] {
        let mut took = Vec::new();
        let mut size = 0;
        for _ in 0..9 {
            let start = Instant::now();
            size = encode(enc, page).len();
            took.push(start.elapsed());
        }
        println!("on the way out, {:<6} {:>9.2?} {size:>8} B", enc.name(), median(took));
    }
    let start = Instant::now();
    let packed = crate::api::panel_page_for_test();
    println!("packed once at start   {:>9.2?}  br {} B, gzip {} B", start.elapsed(), packed.0, packed.1);
}

/// What a client population gets from the cache: each of `objects` assets
/// asked for by visitors whose browsers send the usual Accept-Encoding
/// headers, the origin compressing as nginx does (brotli where asked, else
/// gzip). Returns the hit ratio.
pub(crate) fn hit_ratio(cache: &crate::edge::cache::Cache, objects: usize, requests: usize) -> f64 {
    use crate::edge::cache::{cache_key, Entry};
    use hyper::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING, CONTENT_ENCODING};
    // what browsers and bots send, roughly in the share they have
    let mix: [(&str, u32); 6] = [
        ("gzip, deflate, br, zstd", 55), // Chrome, Edge, Firefox (current)
        ("gzip, deflate, br", 25),       // Safari, older browsers, Googlebot
        ("gzip, deflate", 8),            // older clients, many bots
        ("br, gzip", 4),                 // apps
        ("gzip", 4),                     // curl --compressed, CLI tools
        ("", 4),                         // plain clients
    ];
    let total: u32 = mix.iter().map(|m| m.1).sum();
    let (mut hits, mut seed) = (0usize, 0x2545_f491u64);
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..requests {
        let pick = (next() % total as u64) as u32;
        let mut acc = 0;
        let ae = mix.iter().find(|(_, w)| {
            acc += w;
            pick < acc
        });
        let ae = ae.unwrap().0;
        // a few hot objects, a long tail
        let obj = ((next() % 1000) as f64 / 1000.0).powi(3) * objects as f64;
        let path = format!("/assets/{}.js", obj as usize);
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_ENCODING, HeaderValue::from_str(ae).unwrap());
        let key = cache_key(true, "a.test", &path, "", &h);
        if cache.get(&key).is_some_and(|e| e.fresh()) {
            hits += 1;
            continue;
        }
        let coding = if crate::edge::compress::accepts(ae, "br") {
            Some("br")
        } else if crate::edge::compress::accepts(ae, "gzip") {
            Some("gzip")
        } else {
            None
        };
        let mut headers = HeaderMap::new();
        if let Some(c) = coding {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(c));
        }
        cache.put(
            key,
            Entry {
                status: hyper::StatusCode::OK,
                headers,
                body: bytes::Bytes::from(vec![b'x'; 2000]),
                stored: Instant::now(),
                ttl: Duration::from_secs(3600),
                zone_id: "z".into(),
                url: format!("a.test{path}"),
                piece: None,
            },
        );
    }
    hits as f64 / requests as f64
}

/// A memory tier that holds about a quarter of a site's assets, asked for
/// by visitors (a few hot assets, a long tail) while a crawler walks
/// `scan` of every 100 requests through URLs nobody asks for twice. Returns
/// the hit ratio of the visitors' requests (the crawler's never hit).
pub(crate) fn hit_ratio_with_scans(cache: &crate::edge::cache::Cache, objects: usize, requests: usize, scan: u64) -> f64 {
    use crate::edge::cache::{cache_key, Entry};
    use hyper::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING};
    let (mut hits, mut asked, mut seed, mut walked) = (0usize, 0usize, 0x9e37_79b9u64, 0usize);
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut h = HeaderMap::new();
    h.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate, br, zstd"));
    for _ in 0..requests {
        let crawler = next() % 100 < scan;
        let path = if crawler {
            walked += 1;
            format!("/archive/{walked}.js")
        } else {
            let obj = ((next() % 10_000) as f64 / 10_000.0).powi(3) * objects as f64;
            format!("/assets/{}.js", obj as usize)
        };
        let key = cache_key(true, "a.test", &path, "", &h);
        let hit = cache.get(&key).is_some_and(|e| e.fresh());
        if !crawler {
            asked += 1;
            hits += usize::from(hit);
        }
        if hit {
            continue;
        }
        cache.put(
            key,
            Entry {
                status: hyper::StatusCode::OK,
                headers: HeaderMap::new(),
                body: bytes::Bytes::from(vec![b'x'; 2000]),
                stored: Instant::now(),
                ttl: Duration::from_secs(3600),
                zone_id: "z".into(),
                url: format!("a.test{path}"),
                piece: None,
            },
        );
    }
    hits as f64 / asked as f64
}

#[test]
#[ignore]
fn perf_cache_hit_ratio_under_scans() {
    println!("\n== hit ratio of visitors, memory tier ~1/4 of the assets, a crawler walking unique URLs ==");
    for scan in [0, 30, 60] {
        // ~2.6 KB an entry with its key and overhead: room for about 500 of 2000 assets
        let cache = crate::edge::cache::Cache::new(1300 << 10);
        println!("2000 objects, 100000 requests, {scan:>2}% crawler: {:.1}% hits", 100.0 * hit_ratio_with_scans(&cache, 2000, 100_000, scan));
    }
}

#[test]
#[ignore]
fn perf_cache_hit_ratio_by_accept_encoding() {
    println!("\n== hit ratio, origin compresses (browser Accept-Encoding mix) ==");
    for (objects, requests) in [(200, 20_000), (2_000, 20_000), (20_000, 50_000)] {
        let cache = crate::edge::cache::Cache::new(512 << 20);
        println!("{objects:>6} objects, {requests:>6} requests: {:.1}% hits", 100.0 * hit_ratio(&cache, objects, requests));
    }
}

#[tokio::test]
#[ignore]
async fn perf_compression_on_hits() {
    use crate::edge::compress::{encode, Encoding};
    println!("\n== compressing a cached object on the way out, per hit ==");
    let js = "function f(a,b){return a.map(x=>x*b).filter(Boolean).join(',')}\n";
    for kb in [20usize, 100, 400, 1000] {
        let body = js.repeat(kb * 1024 / js.len());
        for enc in [Encoding::Brotli, Encoding::Gzip] {
            let mut took = Vec::new();
            for _ in 0..9 {
                let start = Instant::now();
                std::hint::black_box(encode(enc, body.as_bytes()));
                took.push(start.elapsed());
            }
            println!("{kb:>5} KB {:<5} {:>9.2?}", enc.name(), median(took));
        }
        // what a hit costs now: the same copy, compressed once and then taken from the memo
        let body = bytes::Bytes::from(body);
        let mut took = Vec::new();
        for _ in 0..9 {
            let mut resp = hyper::Response::new(crate::edge::full(body.clone()));
            resp.headers_mut().insert("content-type", "application/javascript".parse().unwrap());
            resp.headers_mut().insert("fcf-cache-status", "HIT".parse().unwrap());
            let start = Instant::now();
            let out = crate::edge::compress::apply(Some("gzip, deflate, br, zstd".into()), false, resp, || unreachable!()).await;
            took.push(start.elapsed());
            assert_eq!(out.headers()["content-encoding"], "br");
        }
        println!("{kb:>5} KB br, a hit after the first {:>9.2?}", median(took));
    }
}

/// How long a change takes to reach another node while a third node of the
/// fleet is unreachable (it takes the connection and never answers, as a
/// node behind a dropped route does): one change made here and pushed, one
/// made there and pulled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn perf_sync_propagation_with_one_node_down() {
    let dir = std::env::temp_dir().join(format!("fucf-perf-sync-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(dir.join("a")).unwrap();
    std::fs::create_dir_all(dir.join("b")).unwrap();
    let a = make_test_state(&dir.join("a"), crate::sync::NodeRole::Peer);
    let b = make_test_state(&dir.join("b"), crate::sync::NodeRole::Peer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = listener.local_addr().unwrap();
    let b_app = router(b.clone());
    tokio::spawn(async move { axum::serve(listener, b_app).await.unwrap() });
    // the node that is down: takes the connection, says nothing
    let hole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hole_addr = hole.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = hole.accept().await {
            held.push(s);
        }
    });
    let target = |addr: std::net::SocketAddr| crate::edge::upstream::Target::from_url(&format!("http://{addr}")).unwrap();
    let sync = crate::sync::PeerSync::new(
        crate::sync::NodeRole::Peer,
        // the one that is down first, as in a `--peers` list where it comes first
        vec![target(hole_addr), target(b_addr)],
        a.edge.clone(),
        a.store.clone(),
        a.accounts.clone(),
        a.fleet.clone(),
        a.store.clock(),
        "test-token".into(),
        vec![],
        None,
        a.info.updater.clone(),
        a.info.clone(),
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    );
    let zone = a.store.create_zone("sync.example").unwrap().id;
    tokio::spawn(sync.clone().run());
    let until = |f: Box<dyn Fn() -> bool + Send>| async move {
        let start = Instant::now();
        while !f() {
            if start.elapsed() > Duration::from_secs(70) {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Some(start.elapsed())
    };
    let ttl = |st: &Arc<ApiState>, zone: &str| st.store.get_zone(zone).ok().map(|z| z.settings.browser_cache_ttl);
    let first = until(Box::new({
        let b = b.clone();
        let zone = zone.clone();
        move || b.store.get_zone(&zone).is_ok()
    }))
    .await;
    println!("\n== a change reaching another node, a third node down ==");
    println!("{:<34} {:>9.2?}", "the zone, at start", first.unwrap_or(Duration::MAX));
    let (mut pushed, mut pulled) = (Vec::new(), Vec::new());
    for i in 0..4u32 {
        a.store.update_setting_async(&zone, "browser_cache_ttl", json!(2000 + i)).await.unwrap();
        let want = 2000 + i;
        let took = until(Box::new({
            let b = b.clone();
            let zone = zone.clone();
            move || ttl(&b, &zone) == Some(want)
        }))
        .await;
        pushed.push(took.unwrap_or(Duration::from_secs(70)));
        b.store.update_setting_async(&zone, "browser_cache_ttl", json!(3000 + i)).await.unwrap();
        let want = 3000 + i;
        let took = until(Box::new({
            let a = a.clone();
            let zone = zone.clone();
            move || ttl(&a, &zone) == Some(want)
        }))
        .await;
        pulled.push(took.unwrap_or(Duration::from_secs(70)));
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    let show = |name: &str, v: &Vec<Duration>| {
        let worst = *v.iter().max().unwrap();
        println!("{name:<34} median {:>9.2?}  worst {worst:>9.2?}", median(v.clone()));
    };
    show("made here, pushed there", &pushed);
    show("made there, pulled here", &pulled);
    let _ = std::fs::remove_dir_all(dir);
}
