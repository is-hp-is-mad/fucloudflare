//! Raw bytes on the edge's HTTP port: mutated requests of every shape the
//! pipeline knows must never make a request handler panic (a panic while a
//! lock is held would poison it for every later visitor), and the node must
//! still answer normally afterwards.

use super::*;
use std::sync::atomic::AtomicBool;

/// Panics seen on the thread the test runs on (its runtime's tasks run there).
static PANICS: AtomicUsize = AtomicUsize::new(0);
static HOOKED: AtomicBool = AtomicBool::new(false);

fn count_panics_on_this_thread() {
    if HOOKED.swap(true, Ordering::SeqCst) {
        return;
    }
    let me = std::thread::current().name().map(str::to_string);
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().name().map(str::to_string) == me {
            PANICS.fetch_add(1, Ordering::SeqCst);
        }
        before(info);
    }));
}

fn seeds() -> Vec<Vec<u8>> {
    let png = "/cdn-cgi/image/width=100,height=50,fit=cover,format=webp/img/a.png";
    [
        "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        "GET /a/../b/%2e%2e/%2fc;x=1?q=%00&a[]=1 HTTP/1.1\r\nHost: www.example.com\r\nAccept-Encoding: gzip, br, zstd\r\nRange: bytes=0-10,-5\r\nConnection: close\r\n\r\n",
        "POST /api HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n5\r\n{\"a\":\r\n3\r\n[1]\r\n1\r\n}\r\n0\r\n\r\n",
        "POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n\r\na=1&b=%41%x",
        "GET http://alias.example.com/abs?x=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        "GET /cdn-cgi/fucf-trace HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        "POST /cdn-cgi/challenge-platform/verify HTTP/1.1\r\nHost: example.com\r\nContent-Length: 30\r\nConnection: close\r\n\r\n{\"token\":\"a.b.c\",\"nonce\":9999}",
        "POST /cdn-cgi/rum HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"u\":\"https://example.com/x\",\"r\":\"<script>\",\"t\":1e309,\"d\":[[[]]]}",
        "POST /cdn-cgi/script_monitor/report HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/csp-report\r\nContent-Length: 58\r\nConnection: close\r\n\r\n{\"csp-report\":{\"blocked-uri\":\"https://evil/x.js\",\"a\":1}}",
        "GET /cdn-cgi/l/email-protection#a1b2c3 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        "GET /vid/a.mp4 HTTP/1.1\r\nHost: example.com\r\nRange: bytes=1048570-1048590\r\nIf-Range: \"vid0\"\r\nConnection: close\r\n\r\n",
        "GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: __cf_bm=aaaa; cf_clearance=x.y.z; CF_Authorization=e30.e30.sig\r\nX-Forwarded-For: 1.2.3.4, 5.6.7.8\r\nCF-Connecting-IP: 9.9.9.9\r\nX-Forwarded-Host: evil.test\r\nConnection: close\r\n\r\n",
        "GET /x HTTP/1.0\r\nHost: example.com:80\r\nIf-None-Match: W/\"x\", \"y\"\r\nIf-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\nConnection: Upgrade, HTTP2-Settings\r\n\r\n",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .chain(std::iter::once(format!("GET {png} HTTP/1.1\r\nHost: example.com\r\nAccept: image/avif,image/webp\r\nConnection: close\r\n\r\n").into_bytes()))
    .collect()
}

/// The status lines the fuzz run got back, by the first 12 bytes.
static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

async fn throw(port: u16, bytes: Vec<u8>) {
    let Ok(Ok(mut s)) = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(("127.0.0.1", port))).await else { return };
    let _ = s.write_all(&bytes).await;
    let _ = s.shutdown().await;
    let mut sink = vec![0u8; 16 << 10];
    let mut first = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(400), async {
        while let Ok(n) = s.read(&mut sink).await {
            if n == 0 {
                break;
            }
            if first.len() < 12 {
                first.extend_from_slice(&sink[..n.min(12 - first.len())]);
            }
        }
    })
    .await;
    SEEN.lock().unwrap().push(String::from_utf8_lossy(&first).into_owned());
}

#[tokio::test]
async fn fuzz_raw_requests_on_the_edge() {
    count_panics_on_this_thread();
    let env = setup().await;
    let seeds = seeds();
    let mut rng = crate::fuzz::Rng::new(80);
    let total = crate::fuzz::iters(400);
    let mut sent = 0;
    while sent < total {
        let mut batch = tokio::task::JoinSet::new();
        for _ in 0..16.min(total - sent) {
            let seed = &seeds[rng.below(seeds.len())];
            let input = crate::fuzz::mutate(&mut rng, seed, &seeds, 64 << 10);
            batch.spawn(throw(env.port, input));
            sent += 1;
        }
        while batch.join_next().await.is_some() {}
        assert_eq!(PANICS.load(Ordering::SeqCst), 0, "a request made the edge panic (see the output above)");
    }
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for s in SEEN.lock().unwrap().iter() {
        *tally.entry(s.clone()).or_default() += 1;
    }
    eprintln!("edge fuzz: {sent} requests, answers {tally:?}");
    // most of them reach the pipeline (nothing closes the door on the test client)
    assert!(tally.iter().filter(|(k, _)| k.starts_with("HTTP/1.1 2") || k.starts_with("HTTP/1.1 3") || k.starts_with("HTTP/1.1 4") || k.starts_with("HTTP/1.1 5")).map(|(_, n)| n).sum::<usize>() * 2 > sent);
    // and the node is still itself
    let r = get(&env, "example.com", "/still-alive").await;
    assert_eq!(r.status, 200, "{}", r.head);
}

/// A Host header is a name or an address: one with a `/` (or anything else
/// no host name has) cannot borrow another site's cache key.
#[tokio::test]
async fn a_host_header_is_a_host_name() {
    let env = setup().await;
    for bad in ["example.com/?a=.example.com", "example.com?x", "exa mple.com", "example.com#a", "example.com\\x", "%65xample.com", ""] {
        let r = send(&env, "GET", bad, "/x", "", "").await;
        assert_eq!(r.status, 400, "{bad:?}: {}", r.head);
    }
    for good in ["example.com", "EXAMPLE.com.", "www.example.com:80", "_dmarc.example.com"] {
        assert!(host_is_valid(&request_host(good)), "{good}");
    }
    assert!(host_is_valid(&request_host("[2001:db8::1]:443")) && host_is_valid(&request_host("192.0.2.1")));
}

/// A copy the cache holds under a key for another zone is not served.
#[tokio::test]
async fn a_cached_copy_is_served_only_for_its_own_zone() {
    let env = setup().await;
    let key = cache::cache_key(false, "example.com", "/static/elsewhere.css", "", &HeaderMap::new());
    let entry = cache::Entry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: Bytes::from_static(b"planted"),
        stored: std::time::Instant::now(),
        ttl: Duration::from_secs(600),
        zone_id: "another-zone".to_string(),
        url: "http://example.com/static/elsewhere.css".to_string(),
        piece: None,
    };
    env.edge.cache.put(key, entry);
    let r = get(&env, "example.com", "/static/elsewhere.css").await;
    assert!(!r.body.contains("planted"), "{}", r.body);
}

/// A body held for inspection that trickles in is cut off, not waited for.
#[tokio::test]
async fn a_body_that_trickles_in_is_cut_off() {
    let env = setup().await;
    for framing in ["Content-Length: 100\r\n\r\na", "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n"] {
        let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        s.write_all(format!("POST /form HTTP/1.1\r\nHost: example.com\r\n{framing}").as_bytes()).await.unwrap();
        let started = std::time::Instant::now();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 408"), "{framing}: {text}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
