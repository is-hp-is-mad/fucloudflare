//! Measurements of the request path: a cache hit, a fetch from the origin,
//! a request through a tunnel. Not run by default:
//!
//! ```text
//! cargo test --release perf_edge -- --ignored --nocapture --test-threads=1
//! ```

use super::*;
use crate::tunnel::{client, Token};

fn process_cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec to a live local.
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// A kept-alive HTTP/1.1 connection to the edge.
async fn conn(port: u16) -> hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (sender, c) = hyper::client::conn::http1::handshake::<_, http_body_util::Full<Bytes>>(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(c);
    sender
}

async fn once(s: &mut hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>>, host: &str, path: &str, ae: &str) -> (u16, String, usize) {
    s.ready().await.unwrap();
    // what a browser sends with every request
    let mut b = Request::builder()
        .uri(path)
        .header("host", host)
        .header("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .header("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
        .header("accept-language", "zh-CN,zh;q=0.9,en;q=0.8")
        .header("referer", "https://example.com/blog/2026/12/some-post?ref=home")
        .header("cookie", "_ga=GA1.1.123456789.1733500000; session=6f1d2c3b4a5e6f7081928374655647382910abcd; theme=dark; lang=zh-CN")
        .header("sec-ch-ua", "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"")
        .header("sec-fetch-site", "same-origin");
    if !ae.is_empty() {
        b = b.header("accept-encoding", ae);
    }
    let resp = s.send_request(b.body(http_body_util::Full::new(Bytes::new())).unwrap()).await.unwrap();
    let st = resp.headers().get("fcf-cache-status").and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
    let status = resp.status().as_u16();
    let n = resp.into_body().collect().await.unwrap().to_bytes().len();
    (status, st, n)
}

/// `n` requests one after another on `conns` connections at once: wall time
/// and process CPU per request.
async fn measure(port: u16, host: &str, path: &str, ae: &str, n: usize, conns: usize) -> (Duration, Duration, String, usize) {
    let mut c = conn(port).await;
    let (status, st, size) = once(&mut c, host, path, ae).await;
    for _ in 0..20 {
        once(&mut c, host, path, ae).await;
    }
    let cpu = process_cpu();
    let start = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..conns {
        let (host, path, ae) = (host.to_string(), path.to_string(), ae.to_string());
        tasks.push(tokio::spawn(async move {
            let mut c = conn(port).await;
            for _ in 0..n / conns {
                once(&mut c, &host, &path, &ae).await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let (wall, cpu) = (start.elapsed(), process_cpu() - cpu);
    (wall / n as u32, cpu / n as u32, format!("{status} {st}"), size)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn perf_edge_requests() {
    // PERF_ONLY=<part of a name> runs only those; PERF_N sets how many requests
    let only = std::env::var("PERF_ONLY").unwrap_or_default();
    let n: usize = std::env::var("PERF_N").ok().and_then(|v| v.parse().ok()).unwrap_or(4000);
    let env = setup().await;
    let browser = "gzip, deflate, br, zstd";
    println!("\n== one request through the edge (wall per request with 8 at once, process CPU per request, edge + origin + client) ==");
    for (what, host, path, ae) in [
        ("cache hit, 2 KB-ish", "example.com", "/assets/app.js", browser),
        ("cache hit, 400 KB", "example.com", "/blob.js", browser),
        ("cache hit, 400 KB, no compression", "example.com", "/blob2.js", ""),
        ("origin, dynamic", "example.com", "/api/data", browser),
        ("origin, dynamic 400 KB", "example.com", "/blob", ""),
    ] {
        if !what.contains(only.as_str()) {
            continue;
        }
        let (wall, cpu, st, size) = measure(env.port, host, path, ae, n, 8).await;
        println!("{what:<36} {wall:>9.2?} {cpu:>9.2?}   {st} {size} B");
    }
    // a tunnel
    env.edge.use_fleet_token("test-only-fleet-token");
    let hits = Arc::new(AtomicUsize::new(0));
    let svc = {
        let app = axum::Router::new().fallback(move |req: AxRequest| {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                if req.uri().path().contains("big") {
                    return vec![b'x'; 400_000];
                }
                b"svc".to_vec()
            }
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        p
    };
    let (secret, digest) = crate::tunnel::new_secret();
    let t = env
        .store
        .save_tunnel_async(None, None, json!({ "name": "home", "connect_host": "example.com", "ingress": [{ "service": format!("http://127.0.0.1:{svc}") }] }), Some(digest))
        .await
        .unwrap();
    let mut r = rec("tun", "A", "127.0.0.1");
    r.proxied = true;
    r.origin = Some(crate::store::RecordOrigin { tunnel: Some(t.id.clone()), tunnel_mode: Some("only".into()), ..Default::default() });
    env.store.create_record(&env.zone, r).unwrap();
    let mut tls = (*tls::client_config(false).unwrap()).clone();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let token = Token { tunnel: t.id.clone(), secret, host: "example.com".into() };
    let mut opts = client::Options::new(token);
    opts.edges = vec![format!("127.0.0.1:{}", env.tls_port)];
    opts.connections = 1;
    opts.port = env.tls_port;
    opts.tls = Some(Arc::new(tls));
    opts.relaunch = false;
    tokio::spawn(client::run(opts));
    for _ in 0..200 {
        if env.edge.tunnels.local(&t.id).len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    for (what, path) in [("tunnel, small", "/hello"), ("tunnel, 400 KB", "/big")] {
        if !what.contains(only.as_str()) {
            continue;
        }
        let (wall, cpu, st, size) = measure(env.port, "tun.example.com", path, "", n, 8).await;
        println!("{what:<36} {wall:>9.2?} {cpu:>9.2?}   {st} {size} B");
    }
}
