//! Large files: those kept in chunks once they are past their lifetime, and
//! those passed on while they are stored.

use super::*;

/// The origin of `big.test`: one file of [`VIDEO_LEN`] bytes under every
/// path, of a version the test sets, which honours conditions and ranges.
#[derive(Default)]
struct Depot {
    version: AtomicUsize,
    /// What it says of lifetimes.
    says: std::sync::Mutex<String>,
    /// "path|Range|If-None-Match|If-Range" of each request.
    asked: std::sync::Mutex<Vec<String>>,
    down: std::sync::atomic::AtomicBool,
    /// Under "/slow", half of the file is held back until this is told; the
    /// other half comes then, or with `breaks` the connection breaks off.
    go: tokio::sync::Notify,
    breaks: std::sync::atomic::AtomicBool,
}

/// A body that comes piece by piece.
struct Pieces(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl hyper::body::Body for Pieces {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        self.0.poll_recv(cx).map(|d| d.map(|d| d.map(hyper::body::Frame::data)))
    }
}

impl Depot {
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
    fn answer(self: &Arc<Self>, req: &AxRequest) -> axum::response::Response {
        let h = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
        self.asked.lock().unwrap().push(format!("{}|{}|{}|{}", req.uri().path(), h("range"), h("if-none-match"), h("if-range")));
        let version = self.version.load(Ordering::SeqCst);
        let etag = format!("\"v{version}\"");
        let b = axum::http::Response::builder().header("cache-control", self.says.lock().unwrap().as_str()).header("etag", &etag).header("content-type", "video/mp4");
        if req.uri().path() == "/huge" {
            return b.header("set-cookie", "sid=1").body(vec![b'x'; cache::MAX_OBJECT as usize + 1].into()).unwrap();
        }
        if self.down.load(Ordering::SeqCst) {
            return b.status(503).body("down".into()).unwrap();
        }
        if h("if-none-match") == etag {
            return b.status(304).body(axum::body::Body::empty()).unwrap();
        }
        let data = video_bytes(version);
        let part = (h("if-range") == "-" || h("if-range") == etag).then(|| h("range")).and_then(|r| {
            let (from, to) = r.strip_prefix("bytes=")?.split_once('-')?;
            Some((from.parse::<usize>().ok()?, to.parse::<usize>().map_or(data.len() - 1, |to| to.min(data.len() - 1))))
        });
        match part {
            Some((from, to)) => b.status(206).header("content-range", format!("bytes {from}-{to}/{}", data.len())).body(data[from..=to].to_vec().into()).unwrap(),
            None if req.uri().path().starts_with("/slow") => {
                let b = b.header("content-length", data.len());
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                let depot = self.clone();
                tokio::spawn(async move {
                    let data = Bytes::from(data);
                    let _ = tx.send(Ok(data.slice(..data.len() / 2))).await;
                    depot.go.notified().await;
                    let rest = if depot.breaks.load(Ordering::SeqCst) { Err(std::io::Error::other("broken")) } else { Ok(data.slice(data.len() / 2..)) };
                    let _ = tx.send(rest).await;
                });
                b.body(axum::body::Body::new(Pieces(rx))).unwrap()
            }
            None => b.body(data.into()).unwrap(),
        }
    }
}

async fn depot(env: &Env) -> (String, Arc<Depot>) {
    let depot = Arc::new(Depot { says: std::sync::Mutex::new("max-age=60".into()), ..Default::default() });
    let state = depot.clone();
    let app = axum::Router::new().fallback(move |req: AxRequest| {
        let answer = state.answer(&req);
        async move { answer }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let zone = env.store.create_zone("big.test").unwrap().id;
    let mut r = rec("@", "A", "127.0.0.1");
    r.proxied = true;
    env.store.create_record(&zone, r).unwrap();
    env.store.save_item::<OriginRule>(&zone, None, json!({ "expression": "", "origin_port": port, "priority": 100 }), true).unwrap();
    (zone, depot)
}

async fn ask(env: &Env, path: &str, extra: &str) -> Reply {
    send(env, "GET", "big.test", path, extra, "").await
}

fn seen(r: &Reply) -> (u16, &str) {
    (r.status, r.header("fcf-cache-status").unwrap_or("-"))
}

fn base(path: &str) -> String {
    Cache::shared_key(&cache::cache_key(false, "big.test", path, "", &HeaderMap::new()))
}

/// The copy of `path` (its entry alone, where it is in chunks) made `secs` older.
async fn age(env: &Env, path: &str, secs: u64) {
    let e = env.edge.cache.lookup_exact(&base(path)).await.expect("a copy");
    let entry = cache::Entry { status: e.status, headers: e.headers.clone(), body: e.body.clone(), stored: e.stored.checked_sub(Duration::from_secs(secs)).unwrap(), ttl: e.ttl, zone_id: e.zone_id.clone(), url: e.url.clone(), piece: e.piece.clone() };
    env.edge.cache.put_exact(base(path), entry);
}

fn drop_chunk(env: &Env, path: &str, n: u64) {
    env.edge.cache.remove(&chunked::chunk_key(&base(path), n));
}

#[tokio::test]
async fn an_expired_large_file_is_asked_after_and_not_fetched_again() {
    let env = setup().await;
    let (zone, depot) = depot(&env).await;
    env.store.update_setting(&zone, "cache_chunking", json!(C)).unwrap();
    let data = video_bytes(0);
    assert_eq!(seen(&ask(&env, "/a.mp4", "").await), (200, "MISS"));
    depot.asked();

    // all of it
    age(&env, "/a.mp4", 61).await;
    let r = ask(&env, "/a.mp4", "").await;
    assert_eq!((seen(&r), depot.asked()), ((200, "REVALIDATED"), vec!["/a.mp4|-|\"v0\"|-".to_string()]));
    assert!(r.body.as_bytes() == data);
    assert_eq!((seen(&ask(&env, "/a.mp4", "").await), depot.asked().len()), ((200, "HIT"), 0), "its entry counts from now");

    // a part, as a player asks for it
    age(&env, "/a.mp4", 61).await;
    let r = ask(&env, "/a.mp4", "Range: bytes=600000-600009\r\n").await;
    assert_eq!((seen(&r), depot.asked()), ((206, "REVALIDATED"), vec!["/a.mp4|bytes=600000-600009|\"v0\"|-".to_string()]));
    assert!(r.body.as_bytes() == &data[600_000..600_010]);
    assert_eq!((seen(&ask(&env, "/a.mp4", "Range: bytes=5-9\r\n").await), depot.asked().len()), ((206, "HIT"), 0));

    // a browser that has it already, and a HEAD
    for (method, extra, status) in [("GET", "If-None-Match: \"v0\"\r\n", 304), ("HEAD", "", 200)] {
        age(&env, "/a.mp4", 61).await;
        let r = send(&env, method, "big.test", "/a.mp4", extra, "").await;
        assert_eq!((seen(&r), depot.asked().len()), ((status, "REVALIDATED"), 1), "{method}");
    }

    // a chunk is gone too: it comes as one of that version, which says that the file is the same
    age(&env, "/a.mp4", 61).await;
    drop_chunk(&env, "/a.mp4", 2);
    let r = ask(&env, "/a.mp4", "").await;
    assert_eq!((seen(&r), depot.asked()), ((200, "REVALIDATED"), vec![format!("/a.mp4|bytes={}-{}|-|\"v0\"", 2 * C, 3 * C - 1)]));
    assert!(r.body.as_bytes() == data);
    assert_eq!(r.header("age"), Some("0"), "as old as the entry is now");
    assert_eq!((seen(&ask(&env, "/a.mp4", "").await), depot.asked().len()), ((200, "HIT"), 0));

    // it changed: fetched anew, in chunks again, whether a chunk was gone or not
    for (version, gone) in [(1, false), (2, true)] {
        depot.version.store(version, Ordering::SeqCst);
        age(&env, "/a.mp4", 61).await;
        if gone {
            drop_chunk(&env, "/a.mp4", 1);
        }
        let r = ask(&env, "/a.mp4", "").await;
        assert_eq!((seen(&r), depot.asked().len()), ((200, "EXPIRED"), 1), "v{version}");
        assert!(r.body.as_bytes() == video_bytes(version), "nothing of the old version");
        assert!(env.edge.cache.lookup_exact(&base("/a.mp4")).await.unwrap().piece.is_some());
        let r = ask(&env, "/a.mp4", "").await;
        assert!(seen(&r) == (200, "HIT") && r.body.as_bytes() == video_bytes(version));
        depot.asked();
    }

    // a part of a changed file is the new file's, straight from the origin
    depot.version.store(3, Ordering::SeqCst);
    age(&env, "/a.mp4", 61).await;
    let r = ask(&env, "/a.mp4", "Range: bytes=0-9\r\n").await;
    assert!(seen(&r) == (206, "DYNAMIC") && r.body.as_bytes() == &video_bytes(3)[..10]);

    // so it is when a chunk of the old one was gone: not all of the new file for a part of it
    ask(&env, "/c.mp4", "").await;
    for (version, extra, status, len) in [(4, "Range: bytes=600000-600009\r\n", 206, 10), (5, "Range: bytes=0-\r\n", 206, VIDEO_LEN as usize)] {
        ask(&env, "/c.mp4", "").await;
        depot.version.store(version, Ordering::SeqCst);
        age(&env, "/c.mp4", 61).await;
        drop_chunk(&env, "/c.mp4", 1);
        let r = ask(&env, "/c.mp4", extra).await;
        let from = if len == 10 { 600_000 } else { 0 };
        assert!((r.status, r.body.len()) == (status, len) && r.body.as_bytes() == &video_bytes(version)[from..from + len], "{extra} {:?} {}", seen(&r), r.body.len());
    }
    // (all of it from its first byte, as browsers ask for media: that one is kept for the next)
    assert_eq!(seen(&ask(&env, "/c.mp4", "Range: bytes=0-\r\n").await), (206, "HIT"));
    depot.version.store(3, Ordering::SeqCst);

    // a purge while the origin is asked is not undone by its word, and one it makes private is let go
    ask(&env, "/b.mp4", "").await;
    age(&env, "/b.mp4", 61).await;
    *depot.says.lock().unwrap() = "private".into();
    let r = ask(&env, "/b.mp4", "").await;
    assert!(seen(&r) == (200, "BYPASS") && r.body.as_bytes() == video_bytes(3), "this visitor still gets it");
    assert!(env.edge.cache.lookup_exact(&base("/b.mp4")).await.is_none());
}

#[tokio::test]
async fn an_expired_part_is_served_while_the_origin_is_down_or_a_new_copy_comes() {
    let env = setup().await;
    let (zone, depot) = depot(&env).await;
    tokio::spawn(env.edge.clone().refresh_stale());
    for chunking in [0, C] {
        env.store.update_setting(&zone, "cache_chunking", json!(chunking)).unwrap();
        let path = format!("/{chunking}.mp4");
        ask(&env, &path, "").await;
        age(&env, &path, 61).await;
        depot.asked();
        // the whole and a part alike, of a file kept whole as of one in chunks
        let part = "Range: bytes=10-19\r\n";
        let r = ask(&env, &path, part).await;
        assert_eq!((seen(&r), depot.asked()), ((206, "REVALIDATED"), vec![format!("{path}|bytes=10-19|\"v0\"|-")]));
        age(&env, &path, 61).await;
        depot.down.store(true, Ordering::SeqCst);
        let r = ask(&env, &path, part).await;
        assert!(seen(&r) == (206, "STALE") && r.body.as_bytes() == &video_bytes(0)[10..20], "{chunking}: {:?}", seen(&r));
        depot.down.store(false, Ordering::SeqCst);
        // answered stale by the origin's leave: all of it is asked after behind the visitor's back
        *depot.says.lock().unwrap() = "max-age=60, stale-while-revalidate=600".into();
        age(&env, &path, 61).await;
        ask(&env, &path, "").await;
        age(&env, &path, 61).await;
        depot.asked();
        assert_eq!(seen(&ask(&env, &path, part).await), (206, "UPDATING"));
        for _ in 0..200 {
            if env.edge.cache.lookup_exact(&base(&path)).await.is_some_and(|e| e.fresh()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(depot.asked(), [format!("{path}|-|\"v0\"|-")]);
        assert_eq!(seen(&ask(&env, &path, part).await), (206, "HIT"));
        *depot.says.lock().unwrap() = "max-age=60".into();
    }
}

/// A download of `path` that is under way: its head and what has come so far.
struct Download {
    s: TcpStream,
    head: String,
    body: Vec<u8>,
}

impl Download {
    async fn begin(env: &Env, path: &str) -> Download {
        let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        s.write_all(raw("GET", "big.test", path, "", "").as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let at = loop {
            let mut buf = vec![0u8; 65536];
            let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await.expect("the head comes").unwrap();
            assert!(n > 0, "closed: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
            if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
        };
        Download { s, head: String::from_utf8_lossy(&got[..at]).to_ascii_lowercase(), body: got[at..].to_vec() }
    }
    async fn until(&mut self, len: usize) {
        while self.body.len() < len {
            let mut buf = vec![0u8; 65536];
            let n = tokio::time::timeout(Duration::from_secs(10), self.s.read(&mut buf)).await.expect("more comes").unwrap_or(0);
            assert!(n > 0, "it ended at {}", self.body.len());
            self.body.extend_from_slice(&buf[..n]);
        }
    }
    async fn end(mut self) -> Vec<u8> {
        let _ = tokio::time::timeout(Duration::from_secs(10), self.s.read_to_end(&mut self.body)).await.expect("it ends");
        self.body
    }
}

#[tokio::test]
async fn a_large_file_is_passed_on_while_it_is_stored_where_the_zone_says_so() {
    let env = setup().await;
    let (zone, depot) = depot(&env).await;
    let data = video_bytes(0);
    // by default the visitor waits for all of it
    let waits = tokio::time::timeout(Duration::from_millis(400), Download::begin(&env, "/slow/default.mp4")).await;
    assert!(waits.is_err());
    depot.go.notify_one();

    env.store.update_setting(&zone, "cache_stream_miss", json!(true)).unwrap();
    for chunking in [0, C] {
        env.store.update_setting(&zone, "cache_chunking", json!(chunking)).unwrap();
        let path = format!("/slow/{chunking}.mp4");
        depot.asked();
        let mut first = Download::begin(&env, &path).await;
        assert!(first.head.contains("fcf-cache-status: miss") && first.head.contains(&format!("content-length: {VIDEO_LEN}")), "{}", first.head);
        first.until(data.len() / 2).await;
        // others get it from where the first one does
        let mut second = Download::begin(&env, &path).await;
        assert!(second.head.contains("fcf-cache-status: hit") && second.head.contains("etag: \"v0\""), "{}", second.head);
        second.until(data.len() / 2).await;
        let has_it = ask(&env, &path, "If-None-Match: \"v0\"\r\n").await;
        assert_eq!((seen(&has_it), has_it.body.len()), ((304, "HIT"), 0));
        let head = send(&env, "HEAD", "big.test", &path, "", "").await;
        assert_eq!((seen(&head), head.header("content-length")), ((200, "HIT"), Some(VIDEO_LEN.to_string().as_str())));
        // the first one leaves: the second still gets all of it
        drop(first);
        depot.go.notify_one();
        assert!(second.end().await == data);
        let r = ask(&env, &path, "").await;
        assert!(seen(&r) == (200, "HIT") && r.body.as_bytes() == data);
        assert_eq!(env.edge.cache.lookup_exact(&base(&path)).await.unwrap().piece.is_some(), chunking > 0);
        assert_eq!(depot.asked().len(), 1, "fetched once");
    }

    // everybody left: it is not kept, and the next one fetches it
    let gone = Download::begin(&env, "/slow/left.mp4").await;
    drop(gone);
    tokio::time::sleep(Duration::from_millis(300)).await;
    depot.go.notify_one();
    assert!(env.edge.cache.lookup_exact(&base("/slow/left.mp4")).await.is_none());

    // it breaks off: so does the download, and nothing is kept
    depot.breaks.store(true, Ordering::SeqCst);
    let mut broken = Download::begin(&env, "/slow/broken.mp4").await;
    broken.until(data.len() / 2).await;
    depot.go.notify_one();
    assert_eq!(broken.end().await.len(), data.len() / 2);
    assert!(env.edge.cache.lookup_exact(&base("/slow/broken.mp4")).await.is_none());
    depot.breaks.store(false, Ordering::SeqCst);

    // a HEAD has the file fetched and kept all the same, and a small file is stored first
    depot.asked();
    let head = send(&env, "HEAD", "big.test", "/head.mp4", "", "").await;
    assert_eq!((head.status, seen(&ask(&env, "/head.mp4", "").await), depot.asked().len()), (200, (200, "HIT"), 1));
}

#[tokio::test]
async fn an_answer_too_large_to_keep_goes_out_with_its_cookies() {
    let env = setup().await;
    let (zone, depot) = depot(&env).await;
    env.store.save_item::<CacheRule>(&zone, None, json!({ "expression": "", "cache": true, "strip_set_cookie": true }), true).unwrap();
    let r = ask(&env, "/huge", "").await;
    assert_eq!((seen(&r), r.header("set-cookie")), ((200, "BYPASS"), Some("sid=1")));
    assert_eq!(depot.asked().len(), 1);
}
