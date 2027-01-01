//! The same request in another form is the same request to the rules: another
//! spelling of its path, another method, another encoding of its body; and a
//! connection that asks for nothing does not stay.

use super::*;

/// A body the managed rules stop.
const STOPPED: &str = "user=admin'+OR+'1'='1";

async fn send_bytes(env: &Env, head: &str, body: &[u8]) -> Reply {
    let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    exchange(s, String::new()).await
}

fn post(extra: &str, len: usize) -> String {
    format!("POST /login HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: {len}\r\n{extra}\r\n")
}

#[tokio::test]
async fn a_rule_on_a_path_holds_for_every_spelling_of_it() {
    let env = setup().await;
    env.store.save_item::<FirewallRule>(&env.zone, None, json!({ "expression": "starts_with(http.request.uri.path, \"/admin/\")", "action": "block" }), true).unwrap();
    let limit = json!({ "expression": "http.request.uri.path eq \"/sign-in\"", "threshold": 3, "period": 60, "mitigation_timeout": 120, "characteristics": ["ip", "path"] });
    env.store.save_item::<RateLimit>(&env.zone, None, limit, true).unwrap();
    for path in ["/admin/x", "/%61dmin/x", "//admin/x", "/admin//x", "/\\admin/x"] {
        assert_eq!(get(&env, "example.com", path).await.status, 403, "{path}");
    }
    for path in ["/sign-in", "/sign%2Din", "//sign-in"] {
        assert_eq!(get(&env, "example.com", path).await.status, 200, "{path}");
    }
    assert_eq!(get(&env, "example.com", "/%73ign-in").await.status, 429, "counted together");
    // what the origin gets is what the visitor sent
    let r = get(&env, "example.com", "/go//https:%2F%2Fa.test/%7Eb").await;
    assert!(r.status == 200 && r.body.contains("/go//https:%2F%2Fa.test/%7Eb"), "{}", r.body);
}

#[tokio::test]
async fn a_body_is_looked_at_whatever_it_is_sent_as() {
    let env = setup().await;
    let stopped = |r: Reply, what: &str| assert!(r.status == 403 && r.body.contains("100001"), "{what}: {} {}", r.status, r.head);
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";

    // one byte that is no text among a form's fields, or in a file before them
    let odd = [b"x=\xff&".as_slice(), STOPPED.as_bytes()].concat();
    stopped(send_bytes(&env, &post(form, odd.len()), &odd).await, "an odd byte");
    let parts = [b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n\x89PNG\0\xff\r\n--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nadmin' OR '1'='1\r\n--b--\r\n".as_slice()].concat();
    stopped(send_bytes(&env, &post("Content-Type: multipart/form-data; boundary=b\r\n", parts.len()), &parts).await, "a picture first");

    // compressed, and in UTF-16
    let gz = {
        let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut w, STOPPED.as_bytes()).unwrap();
        w.finish().unwrap()
    };
    for (coding, body) in [
        ("gzip", gz.clone()),
        ("br", compress::encode(compress::Encoding::Brotli, STOPPED.as_bytes())),
        ("zstd", compress::encode(compress::Encoding::Zstd, STOPPED.as_bytes())),
    ] {
        stopped(send_bytes(&env, &post(&format!("{form}Content-Encoding: {coding}\r\n"), body.len()), &body).await, coding);
    }
    // (said to be compressed, and is not)
    stopped(send_bytes(&env, &post(&format!("{form}Content-Encoding: br\r\n"), STOPPED.len()), STOPPED.as_bytes()).await, "not compressed");
    let wide: Vec<u8> = "{\"user\":\"admin' OR '1'='1\"}".encode_utf16().flat_map(u16::to_le_bytes).collect();
    stopped(send_bytes(&env, &post("Content-Type: application/json\r\n", wide.len()), &wide).await, "UTF-16");

    // with a method that seldom has a body, and no length given
    let chunked = format!("DELETE /login HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{form}Transfer-Encoding: chunked\r\n\r\n");
    let body = format!("{:x}\r\n{STOPPED}\r\n0\r\n\r\n", STOPPED.len());
    stopped(send_bytes(&env, &chunked, body.as_bytes()).await, "a DELETE");
    // what only names WebSocket is no handshake
    stopped(send_bytes(&env, &post(&format!("{form}Upgrade: websocket\r\n"), STOPPED.len()), STOPPED.as_bytes()).await, "Upgrade");
    assert_eq!(env.hits.load(Ordering::SeqCst), 0, "none of them reached the origin");

    // and what is no attack arrives as it was sent
    let app = axum::Router::new().fallback(|req: AxRequest| async move {
        let body = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
        body.iter().map(|b| format!("{b:02x}")).collect::<String>()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "", "origin_port": port, "priority": 1 }), true).unwrap();
    for (extra, body) in [(format!("{form}Content-Encoding: gzip\r\n"), {
        let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut w, b"a=1&b=2").unwrap();
        w.finish().unwrap()
    }), (form.to_string(), b"a=\xb1\xb1\xbe\xa9&b=2".to_vec())] {
        let r = send_bytes(&env, &post(&extra, body.len()), &body).await;
        assert_eq!((r.status, r.body), (200, body.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    }
}

#[tokio::test]
async fn a_backslash_before_a_letter_of_several_bytes_is_read_over() {
    let env = setup().await;
    let body = "{\"a\":\"\\é\\中x\",\"user\":\"admin' OR '1'='1\"}";
    let r = send_bytes(&env, &post("Content-Type: application/json\r\n", body.len()), body.as_bytes()).await;
    assert!(r.status == 403 && r.body.contains("100001"), "{} {}", r.status, r.head);
}

#[test]
fn a_body_of_noise_is_no_attack() {
    use crate::edge::wafscore;
    // files sent with curl --data-binary say they are a form
    let settings = crate::items::Settings::default();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise_byte = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u8
    };
    for kind in ["application/x-www-form-urlencoded", "text/plain", "application/json", "application/octet-stream", ""] {
        for _ in 0..40 {
            let noise: Vec<u8> = (0..300_000).map(|_| noise_byte()).collect();
            let info = ReqInfo { method: "POST".into(), host: "a.test".into(), path: "/up".into(), headers: vec![("content-type".into(), kind.into())], ..Default::default() };
            let hit = wafscore::check(&info, Some(&noise), &settings);
            assert!(hit.is_none(), "{kind}: {:?}", hit.map(|h| h.description));
        }
    }
}

#[tokio::test]
async fn a_call_that_says_it_is_grpc_carries_grpc_messages() {
    use http_body_util::BodyExt;
    let whole = |chunks: Vec<&'static [u8]>| {
        let frames = chunks.into_iter().map(|c| Ok::<_, BoxError>(hyper::body::Frame::data(Bytes::from_static(c))));
        GrpcMessages { inner: http_body_util::StreamBody::new(tokio_stream_of(frames.collect())), begun: false }.collect()
    };
    assert_eq!(whole(vec![b"", b"\0\0\0\0\x01a", b"zzz"]).await.unwrap().to_bytes(), &b"\0\0\0\0\x01azzz"[..]);
    assert!(whole(vec![b"", b"user=x"]).await.is_err());
}

fn tokio_stream_of<T: Unpin>(items: Vec<T>) -> impl futures_util::Stream<Item = T> + Unpin {
    let mut items = items.into_iter();
    futures_util::stream::poll_fn(move |_| std::task::Poll::Ready(items.next()))
}

/// An HTTP/2 connection nobody asks anything on is ended; one in use stays.
#[tokio::test]
async fn an_http2_connection_that_asks_for_nothing_is_ended() {
    let env = setup().await;
    let connect = || async {
        let stream = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
        hyper::client::conn::http2::handshake::<_, _, Body>(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap()
    };
    let (_quiet, conn) = connect().await;
    tokio::time::timeout(HTTP2_IDLE * 4, conn).await.expect("ended by the edge").unwrap();

    let (mut busy, conn) = connect().await;
    let busy_conn = tokio::spawn(conn);
    for _ in 0..40 {
        tokio::time::sleep(HTTP2_IDLE / 4).await;
        let req = Request::builder().uri("http://example.com/").body(full("")).unwrap();
        assert_eq!(busy.send_request(req).await.unwrap().status(), 200);
    }
    assert!(!busy_conn.is_finished());
}

/// Nor one that never reads what it asked for.
#[tokio::test]
async fn a_visitor_that_reads_nothing_does_not_keep_its_connection() {
    let (client, server) = tokio::io::duplex(64);
    let mut io = InitialTimeoutIo::new(server, Duration::from_secs(5));
    let started = Instant::now();
    let sent = tokio::time::timeout(UNREAD_FOR * 3, io.write_all(&[0u8; 4096])).await.expect("gives up");
    assert!(sent.is_err() && started.elapsed() >= UNREAD_FOR);
    drop(client);
    // a slow one is waited for
    let (mut client, server) = tokio::io::duplex(64);
    let mut io = InitialTimeoutIo::new(server, Duration::from_secs(5));
    let reader = tokio::spawn(async move {
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while got.len() < 256 {
            tokio::time::sleep(UNREAD_FOR / 2).await;
            let n = client.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
        }
    });
    io.write_all(&[0u8; 256]).await.unwrap();
    reader.await.unwrap();
}
