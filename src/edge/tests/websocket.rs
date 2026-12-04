//! WebSockets end to end, over HTTP/1.1, HTTP/2 (RFC 8441) and HTTP/3
//! (RFC 9220): the same rules as any other request, the origin's own answer
//! when it refuses, frames both ways, and a Close frame when the edge hands
//! over to the next binary.

use super::*;
use tokio::io::{AsyncRead, AsyncWrite};

/// A WebSocket origin: remembers the head of each request, refuses paths
/// that start with /refuse with a 403 of its own, and otherwise echoes every
/// data frame (and answers a Close with one).
async fn ws_origin() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                seen.lock().unwrap().push(head.clone());
                if head.contains(" /refuse") {
                    let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 15\r\nConnection: close\r\n\r\nnot for you, ws").await;
                    return;
                }
                let mut answer = String::from("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: from-the-origin\r\n");
                if head.contains("sec-websocket-protocol: chat") {
                    answer.push_str("Sec-WebSocket-Protocol: chat\r\n");
                }
                if head.contains("sec-websocket-extensions: permessage-deflate") {
                    answer.push_str("Sec-WebSocket-Extensions: permessage-deflate\r\n");
                }
                answer.push_str("\r\n");
                if s.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
                while let Some((op, _, payload)) = read_frame(&mut s).await {
                    match op {
                        0x8 => {
                            let _ = s.write_all(&ws_frame(0x8, &payload, false)).await;
                            return;
                        }
                        0x9 | 0xA => {}
                        _ => {
                            if s.write_all(&ws_frame(op, &payload, false)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, heads)
}

fn ws_frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut b = vec![0x80 | opcode];
    let m = if masked { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => b.push(m | n as u8),
        n if n <= 0xFFFF => {
            b.push(m | 126);
            b.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            b.push(m | 127);
            b.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if masked {
        let key = [0x5a, 0x01, 0xc3, 0x7e];
        b.extend_from_slice(&key);
        b.extend(payload.iter().enumerate().map(|(i, x)| x ^ key[i % 4]));
    } else {
        b.extend_from_slice(payload);
    }
    b
}

/// One frame: (opcode, masked, unmasked payload).
async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> Option<(u8, bool, Vec<u8>)> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await.ok()?;
    let masked = head[1] & 0x80 != 0;
    let len = match head[1] & 0x7F {
        126 => {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.ok()?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            s.read_exact(&mut b).await.ok()?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let mut key = [0u8; 4];
    if masked {
        s.read_exact(&mut key).await.ok()?;
    }
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).await.ok()?;
    if masked {
        payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= key[i % 4]);
    }
    Some((head[0] & 0x0F, masked, payload))
}

/// Send text frames as a visitor and get each back from the echoing origin.
async fn echo<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, messages: &[&[u8]]) {
    for msg in messages {
        io.write_all(&ws_frame(0x1, msg, true)).await.unwrap();
        let (op, masked, payload) = tokio::time::timeout(Duration::from_secs(5), read_frame(io)).await.unwrap().expect("an echo");
        assert_eq!((op, masked, payload.as_slice()), (0x1, false, *msg));
    }
}

fn route(env: &Env, path: &str, port: u16) {
    env.store
        .save_item::<OriginRule>(&env.zone, None, json!({ "expression": format!("starts_with(http.request.uri.path, \"{path}\")"), "origin_port": port, "priority": 0 }), true)
        .unwrap();
}

async fn h2_sender(env: &Env) -> hyper::client::conn::http2::SendRequest<Body> {
    let tcp = TcpStream::connect(("127.0.0.1", env.tls_port)).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls(b"h2")));
    let stream = connector.connect(rustls::pki_types::ServerName::try_from("example.com").unwrap(), tcp).await.unwrap();
    let (sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    sender
}

fn h2_connect(path: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder().method(hyper::Method::CONNECT).uri(format!("https://example.com{path}")).header("sec-websocket-version", "13");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(full("")).unwrap();
    req.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
    req
}

#[tokio::test]
async fn http2_websockets_take_the_way_of_every_request() {
    let env = setup().await;
    let (port, heads) = ws_origin().await;
    route(&env, "/ws", port);
    route(&env, "/refuse", port);
    env.store
        .save_item::<FirewallRule>(&env.zone, None, json!({ "expression": "http.request.uri.path eq \"/ws/blocked\"", "action": "block" }), true)
        .unwrap();
    let mut sender = h2_sender(&env).await;

    // the subprotocol and the extensions reach the origin, which sees an HTTP/1.1 upgrade
    let req = h2_connect("/ws/chat", &[("sec-websocket-protocol", "chat, superchat"), ("sec-websocket-extensions", "permessage-deflate; client_max_window_bits")]);
    let mut resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["sec-websocket-protocol"], "chat");
    assert_eq!(resp.headers()["sec-websocket-extensions"], "permessage-deflate");
    assert!(!resp.headers().contains_key("sec-websocket-accept") && !resp.headers().contains_key("upgrade"));
    let head = heads.lock().unwrap().last().cloned().unwrap();
    assert!(head.starts_with("get /ws/chat http/1.1\r\n"), "{head}");
    for line in ["upgrade: websocket", "sec-websocket-version: 13", "sec-websocket-key: ", "sec-websocket-extensions: permessage-deflate; client_max_window_bits"] {
        assert!(head.contains(line), "{line} in {head}");
    }
    let mut io = TokioIo::new(hyper::upgrade::on(&mut resp).await.unwrap());
    echo(&mut io, &[b"over h2", &[b'x'; 70_000]]).await;
    io.write_all(&ws_frame(0x8, &1000u16.to_be_bytes(), true)).await.unwrap();
    let (op, _, payload) = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut io)).await.unwrap().unwrap();
    assert_eq!((op, payload), (0x8, 1000u16.to_be_bytes().to_vec()));

    // firewall rules hold for them as for anything else
    let before = heads.lock().unwrap().len();
    let resp = sender.send_request(h2_connect("/ws/blocked", &[])).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(heads.lock().unwrap().len(), before, "the origin never heard of it");

    // the origin's refusal is the visitor's answer
    let resp = sender.send_request(h2_connect("/refuse", &[])).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"not for you, ws");

    // and it shows in the stats as a request like the others
    let stats = env.edge.stats.summary(60).remove(&env.zone).unwrap_or_default();
    assert!(stats.threats >= 1);
}

#[tokio::test]
async fn http3_websockets() {
    use bytes::Buf;
    let env = setup().await;
    let (port, heads) = ws_origin().await;
    route(&env, "/ws", port);
    route(&env, "/refuse", port);

    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls(b"h3")).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let conn = endpoint.connect(([127, 0, 0, 1], env.tls_port).into(), "example.com").unwrap().await.unwrap();
    let (mut driver, mut sender) = ::h3::client::builder().enable_extended_connect(true).build::<_, _, Bytes>(h3_quinn::Connection::new(conn)).await.unwrap();
    tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let connect = |path: &str| {
        let mut req = Request::builder()
            .method(hyper::Method::CONNECT)
            .uri(format!("https://example.com{path}"))
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", "chat")
            .body(())
            .unwrap();
        req.extensions_mut().insert(::h3::ext::Protocol::WEB_SOCKET);
        req
    };

    let mut stream = sender.send_request(connect("/ws/three")).await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["sec-websocket-protocol"], "chat");
    assert!(heads.lock().unwrap().last().unwrap().starts_with("get /ws/three http/1.1\r\n"));
    for msg in [&b"over quic"[..], &[b'q'; 5000][..]] {
        stream.send_data(Bytes::from(ws_frame(0x1, msg, true))).await.unwrap();
        let mut got = Vec::new();
        let want = ws_frame(0x1, msg, false);
        while got.len() < want.len() {
            let mut chunk = tokio::time::timeout(Duration::from_secs(5), stream.recv_data()).await.unwrap().unwrap().expect("echo data");
            got.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(got, want);
    }
    // the visitor closes; the origin's Close comes back and the stream ends
    stream.send_data(Bytes::from(ws_frame(0x8, &1000u16.to_be_bytes(), true))).await.unwrap();
    let mut rest = Vec::new();
    while let Ok(Ok(Some(mut chunk))) = tokio::time::timeout(Duration::from_secs(15), stream.recv_data()).await {
        rest.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(rest, ws_frame(0x8, &1000u16.to_be_bytes(), false));

    // a refusal is passed on as it is
    let mut stream = sender.send_request(connect("/refuse")).await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_handover_closes_open_websockets_with_1012() {
    let env = setup().await;
    let (port, _) = ws_origin().await;
    route(&env, "/ws", port);
    let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
    s.write_all(b"GET /ws/h1 HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    echo(&mut s, &[b"over h1"]).await;

    let edge = env.edge.clone();
    let leaving = tokio::spawn(async move { edge.leave(true, Duration::from_secs(10)).await });
    let (op, masked, payload) = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut s)).await.unwrap().unwrap();
    assert_eq!((op, masked), (0x8, false));
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1012, "come back: the next binary is taking over");
    // the visitor answers and goes; the edge is then free to leave
    s.write_all(&ws_frame(0x8, &1012u16.to_be_bytes(), true)).await.unwrap();
    drop(s);
    tokio::time::timeout(Duration::from_secs(8), leaving).await.expect("leave does not wait out the grace").unwrap();
    env.edge.resume();
}
