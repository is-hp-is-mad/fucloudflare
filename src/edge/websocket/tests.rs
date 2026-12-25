use super::*;
use tokio::io::{duplex, DuplexStream};

/// A frame as a peer writes it: FIN, `opcode`, masked when `masked`, with
/// any payload length.
fn raw_frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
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
        let key = [0x11, 0x22, 0x33, 0x44];
        b.extend_from_slice(&key);
        b.extend(payload.iter().enumerate().map(|(i, x)| x ^ key[i % 4]));
    } else {
        b.extend_from_slice(payload);
    }
    b
}

/// Read one frame: (opcode, was it masked, unmasked payload).
async fn read_frame(s: &mut DuplexStream) -> Option<(u8, bool, Vec<u8>)> {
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

async fn read_frame_soon(s: &mut DuplexStream) -> Option<(u8, bool, Vec<u8>)> {
    tokio::time::timeout(Duration::from_secs(5), read_frame(s)).await.expect("a frame in time")
}

fn close_code(payload: &[u8]) -> u16 {
    u16::from_be_bytes([payload[0], payload[1]])
}

/// Everything a parser makes of `input` fed in pieces of `step` bytes.
fn parse(input: &[u8], step: usize) -> (Vec<Piece>, Parser) {
    let mut p = Parser::default();
    let mut out = Vec::new();
    for chunk in input.chunks(step) {
        p.feed(chunk, &mut out);
    }
    (out, p)
}

/// The data bytes and the control frames among the pieces, and the boundaries counted.
fn summary(pieces: &[Piece]) -> (Vec<u8>, Vec<(u8, Vec<u8>)>, usize) {
    let (mut data, mut controls, mut bounds) = (Vec::new(), Vec::new(), 0);
    for p in pieces {
        match p {
            Piece::Data(b) => data.extend_from_slice(b),
            Piece::Control { frame, opcode, payload } => {
                data.extend_from_slice(frame);
                controls.push((*opcode, payload.clone()));
            }
            Piece::Boundary => bounds += 1,
        }
    }
    (data, controls, bounds)
}

#[test]
fn parser_follows_frames_however_they_are_cut() {
    let mut stream = raw_frame(0x1, b"hello", true);
    stream.extend(raw_frame(0x9, b"are you there", true));
    stream.extend(raw_frame(0x2, &vec![7u8; 300], false)); // 16-bit length
    stream.extend(raw_frame(0x2, &vec![9u8; 70_000], false)); // 64-bit length
    stream.extend(raw_frame(0xA, b"", false));
    stream.extend(raw_frame(0x8, &close_payload(1000, "bye"), true));
    for step in [1, 2, 3, 7, 64, 1500, stream.len()] {
        let (pieces, p) = parse(&stream, step);
        let (data, controls, bounds) = summary(&pieces);
        assert_eq!(data, stream, "every byte passes on unchanged (step {step})");
        assert_eq!(bounds, 6, "step {step}");
        assert!(p.at_boundary() && !p.opaque);
        assert_eq!(
            controls,
            vec![(0x9, b"are you there".to_vec()), (0xA, vec![]), (0x8, close_payload(1000, "bye"))],
            "control frames come whole and unmasked (step {step})"
        );
    }
    // half a frame: not at a boundary
    let (_, p) = parse(&stream[..stream.len() - 2], 5);
    assert!(!p.at_boundary());
}

#[test]
fn parser_passes_on_what_is_not_websocket() {
    // a reserved opcode, a fragmented or oversized control frame, a 64-bit length with the top bit
    let oversized_ping = {
        let mut f = vec![0x89, 126, 0, 200];
        f.extend(vec![0u8; 200]);
        f
    };
    let top_bit = {
        let mut f = vec![0x82, 127];
        f.extend(u64::MAX.to_be_bytes());
        f.extend(b"x");
        f
    };
    for bad in [b"\x83\x01xyz and more".to_vec(), b"\x09\x00".to_vec(), oversized_ping, top_bit] {
        let mut stream = raw_frame(0x1, b"ok", false);
        stream.extend(&bad);
        for step in [1, 4, stream.len()] {
            let (pieces, p) = parse(&stream, step);
            assert!(p.opaque);
            assert!(!p.at_boundary());
            assert_eq!(summary(&pieces).0, stream, "all of it passes on (step {step})");
        }
    }
    // and plain text from the start
    let (pieces, p) = parse(b"GET / HTTP/1.1\r\n\r\nwhatever", 3);
    assert!(p.opaque);
    assert_eq!(summary(&pieces).0, b"GET / HTTP/1.1\r\n\r\nwhatever");
}

#[test]
fn our_frames_are_masked_toward_the_origin_only() {
    let f = frame(OP_PING, b"token", true);
    assert_eq!((f[0], f[1] & 0x80, f.len()), (0x89, 0x80, 2 + 4 + 5));
    let (pieces, _) = parse(&f, 1);
    assert!(matches!(&pieces[0], Piece::Control { opcode: 0x9, payload, .. } if payload == b"token"));
    let f = frame(OP_CLOSE, &close_payload(SERVICE_RESTART, "edge restarting"), false);
    assert_eq!(&f[..4], &[0x88, 17, 0x03, 0xF4]);
    assert_eq!(&f[4..], b"edge restarting");
    // a long reason is cut so that the frame stays a control frame
    let long = "x".repeat(400);
    assert_eq!(frame(OP_CLOSE, &close_payload(1000, &long), false).len(), 2 + 125);
}

#[test]
fn extended_connect_becomes_an_http11_upgrade() {
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/chat?room=1")
        .header("sec-websocket-protocol", "chat")
        .header("sec-websocket-extensions", "permessage-deflate")
        .header("sec-websocket-version", "13")
        .body(())
        .unwrap();
    req.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(is_extended_connect(&req));
    assert!(from_extended_connect(&mut req));
    assert_eq!(req.method(), Method::GET);
    let h = req.headers();
    assert_eq!((&h["connection"], &h["upgrade"], &h["sec-websocket-version"]), (&"Upgrade".parse::<HeaderValue>().unwrap(), &"websocket".parse::<HeaderValue>().unwrap(), &"13".parse::<HeaderValue>().unwrap()));
    assert_eq!(h["sec-websocket-protocol"], "chat");
    assert_eq!(h["sec-websocket-extensions"], "permessage-deflate");
    use base64::Engine;
    let key = base64::engine::general_purpose::STANDARD.decode(h["sec-websocket-key"].as_bytes()).unwrap();
    assert_eq!(key.len(), 16);
    assert!(is_upgrade(&req) && is_websocket(req.headers()));
    assert!(!from_extended_connect(&mut req), "only once");

    // a plain CONNECT, or one for another protocol, stays as it is
    let mut plain = Request::builder().method(Method::CONNECT).uri("example.com:443").body(()).unwrap();
    assert!(!from_extended_connect(&mut plain));
    plain.extensions_mut().insert(hyper::ext::Protocol::from_static("connect-udp"));
    assert!(!from_extended_connect(&mut plain));
    assert_eq!(plain.method(), Method::CONNECT);
    assert!(!is_upgrade(&plain));
}

#[test]
fn the_origins_answer_is_turned_back() {
    let answer = |status: u16| {
        let mut r = Response::new(super::super::full(Bytes::new()));
        *r.status_mut() = StatusCode::from_u16(status).unwrap();
        let h = r.headers_mut();
        h.insert("connection", HeaderValue::from_static("Upgrade"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert("sec-websocket-accept", HeaderValue::from_static("from-the-origin"));
        h.insert("sec-websocket-protocol", HeaderValue::from_static("chat"));
        h.insert("sec-websocket-extensions", HeaderValue::from_static("permessage-deflate"));
        r
    };
    let ok = finish(answer(101));
    assert_eq!(ok.status(), 200);
    for gone in ["connection", "upgrade", "sec-websocket-accept"] {
        assert!(!ok.headers().contains_key(gone), "{gone}");
    }
    assert_eq!(ok.headers()["sec-websocket-protocol"], "chat");
    assert_eq!(ok.headers()["sec-websocket-extensions"], "permessage-deflate");
    assert_eq!(finish(answer(200)).status(), 502, "a 200 without switching is no WebSocket");
    assert_eq!(finish(answer(204)).status(), 502);
    let refused = finish(answer(403));
    assert_eq!(refused.status(), 403, "a refusal passes as it is");
    assert!(refused.headers().contains_key("sec-websocket-protocol"));
    assert_eq!(finish(answer(426)).status(), 426);
}

/// A relay between two pipes; returns the visitor's and the origin's ends.
fn start(opts: Opts) -> (DuplexStream, DuplexStream, tokio::task::JoinHandle<End>) {
    let (client, client_edge) = duplex(256 * 1024);
    let (origin, origin_edge) = duplex(256 * 1024);
    let task = tokio::spawn(relay(client_edge, origin_edge, opts));
    (client, origin, task)
}

fn keepalive(ms: u64) -> Opts {
    Opts { keepalive: Some(Duration::from_millis(ms)), ..Default::default() }
}

#[tokio::test]
async fn relay_passes_frames_on_unchanged() {
    let (mut client, mut origin, task) = start(Opts::default());
    let mut up = raw_frame(0x1, b"hi there", true);
    up.extend(raw_frame(0x2, &vec![5u8; 100_000], true));
    up.extend(raw_frame(0x9, b"app ping", true));
    client.write_all(&up).await.unwrap();
    let mut got = vec![0u8; up.len()];
    origin.read_exact(&mut got).await.unwrap();
    assert_eq!(got, up);
    let down = raw_frame(0xA, b"app ping", false);
    origin.write_all(&down).await.unwrap();
    assert_eq!(read_frame_soon(&mut client).await.unwrap(), (0xA, false, b"app ping".to_vec()), "the application's own Pongs pass");

    // a Close from the visitor goes on; the origin's answer comes back; then it ends
    client.write_all(&raw_frame(0x8, &close_payload(1000, "done"), true)).await.unwrap();
    let (op, masked, p) = read_frame_soon(&mut origin).await.unwrap();
    assert_eq!((op, masked, close_code(&p)), (0x8, true, 1000));
    origin.write_all(&raw_frame(0x8, &close_payload(1000, ""), false)).await.unwrap();
    assert_eq!(read_frame_soon(&mut client).await.unwrap().0, 0x8);
    drop(client);
    drop(origin);
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap(), End::ClosedByVisitor);
}

#[tokio::test]
async fn quiet_sides_get_pings_and_the_answers_stay_with_the_edge() {
    let (mut client, mut origin, _task) = start(keepalive(100));
    let (op, masked, token) = read_frame_soon(&mut client).await.unwrap();
    assert_eq!((op, masked), (0x9, false), "a Ping to the visitor, as a server sends it");
    assert!(token.starts_with(b"fucf "));
    let (op, masked, token2) = read_frame_soon(&mut origin).await.unwrap();
    assert_eq!((op, masked), (0x9, true), "a Ping to the origin, masked as a client's");
    assert_eq!(token, token2);

    // the visitor answers: the origin never sees our Pong, only what follows
    let mut answer = raw_frame(0xA, &token, true);
    answer.extend(raw_frame(0x1, b"after", true));
    client.write_all(&answer).await.unwrap();
    loop {
        let (op, _, p) = read_frame_soon(&mut origin).await.unwrap();
        if op == 0x9 {
            continue; // another keepalive
        }
        assert_eq!((op, p), (0x1, b"after".to_vec()));
        break;
    }
}

#[tokio::test]
async fn pings_wait_for_the_end_of_a_frame() {
    let (mut client, mut origin, _task) = start(keepalive(60));
    // half a frame from the origin, then quiet past the keepalive
    let f = raw_frame(0x2, &vec![1u8; 1000], false);
    origin.write_all(&f[..500]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    origin.write_all(&f[500..]).await.unwrap();
    // the visitor sees the whole frame first, then any Ping
    let mut got = vec![0u8; f.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, f);
}

#[tokio::test]
async fn a_side_that_answered_and_went_silent_is_closed() {
    let (mut client, mut origin, task) = start(keepalive(80));
    let (_, _, token) = read_frame_soon(&mut client).await.unwrap();
    client.write_all(&raw_frame(0xA, &token, true)).await.unwrap();
    // the origin keeps talking; the visitor says nothing more
    let talk = tokio::spawn(async move {
        loop {
            if origin.write_all(&raw_frame(0x1, b"tick", false)).await.is_err() {
                return origin;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            // drain Pings and the Close
            let mut buf = [0u8; 4096];
            if let Ok(Ok(0)) = tokio::time::timeout(Duration::from_millis(1), origin.read(&mut buf)).await {
                return origin;
            }
        }
    });
    let mut closed = None;
    while let Some((op, _, p)) = read_frame_soon(&mut client).await {
        if op == 0x8 {
            closed = Some(close_code(&p));
            break;
        }
    }
    assert_eq!(closed, Some(GOING_AWAY));
    drop(client);
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap(), End::VisitorSilent);
    talk.abort();
}

#[tokio::test]
async fn a_side_that_goes_away_leaves_a_close_frame() {
    // the origin's connection breaks: the visitor hears 1014
    let (mut client, origin, task) = start(Opts::default());
    drop(origin);
    let (op, masked, p) = read_frame_soon(&mut client).await.unwrap();
    assert_eq!((op, masked, close_code(&p)), (0x8, false, BAD_GATEWAY));
    drop(client);
    assert_eq!(tokio::time::timeout(Duration::from_secs(15), task).await.unwrap().unwrap(), End::OriginGone);

    // the visitor's breaks: the origin hears a masked 1001
    let (client, mut origin, task) = start(Opts::default());
    drop(client);
    let (op, masked, p) = read_frame_soon(&mut origin).await.unwrap();
    assert_eq!((op, masked, close_code(&p)), (0x8, true, GOING_AWAY));
    drop(origin);
    assert_eq!(tokio::time::timeout(Duration::from_secs(15), task).await.unwrap().unwrap(), End::VisitorGone);

    // not WebSocket frames: no Close is made up
    let (mut client, mut origin, _task) = start(Opts::default());
    origin.write_all(b"not a frame at all").await.unwrap();
    let mut got = vec![0u8; 18];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, b"not a frame at all");
    drop(origin);
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), client.read_to_end(&mut rest)).await.unwrap().unwrap();
    assert!(rest.is_empty());
}

#[tokio::test]
async fn a_stop_closes_both_sides_and_counts_down() {
    let (stop_tx, stop_rx) = watch::channel(None);
    let live = Arc::new(AtomicUsize::new(0));
    let (mut client, mut origin, task) = start(Opts { stop: Some(stop_rx.clone()), live: Some(live.clone()), ..Default::default() });
    client.write_all(&raw_frame(0x1, b"x", true)).await.unwrap();
    read_frame_soon(&mut origin).await.unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 1);
    stop_tx.send(Some(SERVICE_RESTART)).unwrap();
    let (op, _, p) = read_frame_soon(&mut client).await.unwrap();
    assert_eq!((op, close_code(&p)), (0x8, SERVICE_RESTART));
    assert_eq!(&p[2..], b"edge restarting");
    let (op, masked, p) = read_frame_soon(&mut origin).await.unwrap();
    assert_eq!((op, masked, close_code(&p)), (0x8, true, GOING_AWAY));
    // the peers do not answer: the edge stops waiting
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap(), End::EdgeRestart);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    drop((client, origin));

    // one that begins while stopping is closed at once
    let (mut client, _origin, task) = start(Opts { stop: Some(stop_rx), live: Some(live.clone()), ..Default::default() });
    let (op, _, p) = read_frame_soon(&mut client).await.unwrap();
    assert_eq!((op, close_code(&p)), (0x8, SERVICE_RESTART));
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap(), End::EdgeRestart);
    assert_eq!(live.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn idle_connections_end() {
    let (mut client, mut origin, task) = start(Opts { idle: Duration::from_millis(150), ..Default::default() });
    let (op, _, p) = read_frame_soon(&mut client).await.unwrap();
    assert_eq!((op, close_code(&p)), (0x8, GOING_AWAY));
    assert_eq!(read_frame_soon(&mut origin).await.unwrap().0, 0x8);
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap(), End::Idle);
}

/// The origin ends it, and the visitor's browser answers with a Close of its own: that is no wish of the visitor's.
#[tokio::test]
async fn who_closed_first_is_what_counts() {
    let (mut client, mut origin, task) = start(Opts::default());
    origin.write_all(&raw_frame(0x8, &close_payload(1011, "target closed"), false)).await.unwrap();
    assert_eq!(read_frame_soon(&mut client).await.unwrap().0, 0x8);
    client.write_all(&raw_frame(0x8, &close_payload(1011, ""), true)).await.unwrap();
    drop((client, origin));
    assert_eq!(tokio::time::timeout(Duration::from_secs(15), task).await.unwrap().unwrap(), End::ClosedByOrigin);
}

/// The full node behind an accelerate node takes that one for the visitor: a break here reaches it as a break.
#[tokio::test]
async fn a_node_behind_gets_no_close_of_ours() {
    let end_seen = async |mut origin: DuplexStream| {
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), origin.read_to_end(&mut rest)).await.unwrap().unwrap();
        rest
    };
    let (client, origin, _task) = start(Opts { node_behind: true, ..Default::default() });
    drop(client);
    assert!(end_seen(origin).await.is_empty(), "the visitor's connection broke");
    let (stop_tx, stop_rx) = watch::channel(None);
    let (mut client, origin, task) = start(Opts { node_behind: true, stop: Some(stop_rx), ..Default::default() });
    stop_tx.send(Some(SERVICE_RESTART)).unwrap();
    assert_eq!(close_code(&read_frame_soon(&mut client).await.unwrap().2), SERVICE_RESTART);
    // (a browser answers it)
    client.write_all(&raw_frame(0x8, &close_payload(SERVICE_RESTART, ""), true)).await.unwrap();
    assert!(end_seen(origin).await.is_empty(), "this node restarts");
    task.await.unwrap();
    // the visitor's own Close goes on
    let (mut client, mut origin, _task) = start(Opts { node_behind: true, ..Default::default() });
    client.write_all(&raw_frame(0x8, &close_payload(1000, ""), true)).await.unwrap();
    assert_eq!(read_frame_soon(&mut origin).await.unwrap().0, 0x8);
}
