//! Header values that are not ASCII (a site's own cookies may hold Chinese
//! text, as UTF-8 or in an older encoding) go to the origin and come back
//! byte for byte, whatever way the request takes.

use super::*;
use crate::workers::snippets::Snippet;

/// What the origin of these tests answers with: a cookie in UTF-8, one in
/// GBK, and a file name.
const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: city=\xe5\x8c\x97\xe4\xba\xac; Path=/\r\nSet-Cookie: old=\xb1\xb1\xbe\xa9\r\nContent-Disposition: attachment; filename=\"\xe6\x8a\xa5\xe5\x91\x8a.pdf\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
/// UTF-8, GBK and what an emoji cut in two leaves, among plain ones.
const SITE: &[u8] = b"name=\xe5\xbc\xa0\xe4\xb8\x89; sid=s1; old=\xd5\xc5\xc8\xfd; cut=\xf0\x9f";

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// An origin that keeps the head of each request as it came; the zone's
/// requests go to it.
async fn listening(env: &Env) -> Arc<std::sync::Mutex<Vec<Vec<u8>>>> {
    let heads: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Default::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    env.store.save_item::<OriginRule>(&env.zone, None, json!({ "expression": "", "origin_port": port, "priority": 1 }), true).unwrap();
    let seen = heads.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(b) = s.read_u8().await else { return };
                    head.push(b);
                }
                let upgrade = find(&head.to_ascii_lowercase(), b"upgrade: websocket");
                seen.lock().unwrap().push(head);
                let _ = s.write_all(if upgrade { b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n" } else { ANSWER }).await;
            });
        }
    });
    heads
}

/// The values of the `Cookie` fields in the one request the origin got since.
fn cookies_seen(heads: &Arc<std::sync::Mutex<Vec<Vec<u8>>>>) -> Vec<Vec<u8>> {
    let heads = std::mem::take(&mut *heads.lock().unwrap());
    assert_eq!(heads.len(), 1);
    let lines = heads[0].split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
    lines.filter(|l| l.len() > 7 && l[..7].eq_ignore_ascii_case(b"cookie:")).map(|l| l[7..].trim_ascii().to_vec()).collect()
}

/// Sends a request over HTTP/1.1 and gives the answer's bytes.
async fn asked(env: &Env, path: &str, extra: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", env.port)).await.unwrap();
    s.write_all(&[format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n").as_bytes(), extra, b"\r\n"].concat()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut answer)).await;
    answer
}

fn came_back(answer: &[u8]) {
    let text = String::from_utf8_lossy(answer);
    assert!(answer.starts_with(b"HTTP/1.1 200") && answer.ends_with(b"ok"), "{text}");
    for value in [&b"city=\xe5\x8c\x97\xe4\xba\xac; Path=/\r\n"[..], b"old=\xb1\xb1\xbe\xa9\r\n", b"filename=\"\xe6\x8a\xa5\xe5\x91\x8a.pdf\"\r\n"] {
        assert!(find(answer, value), "{text}");
    }
}

#[test]
fn every_value_comes_back_from_a_worker_as_it_was() {
    // each byte a header may hold, alone and among text, and the characters that stand for bytes
    let mut values: Vec<Vec<u8>> = (0x80..=0xffu8).map(|b| vec![b'a', b, b';']).collect();
    values.push(SITE.to_vec());
    values.push("\u{ef7f}\u{ef80}张\u{efff}\u{f000}".as_bytes().to_vec());
    values.push((0x20..=0xffu8).filter(|b| *b != 0x7f).collect());
    let mut headers = HeaderMap::new();
    for v in &values {
        headers.append("x-any", HeaderValue::from_bytes(v).unwrap());
    }
    let pairs = worker_pairs(&headers);
    assert!(pairs[128].1.starts_with("name=张三; sid=s1; old=\u{efd5}"), "{:?}", pairs[128].1);
    assert_eq!(header_map(&pairs), headers);
    // what a Worker writes itself is UTF-8, and none of it ends a field
    assert_eq!(worker_header("x-a", "北京é").unwrap().1.as_bytes(), "北京é".as_bytes());
    assert!(worker_header("x-a", "a\r\nx-b: 1").is_none() && worker_header("x-a", "\u{ef80}\n").is_none());
}

#[test]
fn a_private_answer_stays_private_whatever_stands_beside_it() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_bytes("private, note=\"张三\"".as_bytes()).unwrap());
    let judged = |h: &HeaderMap| cache::judge("/me.css", StatusCode::OK, h, &Default::default()).1;
    let mut plain = HeaderMap::new();
    plain.insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
    assert_eq!(judged(&headers), judged(&plain));
    assert_ne!(judged(&headers), judged(&HeaderMap::new()));
    // nor does a header for caches alone that is not ASCII stand in for it
    plain.insert("cdn-cache-control", HeaderValue::from_str("张").unwrap());
    assert_eq!(judged(&headers), judged(&plain));
}

#[tokio::test]
async fn cookies_reach_the_origin_byte_for_byte_and_so_does_its_answer_the_visitor() {
    let env = setup().await;
    let heads = listening(&env).await;
    came_back(&asked(&env, "/private/a", &[b"Cookie: ", SITE, b"\r\n"].concat()).await);
    assert_eq!(cookies_seen(&heads), [SITE]);

    // only the edge's own Access cookies are taken out, wherever they stand among the site's
    for ours in ["fucf_access=tok", "fucf_access_flow_ab=f", "fucf_access_again=1", "fucf_access = tok"] {
        for line in [[ours.as_bytes(), b"; ", SITE].concat(), [SITE, b"; ", ours.as_bytes()].concat(), [&SITE[..13], ours.as_bytes(), b"; ", &SITE[13..]].concat()] {
            asked(&env, "/private/b", &[b"Cookie: ", &line[..], b"\r\n"].concat()).await;
            assert_eq!(cookies_seen(&heads), [SITE], "{}", String::from_utf8_lossy(&line));
        }
    }
    asked(&env, "/private/c", b"Cookie: fucf_access=\xe5\xbc\xa0\r\n").await;
    assert!(cookies_seen(&heads).is_empty(), "nothing but the edge's: no Cookie field");

    // a WebSocket's handshake
    let handshake = [b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: fucf_access=tok; ", SITE, b"\r\n"].concat();
    let answer = asked(&env, "/private/ws", &handshake).await;
    assert!(answer.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&answer));
    assert_eq!(cookies_seen(&heads), [SITE]);
}

#[tokio::test]
async fn cookies_sent_in_several_fields_keep_their_bytes() {
    let env = setup().await;
    let heads = listening(&env).await;
    let tcp = TcpStream::connect(("127.0.0.1", env.tls_port)).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls(b"h2")));
    let stream = connector.connect(rustls::pki_types::ServerName::try_from("example.com").unwrap(), tcp).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let mut req = Request::builder().uri("https://example.com/private/a").body(full("")).unwrap();
    for piece in SITE.split(|b| *b == b';').chain([&b"fucf_access=tok"[..]]) {
        req.headers_mut().append(header::COOKIE, HeaderValue::from_bytes(piece.trim_ascii()).unwrap());
    }
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get_all(header::SET_COOKIE).iter().map(HeaderValue::as_bytes).collect::<Vec<_>>(), [&b"city=\xe5\x8c\x97\xe4\xba\xac; Path=/"[..], b"old=\xb1\xb1\xbe\xa9"]);
    assert_eq!(cookies_seen(&heads), [SITE]);
}

#[tokio::test]
async fn a_worker_reads_the_text_and_hands_the_bytes_on() {
    let env = setup().await;
    let heads = listening(&env).await;
    deploy(
        &env,
        "handson",
        "example.com/private/w*",
        r#"export default {
             async fetch(request) {
               const url = new URL(request.url);
               if (url.pathname.endsWith("/read")) return new Response(request.headers.get("cookie").split(";")[0]);
               return fetch(request);
             }
           }"#,
    );
    let sent = [b"Cookie: ", SITE, b"; fucf_access=tok\r\n"].concat();
    let answer = asked(&env, "/private/w/read", &sent).await;
    assert!(answer.ends_with("\r\n\r\nname=张三".as_bytes()), "{}", String::from_utf8_lossy(&answer));
    came_back(&asked(&env, "/private/w/on", &sent).await);
    assert_eq!(cookies_seen(&heads), [SITE]);

    // a snippet that changes other headers leaves the cookies as they are
    env.store
        .save_item::<Snippet>(&env.zone, None, json!({ "name": "adds", "expression": "http.request.uri.path eq \"/private/s\"", "script": "export default { request(r) { r.headers.set('x-a', '1'); }, response(r) { r.headers.set('x-b', '1'); } };" }), true)
        .unwrap();
    came_back(&asked(&env, "/private/s", &sent).await);
    assert_eq!(cookies_seen(&heads), [SITE]);

    // and one that adds a cookie on either side keeps those beside it
    env.store
        .save_item::<Snippet>(&env.zone, None, json!({ "name": "cookies", "expression": "http.request.uri.path eq \"/private/t\"", "script": "export default { request(r) { r.headers.set('cookie', r.headers.get('cookie') + '; city=北京😀'); }, response(r) { r.headers.append('set-cookie', 'b=2'); } };" }), true)
        .unwrap();
    let answer = asked(&env, "/private/t", &sent).await;
    came_back(&answer);
    assert!(find(&answer, b"b=2\r\n"));
    assert_eq!(cookies_seen(&heads), [[SITE, "; city=北京😀".as_bytes()].concat()]);
}
