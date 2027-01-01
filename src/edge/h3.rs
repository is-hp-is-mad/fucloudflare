//! HTTP/3 listener: QUIC (quinn) + h3, feeding the same request pipeline as
//! the TCP listeners.

use super::{respond, Body, BoxError, Edge};
use crate::store::Store;
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper::{Request, Response};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

type RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type SendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvStream = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

/// Request body fed from the QUIC receive stream.
struct ChannelBody(mpsc::Receiver<Result<Bytes, BoxError>>);

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0.poll_recv(cx).map(|item| item.map(|r| r.map(Frame::data)))
    }
}

/// The most a request's decoded header section may hold over HTTP/3.
const MAX_FIELD_SECTION: u64 = 64 << 10;
/// QUIC connections a listener holds at once (each keeps more state than a
/// TCP one: its streams, windows and congestion control).
const MAX_CONNECTIONS: usize = 4096;
/// A connection without a request under way is closed after this long: the
/// server's own PINGs would keep it for ever.
const IDLE: Duration = Duration::from_secs(180);
/// How long a request stream has to send its header section.
const HEADERS_WITHIN: std::time::Duration = std::time::Duration::from_secs(15);

/// Bind the QUIC endpoint (UDP) for HTTP/3.
pub fn endpoint(addr: SocketAddr, store: Arc<Store>) -> anyhow::Result<quinn::Endpoint> {
    let tls = super::tls::quic_server_config(store)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(200u32.into());
    transport.max_idle_timeout(Some(Duration::from_secs(60).try_into()?));
    // a quiet connection (a WebSocket with nothing to say, a long poll) is not
    // given up on: PINGs well inside the idle limit, also through NATs
    transport.keep_alive_interval(Some(Duration::from_secs(20)));
    // Visitors are often on long, lossy paths: BBR keeps its rate under random
    // loss where the default (loss-based) controller collapses, and larger
    // windows let a high-latency connection fill its bandwidth.
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    // (what a visitor may send ahead is what this node may have to hold for it:
    // uploads need far less room than downloads)
    transport.send_window(16 * 1024 * 1024);
    transport.receive_window((4u32 * 1024 * 1024).into());
    transport.stream_receive_window((1024u32 * 1024).into());
    config.transport_config(Arc::new(transport));
    // the socket may come from the process before (see crate::handoff);
    // every datagram is counted, and dropped from banned sources (crate::edge::ddos)
    let socket = crate::handoff::udp(addr)?;
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let socket = Arc::new(super::ddos::GuardedSocket(runtime.wrap_udp_socket(socket)?));
    Ok(quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(config), socket, runtime)?)
}

pub async fn serve(endpoint: quinn::Endpoint, edge: Arc<Edge>) {
    serve_with_proxy(endpoint, edge, false).await;
}

pub async fn serve_with_proxy(endpoint: quinn::Endpoint, edge: Arc<Edge>, is_proxy: bool) {
    let port = endpoint.local_addr().map(|a| a.port()).unwrap_or(443);
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let open = Arc::new(super::ddos::Open::default());
    while let Some(incoming) = endpoint.accept().await {
        // nor may one source hold most of the places
        let Ok(held) = super::ddos::hold(&open, incoming.remote_address().ip(), limit.available_permits() < MAX_CONNECTIONS / 2, 4) else {
            incoming.refuse();
            continue;
        };
        // past the limit a new connection is refused at once, not queued
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let edge = edge.clone();
        tokio::spawn(async move {
            let _places = (permit, held);
            let Ok(mut connecting) = incoming.accept() else { return };
            // (its ClientHello is in: the handshake goes on meanwhile)
            if let Some(name) = connecting.handshake_data().await.ok().and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok()).and_then(|d| d.server_name) {
                edge.expect_visitor(&name.to_ascii_lowercase(), connecting.remote_address().ip());
            }
            let Ok(conn) = connecting.await else { return };
            let peer = conn.remote_address();
            // its ClientHello, as read off its Initial packets (crate::edge::quic_hello)
            let hello = Arc::new(super::quic_hello::take(peer));
            // rustls keeps a client's certificates only once the verifier (`--mtls-ca`) took them
            let client_cert_verified = conn
                .peer_identity()
                .and_then(|identity| identity.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok())
                .is_some_and(|chain| !chain.is_empty());
            let server_name: Arc<str> = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|d| d.server_name)
                .map(|n| n.to_ascii_lowercase())
                .unwrap_or_default()
                .into();
            edge.measured(peer.ip(), conn.rtt());
            let Ok(mut h3) = h3::server::builder()
                .enable_extended_connect(true)
                // a request's header section, decoded, is bounded as HTTP/1's
                // and HTTP/2's are (tens of thousands of fields made a task panic)
                .max_field_section_size(MAX_FIELD_SECTION)
                .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                .await
            else {
                return;
            };
            // (each request under way holds a clone)
            let under_way = Arc::new(());
            loop {
                let resolver = {
                    let mut next = std::pin::pin!(h3.accept());
                    loop {
                        tokio::select! {
                            next = &mut next => break next,
                            _ = tokio::time::sleep(IDLE) => if Arc::strong_count(&under_way) == 1 { return },
                        }
                    }
                };
                let Ok(Some(resolver)) = resolver else { break };
                let (edge, hello, server_name) = (edge.clone(), hello.clone(), server_name.clone());
                let counted = under_way.clone();
                tokio::spawn(async move {
                    let _counted = counted;
                    // the header section has to arrive whole and soon: a stream
                    // that never finishes it holds nothing for long
                    if let Ok(Ok((req, stream))) = tokio::time::timeout(HEADERS_WITHIN, resolver.resolve_request()).await {
                        let _ = serve_request(edge, peer, port, is_proxy, client_cert_verified, &hello, &server_name, req, stream).await;
                    }
                });
            }
        });
    }
}

async fn serve_request(
    edge: Arc<Edge>,
    peer: SocketAddr,
    port: u16,
    is_proxy: bool,
    client_cert_verified: bool,
    hello: &super::quic_hello::Seen,
    server_name: &str,
    mut req: Request<()>,
    stream: RequestStream,
) -> Result<(), BoxError> {
    // QUIC is always TLS 1.3, and has no handshake without a server name to speak of
    let (kex, ja4) = (hello.kex.clone(), hello.ja4.clone());
    req.extensions_mut().insert(super::TlsInfo { version: "TLSv1.3", sni: true, kex, ja4, client_cert_verified, server_name: server_name.to_string() });
    // a WebSocket (RFC 9220): what the visitor sends goes through a pipe whose
    // other end takes the way of any upgrade (see crate::edge::websocket)
    let websocket = req.method() == hyper::Method::CONNECT
        && req.extensions().get::<h3::ext::Protocol>().is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"));
    let mut pipe = None;
    if websocket {
        let (edge_end, stream_end) = tokio::io::duplex(64 * 1024);
        req.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
        req.extensions_mut().insert(super::websocket::H3Side(Arc::new(std::sync::Mutex::new(Some(edge_end)))));
        pipe = Some(stream_end);
    }
    let (mut send, mut recv) = stream.split();
    if let Some(pipe) = pipe {
        let mut req = req.map(|_| super::full(Bytes::new()));
        req.extensions_mut().insert(super::proxy::ListenerInfo { port, is_proxy, is_front: false });
        let resp = respond(edge, peer, true, req).await;
        if resp.status() == hyper::StatusCode::OK {
            let (parts, _) = resp.into_parts();
            send.send_response(Response::from_parts(parts, ())).await?;
            return pump_websocket(send, recv, pipe).await;
        }
        return send_answer(send, resp).await;
    }
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        loop {
            let item = match recv.recv_data().await {
                Ok(Some(mut buf)) => Ok(buf.copy_to_bytes(buf.remaining())),
                Ok(None) => break,
                Err(e) => Err(BoxError::from(e.to_string())),
            };
            let failed = item.is_err();
            if tx.send(item).await.is_err() || failed {
                break;
            }
        }
    });
    let body: Body = ChannelBody(rx).boxed();
    let mut req = req.map(|_| body);
    req.extensions_mut().insert(super::proxy::ListenerInfo { port, is_proxy, is_front: false });
    let resp = respond(edge, peer, true, req).await;
    send_answer(send, resp).await
}

async fn send_answer(mut send: SendStream, resp: Response<Body>) -> Result<(), BoxError> {
    let (parts, mut body) = resp.into_parts();
    send.send_response(Response::from_parts(parts, ())).await?;
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(data) => send.send_data(data).await?,
            Err(other) => {
                if let Ok(trailers) = other.into_trailers() {
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    send.finish().await?;
    Ok(())
}

/// Between a WebSocket's HTTP/3 stream and the pipe the relay has the other
/// end of: until the relay is done (the visitor may have finished sending first).
async fn pump_websocket(mut send: SendStream, mut recv: RecvStream, pipe: tokio::io::DuplexStream) -> Result<(), BoxError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut from_relay, mut to_relay) = tokio::io::split(pipe);
    let up = async move {
        while let Ok(Some(mut buf)) = recv.recv_data().await {
            let chunk = buf.copy_to_bytes(buf.remaining());
            if to_relay.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = to_relay.shutdown().await;
        // the visitor finished: the rest of the answer still comes
        std::future::pending::<()>().await;
    };
    let down = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match from_relay.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send.send_data(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = send.finish().await;
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
    Ok(())
}
