//! WebSockets at the edge, whatever HTTP version the visitor speaks.
//!
//! An HTTP/1.1 visitor asks with `Upgrade: websocket`; an HTTP/2 (RFC 8441)
//! or HTTP/3 (RFC 9220) one with an extended `CONNECT` whose `:protocol` is
//! `websocket`. [`from_extended_connect`] turns the latter into the former
//! before anything else looks at the request, so that every WebSocket takes
//! the same way as any other request: firewall rules, WAF, rate limits,
//! Access, origin rules, tunnels, NODE records. [`finish`] turns the
//! origin's `101` back into the `200` such a visitor expects.
//!
//! The two connections are then joined by [`relay`], which passes the bytes
//! on unchanged but follows the frames (RFC 6455 section 5) so that it can
//! put frames of its own between them:
//!
//! - a Ping to a side that has been quiet for a while (answered by a Pong it
//!   keeps to itself): middleboxes see traffic, and a side that answered
//!   before and stops answering is known to be gone;
//! - a Close frame to the side still there when the other goes away without
//!   one, and to both when this process hands over to the next binary or
//!   stops (1012 "service restart" to the visitor, who can come back at
//!   once), instead of a connection that just breaks.
//!
//! What does not parse as WebSocket frames (another protocol under the same
//! name) is passed on as it comes, with only the idle limit.

use bytes::{BufMut, Bytes, BytesMut};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// How long a side may be quiet before it gets a Ping.
pub const KEEPALIVE: Duration = Duration::from_secs(30);
/// Both sides quiet this long (or a side that never answered a Ping): the connection ends.
pub const IDLE: Duration = Duration::from_secs(300);
/// A side that answers Pings is gone after this many keepalive periods without a word.
const MISSED: u32 = 3;
/// Once one side has ended, how long the other has to finish.
const HALF_CLOSED: Duration = Duration::from_secs(10);
/// After the Close frames of a handover or a stop, how long the peers have to answer.
const CLOSING: Duration = Duration::from_secs(2);

/// Close codes (RFC 6455 section 7.4, IANA registry).
pub const GOING_AWAY: u16 = 1001;
pub const SERVICE_RESTART: u16 = 1012;
pub const BAD_GATEWAY: u16 = 1014;

const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// On a request that came as an extended CONNECT (HTTP/2 or HTTP/3): it now
/// reads as an HTTP/1.1 upgrade, and its answer has to be turned back.
#[derive(Clone)]
pub struct ExtendedConnect {
    /// The visitor's side of an HTTP/3 stream (see `crate::edge::h3`); HTTP/2
    /// has hyper's own upgrade instead.
    pub h3: Option<H3Side>,
}

/// The edge's end of a pipe whose other end the HTTP/3 stream feeds.
#[derive(Clone)]
pub struct H3Side(pub Arc<Mutex<Option<tokio::io::DuplexStream>>>);

/// The visitor's side of an upgrade, once the answer is on its way.
pub enum ClientSide {
    Hyper(hyper::upgrade::OnUpgrade),
    Pipe(tokio::io::DuplexStream),
    /// Another one, broken off once the future is done (a session behind
    /// it that no longer counts, see super::access::hold).
    Until(Box<ClientSide>, Cut),
}

/// Done when a connection is to break off.
pub type Cut = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// A connection that ends when its [`Cut`] is done.
struct CutOff {
    io: Box<dyn Io>,
    /// `None`: it is over.
    cut: Option<Cut>,
    /// Who reads: told of the cut, also when somebody else noticed it.
    reader: Option<std::task::Waker>,
}

impl CutOff {
    fn over(&mut self) -> bool {
        let waker = self.reader.as_ref().unwrap_or(std::task::Waker::noop());
        let over = self.cut.as_mut().is_none_or(|c| c.as_mut().poll(&mut std::task::Context::from_waker(waker)).is_ready());
        if over {
            self.cut = None;
        }
        over
    }
}

fn cut_off() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "no longer let in")
}

impl AsyncRead for CutOff {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        self.reader = Some(cx.waker().clone());
        if self.over() {
            return std::task::Poll::Ready(Err(cut_off()));
        }
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for CutOff {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        // (asked here too: whoever reads may be waiting for an origin that takes nothing)
        if self.over() {
            if let Some(w) = self.reader.take() {
                w.wake();
            }
            return std::task::Poll::Ready(Err(cut_off()));
        }
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl ClientSide {
    /// The visitor's connection, once the `101` (or `200`) has gone out.
    pub async fn ready(self) -> Option<Box<dyn Io>> {
        match self {
            ClientSide::Hyper(on) => on.await.ok().map(|u| Box::new(hyper_util::rt::TokioIo::new(u)) as Box<dyn Io>),
            ClientSide::Pipe(p) => Some(Box::new(p)),
            ClientSide::Until(side, cut) => {
                let io = Box::pin(side.ready()).await?;
                Some(Box::new(CutOff { io, cut: Some(cut), reader: None }))
            }
        }
    }
}

/// Is this an extended CONNECT for a WebSocket (RFC 8441 / RFC 9220)?
pub fn is_extended_connect<B>(req: &Request<B>) -> bool {
    req.method() == Method::CONNECT
        && req.extensions().get::<hyper::ext::Protocol>().is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"))
}

/// Turn an extended CONNECT into the HTTP/1.1 upgrade it stands for (a GET
/// with the upgrade headers and a key of its own). Returns whether it was one.
pub fn from_extended_connect<B>(req: &mut Request<B>) -> bool {
    if !is_extended_connect(req) {
        return false;
    }
    *req.method_mut() = Method::GET;
    let h = req.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    // (what follows are the WebSocket's frames, no body of the length it may state)
    h.remove(header::CONTENT_LENGTH);
    h.entry("sec-websocket-version").or_insert(HeaderValue::from_static("13"));
    // the key proves nothing between us and the origin: any fresh one does
    h.remove("sec-websocket-key");
    if let Ok(v) = HeaderValue::from_str(&new_key()) {
        h.insert("sec-websocket-key", v);
    }
    let h3 = req.extensions().get::<H3Side>().cloned();
    req.extensions_mut().insert(ExtendedConnect { h3 });
    true
}

/// The visitor of this upgrade is a Worker, which holds the other end of `side`.
pub(super) fn joined_by<B>(req: &mut Request<B>, side: ClientSide) -> Result<(), String> {
    let ClientSide::Pipe(pipe) = side else { return Err("the WebSocket cannot be passed on".into()) };
    req.extensions_mut().insert(ExtendedConnect { h3: Some(H3Side(Arc::new(std::sync::Mutex::new(Some(pipe))))) });
    Ok(())
}

/// Is this request (HTTP/1.1, or an extended CONNECT made into one) a
/// WebSocket upgrade? Only WebSocket is switched to: any other `Upgrade`
/// (`h2c` above all) would have the origin speak a protocol of its choosing
/// on a connection the edge only copies (see `super::wants_websocket`). And
/// only a handshake counts (RFC 6455, 4.1: a `GET`, `Connection: Upgrade`,
/// no body; the key is the origin's to ask for): what merely names the protocol is an ordinary
/// request, whose body is looked at as any other's.
pub fn is_upgrade<B>(req: &Request<B>) -> bool {
    if req.extensions().get::<ExtendedConnect>().is_some() {
        return true;
    }
    let h = req.headers();
    let asks = || h.get_all(header::CONNECTION).iter().any(|v| v.as_bytes().split(|b| *b == b',').any(|t| t.trim_ascii().eq_ignore_ascii_case(b"upgrade")));
    let no_body = || !h.contains_key(header::TRANSFER_ENCODING) && h.get(header::CONTENT_LENGTH).is_none_or(|v| v.as_bytes().trim_ascii() == b"0");
    req.version() == hyper::Version::HTTP_11 && req.method() == hyper::Method::GET && super::wants_websocket(h) && asks() && no_body()
}

/// Is it a WebSocket upgrade (and not another protocol)?
pub fn is_websocket(headers: &HeaderMap) -> bool {
    headers.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// The visitor's side of the upgrade, taken from the request.
pub fn client_side<B>(req: &mut Request<B>) -> Option<ClientSide> {
    if !is_upgrade(req) {
        return None;
    }
    if let Some(H3Side(slot)) = req.extensions().get::<ExtendedConnect>().and_then(|x| x.h3.clone()) {
        return slot.lock().unwrap().take().map(ClientSide::Pipe);
    }
    Some(ClientSide::Hyper(hyper::upgrade::on(req)))
}

/// The answer to an extended CONNECT: the origin's `101` becomes `200`
/// without the HTTP/1.1 upgrade headers (the subprotocol and extensions the
/// origin chose stay); an answer that says "fine" without switching would
/// leave the visitor writing into nothing, so it becomes a 502.
pub fn finish(resp: Response<super::Body>) -> Response<super::Body> {
    let status = resp.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let (mut parts, body) = resp.into_parts();
        parts.status = StatusCode::OK;
        for name in [header::CONNECTION, header::UPGRADE, header::CONTENT_LENGTH, header::TRANSFER_ENCODING] {
            parts.headers.remove(name);
        }
        parts.headers.remove("sec-websocket-accept");
        parts.headers.remove("keep-alive");
        return Response::from_parts(parts, body);
    }
    if status.is_success() {
        let mut out = Response::new(super::full(Bytes::from_static(b"the origin did not accept the WebSocket\n")));
        *out.status_mut() = StatusCode::BAD_GATEWAY;
        out.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        return out;
    }
    resp
}

/// TCP keepalive on a connection that may stay open and quiet for long (a
/// WebSocket, a long poll): the kernel probes it after a minute without
/// traffic, so that a peer that vanished is noticed and NATs on the way keep
/// their mapping. Best effort.
pub fn tcp_keepalive(stream: &tokio::net::TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| {
            // SAFETY: setsockopt on a socket this process owns, with an int option value.
            unsafe { libc::setsockopt(fd, level, name, &value as *const libc::c_int as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t) == 0 }
        };
        if set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1) {
            set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

pub(super) fn new_key() -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::new_v4().as_bytes())
}

/// What decides the life of a relay.
pub struct Opts {
    /// Ping quiet sides this often (the visitor-facing end of a WebSocket; the
    /// nodes in between leave it to that one).
    pub keepalive: Option<Duration>,
    /// Both sides quiet this long: the end.
    pub idle: Duration,
    /// Becomes `Some(code)` when this process stops or hands over: Close
    /// frames go out (`code` to the visitor, 1001 to the origin).
    pub stop: Option<watch::Receiver<Option<u16>>>,
    /// Counts the relay as open while it lives.
    pub live: Option<Arc<AtomicUsize>>,
    /// Books what goes to the visitor against the node's traffic allowance
    /// (crate::limits), as a response body's bytes are.
    pub meter: Option<Arc<crate::limits::Limits>>,
    /// What is called the origin here is a node that takes this one for the
    /// visitor: it is to see a break as one, not a Close made up here.
    pub node_behind: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { keepalive: None, idle: IDLE, stop: None, live: None, meter: None, node_behind: false }
    }
}

/// What a relay sends to the visitor between two bookings of it.
const METER_EVERY: u64 = 1 << 20;

/// Bytes not booked yet; what is left is booked when the direction ends.
struct Unbooked {
    limits: Option<Arc<crate::limits::Limits>>,
    bytes: u64,
}

impl Unbooked {
    fn add(&mut self, n: usize) {
        let Some(limits) = &self.limits else { return };
        self.bytes += n as u64;
        if self.bytes >= METER_EVERY {
            limits.add(std::mem::take(&mut self.bytes));
        }
    }
}

impl Drop for Unbooked {
    fn drop(&mut self) {
        if let Some(limits) = &self.limits {
            limits.add(self.bytes);
        }
    }
}

struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Which peer a direction reads from.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Side {
    Client,
    Origin,
}

/// What both directions and the watcher share.
struct Shared {
    start: Instant,
    /// Milliseconds since `start` of the last bytes from the visitor / the origin.
    seen: [AtomicU64; 2],
    /// Has the side answered one of our Pings?
    answers: [AtomicBool; 2],
    /// A direction met something that is not a WebSocket frame.
    opaque: AtomicBool,
    /// Our Pings' payload, so that the answers are known and kept.
    token: Vec<u8>,
    /// How it ended, by what came first.
    end: OnceLock<End>,
    /// No Close of ours goes to the origin (see [`Opts::node_behind`]).
    no_close_up: bool,
}

/// How a relay ended: what came first.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum End {
    /// The visitor's Close frame: a page that is done with it, or goes away.
    ClosedByVisitor,
    /// The visitor's connection was gone, with no Close.
    VisitorGone,
    /// The visitor answered Pings and then was silent.
    VisitorSilent,
    /// The origin's Close frame.
    ClosedByOrigin,
    /// The origin's connection was gone, or silent.
    OriginGone,
    /// Nobody said anything for long.
    Idle,
    /// This process stops, or hands over to the next binary.
    EdgeRestart,
    /// It never began.
    Broken,
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            End::ClosedByVisitor => "closed by the visitor",
            End::VisitorGone => "the visitor's connection broke",
            End::VisitorSilent => "the visitor stopped answering",
            End::ClosedByOrigin => "closed by the origin",
            End::OriginGone => "the origin's connection broke",
            End::Idle => "idle",
            End::EdgeRestart => "this node restarts",
            End::Broken => "it never began",
        })
    }
}

impl Shared {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    fn saw(&self, side: Side) {
        self.seen[side as usize].store(self.now(), Ordering::Relaxed);
    }
    fn quiet(&self, side: Side) -> Duration {
        Duration::from_millis(self.now().saturating_sub(self.seen[side as usize].load(Ordering::Relaxed)))
    }
}

/// A frame of our own for one side.
enum Inject {
    Ping,
    Close(u16, &'static str),
}

/// Join a visitor's connection and the origin's for a WebSocket.
pub async fn relay<C: Io + 'static, O: Io + 'static>(client: C, origin: O, opts: Opts) -> End {
    let _live = opts.live.map(|n| {
        n.fetch_add(1, Ordering::SeqCst);
        Live(n)
    });
    let shared = Arc::new(Shared {
        start: Instant::now(),
        seen: [AtomicU64::new(0), AtomicU64::new(0)],
        answers: [AtomicBool::new(false), AtomicBool::new(false)],
        opaque: AtomicBool::new(false),
        token: format!("fucf {}", &uuid::Uuid::new_v4().simple().to_string()[..12]).into_bytes(),
        end: OnceLock::new(),
        no_close_up: opts.node_behind,
    });
    let (cr, cw) = tokio::io::split(client);
    let (or, ow) = tokio::io::split(origin);
    // to_origin: frames for the origin (written by the visitor-to-origin direction)
    let (to_origin, origin_rx) = mpsc::channel::<Inject>(4);
    let (to_client, client_rx) = mpsc::channel::<Inject>(4);
    let up = pump(cr, ow, Side::Client, origin_rx, shared.clone(), None);
    let down = pump(or, cw, Side::Origin, client_rx, shared.clone(), opts.meter);
    tokio::pin!(up, down);
    let (mut up_done, mut down_done) = (false, false);
    let mut ended_at: Option<Instant> = None;
    let mut deadline: Option<Instant> = None;
    let mut stop = opts.stop;
    let mut stopped = false;
    let mut last_ping = [Instant::now(), Instant::now()];
    let base = opts.keepalive.map_or(opts.idle, |k| k.min(opts.idle));
    let tick = (base / 6).clamp(Duration::from_millis(20), Duration::from_secs(5));
    let mut ticks = tokio::time::interval(tick);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let close_both = |client_code: u16, origin_code: u16| {
        let _ = to_client.try_send(Inject::Close(client_code, reason(client_code)));
        if !opts.node_behind {
            let _ = to_origin.try_send(Inject::Close(origin_code, reason(origin_code)));
        }
    };
    // already stopping when this one began
    if let Some(code) = stop.as_ref().and_then(|rx| *rx.borrow()) {
        stopped = true;
        let _ = shared.end.set(End::EdgeRestart);
        close_both(code, GOING_AWAY);
        deadline = Some(Instant::now() + CLOSING);
    }
    loop {
        // the next moment the relay ends whatever the peers do
        let end = match (ended_at.map(|t| t + HALF_CLOSED), deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        tokio::select! {
            _ = async { match end { Some(t) => tokio::time::sleep_until(t).await, None => std::future::pending().await } } => {}
            _ = &mut up, if !up_done => {
                up_done = true;
                ended_at.get_or_insert_with(Instant::now);
            }
            _ = &mut down, if !down_done => {
                down_done = true;
                ended_at.get_or_insert_with(Instant::now);
            }
            changed = async { match stop.as_mut() { Some(rx) => rx.changed().await, None => std::future::pending().await } }, if !stopped => {
                match changed {
                    Err(_) => stop = None,
                    Ok(()) => {
                        let code = *stop.as_ref().unwrap().borrow();
                        if let Some(code) = code {
                            stopped = true;
                            let _ = shared.end.set(End::EdgeRestart);
                            close_both(code, GOING_AWAY);
                            deadline = Some(Instant::now() + CLOSING);
                        }
                    }
                }
            }
            _ = ticks.tick() => {}
        }
        if up_done && down_done {
            break;
        }
        let now = Instant::now();
        if ended_at.is_some_and(|t| now >= t + HALF_CLOSED) || deadline.is_some_and(|d| now >= d) {
            break;
        }
        let (qc, qo) = (shared.quiet(Side::Client), shared.quiet(Side::Origin));
        let opaque = shared.opaque.load(Ordering::Relaxed);
        if qc >= opts.idle && qo >= opts.idle {
            let _ = shared.end.set(End::Idle);
            if !opaque {
                close_both(GOING_AWAY, GOING_AWAY);
            }
            deadline.get_or_insert(now + CLOSING);
            continue;
        }
        let (Some(k), false, None) = (opts.keepalive, opaque, deadline) else { continue };
        for (side, quiet, tx) in [(Side::Client, qc, &to_client), (Side::Origin, qo, &to_origin)] {
            let i = side as usize;
            let answers = shared.answers[i].load(Ordering::Relaxed);
            // gone: it answered Pings before and has said nothing for a while (one
            // that never answers is left to the idle limit of both sides, above)
            if answers && quiet >= k * MISSED {
                tracing::debug!(?side, quiet_s = quiet.as_secs(), "websocket peer gone");
                match side {
                    Side::Client => {
                        let _ = shared.end.set(End::VisitorSilent);
                        close_both(GOING_AWAY, GOING_AWAY)
                    }
                    Side::Origin => {
                        let _ = shared.end.set(End::OriginGone);
                        close_both(BAD_GATEWAY, GOING_AWAY)
                    }
                }
                deadline = Some(now + CLOSING);
                break;
            }
            if quiet >= k && now.duration_since(last_ping[i]) >= k {
                last_ping[i] = now;
                let _ = tx.try_send(Inject::Ping);
            }
        }
    }
    shared.end.get().copied().unwrap_or(End::Broken)
}

fn reason(code: u16) -> &'static str {
    match code {
        SERVICE_RESTART => "edge restarting",
        BAD_GATEWAY => "origin went away",
        _ => "going away",
    }
}

/// Copy `src` to `dst` frame by frame, putting in what `inject` asks at frame
/// boundaries. Ends when `src` ends (sending a Close first when `src` never
/// did) or a write fails.
async fn pump<R, W>(mut src: R, mut dst: W, side: Side, mut inject: mpsc::Receiver<Inject>, shared: Arc<Shared>, meter: Option<Arc<crate::limits::Limits>>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut unbooked = Unbooked { limits: meter, bytes: 0 };
    // frames we write to the origin are a client's: masked (RFC 6455 section 5.3)
    let masked = side == Side::Client;
    let mut parser = Parser::default();
    let mut pending: VecDeque<Inject> = VecDeque::new();
    let mut inject_open = true;
    // a Close came from `src`, or went to `dst`
    let (mut closed_by_src, mut closed_to_dst) = (false, false);
    let mut buf = vec![0u8; 16 * 1024];
    let mut out = Vec::new();
    loop {
        tokio::select! {
            biased;
            item = inject.recv(), if inject_open => match item {
                Some(item) => pending.push_back(item),
                None => inject_open = false,
            },
            read = src.read(&mut buf) => {
                let n = match read {
                    Ok(0) | Err(_) => {
                        let _ = shared.end.set(if side == Side::Client { End::VisitorGone } else { End::OriginGone });
                        break;
                    }
                    Ok(n) => n,
                };
                shared.saw(side);
                unbooked.add(n);
                out.clear();
                parser.feed(&buf[..n], &mut out);
                if parser.opaque {
                    shared.opaque.store(true, Ordering::Relaxed);
                }
                for piece in out.drain(..) {
                    let bytes = match piece {
                        Piece::Data(b) => b,
                        Piece::Control { frame, opcode, payload } => {
                            if opcode == OP_PONG && payload == shared.token {
                                shared.answers[side as usize].store(true, Ordering::Relaxed);
                                continue;
                            }
                            if opcode == OP_CLOSE {
                                closed_by_src = true;
                                let first = shared.end.set(if side == Side::Client { End::ClosedByVisitor } else { End::ClosedByOrigin }).is_ok();
                                if side == Side::Client && shared.no_close_up && !first && shared.end.get() != Some(&End::ClosedByOrigin) {
                                    // the visitor's answer to a Close of ours, which the node behind heard nothing of
                                    closed_to_dst = true;
                                    continue;
                                }
                                if closed_to_dst {
                                    continue;
                                }
                                closed_to_dst = true;
                                if dst.write_all(&frame).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                            frame
                        }
                        Piece::Boundary => {
                            if !write_pending(&mut dst, &mut pending, masked, &shared.token, &mut closed_to_dst).await {
                                return;
                            }
                            continue;
                        }
                    };
                    // nothing after a Close (ours or theirs): the peer stops reading frames there
                    if !closed_to_dst && dst.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
                if dst.flush().await.is_err() {
                    return;
                }
            }
        }
        if parser.at_boundary() && !pending.is_empty() {
            if !write_pending(&mut dst, &mut pending, masked, &shared.token, &mut closed_to_dst).await {
                return;
            }
            let _ = dst.flush().await;
        }
    }
    // `src` is gone: the other peer hears it as a Close, not as a broken connection
    let quietly = side == Side::Client && shared.no_close_up;
    if !quietly && !closed_by_src && !closed_to_dst && !shared.opaque.load(Ordering::Relaxed) && parser.at_boundary() {
        let code = if side == Side::Origin { BAD_GATEWAY } else { GOING_AWAY };
        let _ = dst.write_all(&frame(OP_CLOSE, &close_payload(code, reason(code)), masked)).await;
    }
    let _ = dst.shutdown().await;
}

async fn write_pending<W: AsyncWrite + Unpin>(dst: &mut W, pending: &mut VecDeque<Inject>, masked: bool, token: &[u8], closed: &mut bool) -> bool {
    while let Some(item) = pending.pop_front() {
        if *closed {
            continue;
        }
        let bytes = match item {
            Inject::Ping => frame(OP_PING, token, masked),
            Inject::Close(code, why) => {
                *closed = true;
                frame(OP_CLOSE, &close_payload(code, why), masked)
            }
        };
        if dst.write_all(&bytes).await.is_err() {
            return false;
        }
    }
    true
}

fn close_payload(code: u16, why: &str) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(&why.as_bytes()[..why.len().min(123)]);
    p
}

/// One frame of ours (always FIN, payload of at most 125 bytes).
fn frame(opcode: u8, payload: &[u8], masked: bool) -> Bytes {
    let payload = &payload[..payload.len().min(125)];
    let mut b = BytesMut::with_capacity(6 + payload.len());
    b.put_u8(0x80 | opcode);
    if masked {
        let key: [u8; 4] = uuid::Uuid::new_v4().as_bytes()[..4].try_into().unwrap();
        b.put_u8(0x80 | payload.len() as u8);
        b.put_slice(&key);
        b.extend(payload.iter().enumerate().map(|(i, x)| x ^ key[i % 4]));
    } else {
        b.put_u8(payload.len() as u8);
        b.put_slice(payload);
    }
    b.freeze()
}

/// What the parser makes of the bytes it is fed.
#[derive(Debug, PartialEq)]
enum Piece {
    /// To pass on as they are.
    Data(Bytes),
    /// A whole control frame: its bytes, its opcode, its (unmasked) payload.
    Control { frame: Bytes, opcode: u8, payload: Vec<u8> },
    /// A frame ended here.
    Boundary,
}

/// Follows the frames of one direction (RFC 6455 section 5.2).
#[derive(Default)]
struct Parser {
    /// The head of the frame being read, while it is not complete; then, for
    /// a control frame, the whole frame.
    head: Vec<u8>,
    /// Payload bytes of a data frame still to pass on.
    remaining: u64,
    /// For a control frame being gathered: its full length.
    control_len: usize,
    /// Not WebSocket frames: everything passes on as it is.
    opaque: bool,
}

impl Parser {
    fn at_boundary(&self) -> bool {
        !self.opaque && self.head.is_empty() && self.remaining == 0 && self.control_len == 0
    }

    fn feed(&mut self, mut input: &[u8], out: &mut Vec<Piece>) {
        while !input.is_empty() {
            if self.opaque {
                out.push(Piece::Data(Bytes::copy_from_slice(input)));
                return;
            }
            if self.remaining > 0 {
                let n = (self.remaining.min(input.len() as u64)) as usize;
                out.push(Piece::Data(Bytes::copy_from_slice(&input[..n])));
                self.remaining -= n as u64;
                input = &input[n..];
                if self.remaining == 0 {
                    out.push(Piece::Boundary);
                }
                continue;
            }
            if self.control_len > 0 {
                let n = (self.control_len - self.head.len()).min(input.len());
                self.head.extend_from_slice(&input[..n]);
                input = &input[n..];
                if self.head.len() == self.control_len {
                    out.push(self.take_control());
                    out.push(Piece::Boundary);
                }
                continue;
            }
            // the head: 2 bytes, then 0, 2 or 8 of length, then 0 or 4 of mask
            self.head.push(input[0]);
            input = &input[1..];
            let Some(len) = head_len(&self.head) else { continue };
            if self.head.len() < len {
                continue;
            }
            let (opcode, payload_len) = (self.head[0] & 0x0F, payload_len(&self.head));
            let Some(payload_len) = payload_len else {
                self.go_opaque(out, input);
                return;
            };
            match opcode {
                0x0..=0x2 => {
                    out.push(Piece::Data(Bytes::from(std::mem::take(&mut self.head))));
                    self.remaining = payload_len;
                    if payload_len == 0 {
                        out.push(Piece::Boundary);
                    }
                }
                // a control frame is never fragmented and carries at most 125 bytes
                0x8..=0xA if self.head[0] & 0x80 != 0 && payload_len <= 125 => {
                    self.control_len = len + payload_len as usize;
                    if payload_len == 0 {
                        out.push(self.take_control());
                        out.push(Piece::Boundary);
                    }
                }
                _ => {
                    self.go_opaque(out, input);
                    return;
                }
            }
        }
    }

    fn go_opaque(&mut self, out: &mut Vec<Piece>, rest: &[u8]) {
        self.opaque = true;
        let mut all = std::mem::take(&mut self.head);
        all.extend_from_slice(rest);
        out.push(Piece::Data(Bytes::from(all)));
    }

    fn take_control(&mut self) -> Piece {
        let frame = std::mem::take(&mut self.head);
        self.control_len = 0;
        let len = head_len(&frame).unwrap_or(2);
        let opcode = frame[0] & 0x0F;
        let mut payload = frame[len..].to_vec();
        if frame[1] & 0x80 != 0 {
            let key = &frame[len - 4..len];
            payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= key[i % 4]);
        }
        Piece::Control { frame: Bytes::from(frame), opcode, payload }
    }
}

/// The length of a frame's head, once its first two bytes are known.
fn head_len(head: &[u8]) -> Option<usize> {
    let b1 = *head.get(1)?;
    let ext = match b1 & 0x7F {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    Some(2 + ext + if b1 & 0x80 != 0 { 4 } else { 0 })
}

/// The payload length a complete head announces (`None`: not a valid one).
fn payload_len(head: &[u8]) -> Option<u64> {
    match head[1] & 0x7F {
        126 => Some(u16::from_be_bytes([head[2], head[3]]) as u64),
        127 => {
            let n = u64::from_be_bytes(head[2..10].try_into().ok()?);
            (n >> 63 == 0).then_some(n)
        }
        n => Some(n as u64),
    }
}

#[cfg(test)]
mod tests;
