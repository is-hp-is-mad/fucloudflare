//! Work the host does beside a Worker: what a script waits for with `await`
//! runs here, on the tokio runtime, while the script's thread goes on with
//! whatever else it has to do. That is what lets ten `fetch()`es run at once,
//! a timer cut one short, and an answer go out while it is still being made.
//!
//! `__op(kind, json, bytes)` starts one and answers its number; its
//! [`Event`] comes back through a channel to the invocation's loop
//! ([`next_event`], called from crate::workers::invoke), which hands it to
//! the promise of that number (`I.settle` in `js/web.js`). Timers are kept
//! here too: the loop sleeps until the first of them. What is still under
//! way when an invocation ends is dropped with its [`Ops`].

use super::codec::{Codec, Coding};
use super::{arg_string, throw, State, STATE};
use super::room::{Reading, Whose};
use crate::edge::{full, Body, BoxError, WORKER_BODY_LIMIT};
use boa_engine::object::builtins::JsArrayBuffer;
use boa_engine::{js_string, Context, JsObject, JsResult, JsString, JsValue};
use bytes::Bytes;
use http_body_util::BodyExt;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// A body the host holds for a script, by number (`State::bodies`).
pub(super) enum HostBody {
    /// All of it; with what it is compressed in, for one that came that way.
    Whole(Bytes, Option<Coding>),
    /// One still coming in.
    Coming(Arc<tokio::sync::Mutex<Coming>>),
    /// Read, handed on or dropped.
    Gone,
}

pub(super) struct Coming {
    body: Option<Body>,
    coding: Option<Coding>,
    /// Takes the compression off for a script that reads it piece by piece.
    codec: Option<Codec>,
}

impl Coming {
    pub(super) fn new(body: Body, coding: Option<Coding>) -> HostBody {
        HostBody::Coming(Arc::new(tokio::sync::Mutex::new(Coming { body: Some(body), coding, codec: None })))
    }

    /// The next piece, without its compression; `None` at the end.
    async fn chunk(&mut self) -> Result<Option<Bytes>, String> {
        if self.codec.is_none() {
            if let Some(coding) = self.coding {
                self.codec = Some(Codec::decoder(coding).map_err(|e| e.to_string())?);
            }
        }
        loop {
            let Some(body) = self.body.as_mut() else { return Ok(None) };
            let frame = body.frame().await;
            let data = match frame {
                None => {
                    self.body = None;
                    let rest = match self.codec.take() {
                        Some(mut codec) => codec.finish().map_err(broken)?,
                        None => Vec::new(),
                    };
                    self.coding = None;
                    return Ok(Some(Bytes::from(rest)).filter(|r| !r.is_empty()));
                }
                Some(Err(e)) => {
                    self.body = None;
                    return Err(format!("Network connection lost. ({e})"));
                }
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => data,
                    Err(_) => continue,
                },
            };
            let out = match self.codec.as_mut() {
                Some(codec) => Bytes::from(codec.push(&data, true).map_err(broken)?),
                None => data,
            };
            if !out.is_empty() {
                return Ok(Some(out));
            }
        }
    }

    /// All that is left of it, without its compression, if it is no more
    /// than a script may hold.
    async fn rest(&mut self, whose: &Whose, room: impl Fn(usize) -> Result<(), String>) -> Result<Bytes, String> {
        let reading = Reading::new(whose);
        let mut first: Option<Bytes> = None;
        let mut all = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            room(chunk.len())?;
            if first.as_ref().map_or(0, Bytes::len) + all.len() + chunk.len() > WORKER_BODY_LIMIT {
                self.body = None;
                return Err(TOO_LARGE.into());
            }
            reading.more(chunk.len()).await?;
            match first.take() {
                None if all.is_empty() => first = Some(chunk),
                None => all.extend_from_slice(&chunk),
                Some(head) => {
                    all.reserve(head.len() + chunk.len());
                    all.extend_from_slice(&head);
                    all.extend_from_slice(&chunk);
                }
            }
        }
        Ok(reading.done(first.unwrap_or_else(|| Bytes::from(all))))
    }
}

const TOO_LARGE: &str = "the body is over the 16 MiB a Worker may read into memory";

fn broken(e: std::io::Error) -> String {
    format!("the body's Content-Encoding does not fit it: {e}")
}

impl HostBody {
    /// The bytes of a whole body, without its compression.
    pub(super) fn plain(&self) -> Result<Bytes, String> {
        match self {
            HostBody::Whole(data, None) => Ok(data.clone()),
            HostBody::Whole(data, Some(coding)) => {
                let mut codec = Codec::decoder(*coding).map_err(|e| e.to_string())?;
                let mut out = Vec::new();
                for part in data.chunks(64 * 1024) {
                    out.extend(codec.push(part, false).map_err(broken)?);
                    if out.len() > WORKER_BODY_LIMIT {
                        return Err(TOO_LARGE.into());
                    }
                }
                out.extend(codec.finish().map_err(broken)?);
                Ok(out.into())
            }
            _ => Err("unknown body".into()),
        }
    }
}

/// A body on its way out through a codec.
pub(super) fn through(mut from: Body, mut codec: Codec) -> Body {
    let (tx, rx) = mpsc::channel::<Piece>(2);
    tokio::spawn(async move {
        while let Some(frame) = from.frame().await {
            let step = match frame {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => codec.push(&data, true).map(Bytes::from).map_err(BoxError::from),
                    Err(_) => continue,
                },
                Err(e) => Err(e),
            };
            let failed = step.is_err();
            if step.as_ref().is_ok_and(|b| b.is_empty()) {
                continue;
            }
            if tx.send((step, None)).await.is_err() || failed {
                return;
            }
        }
        let end = codec.finish().map(Bytes::from).map_err(BoxError::from);
        let whole = end.is_ok();
        if end.as_ref().is_ok_and(|b| b.is_empty()) || tx.send((end, None)).await.is_ok() && whole {
            let _ = tx.send((Ok(OVER), None)).await;
        }
    });
    Piped { rx, length: None, over: false }.boxed()
}

/// What says that a [`Piped`] body is over: an empty piece, sent for nothing else.
const OVER: Bytes = Bytes::new();

/// What goes through the channel of a [`Piped`] body, counted until it is
/// taken out of there when a script wrote it.
type Piece = (Result<Bytes, BoxError>, Option<Written>);

/// A body fed through a channel: what a script writes, piece by piece. One
/// whose sender goes away without saying that it is over is broken off.
pub(super) struct Piped {
    rx: mpsc::Receiver<Piece>,
    /// Its end was sent ([`OVER`]).
    over: bool,
    /// What a `FixedLengthStream` promised.
    length: Option<u64>,
}

impl hyper::body::Body for Piped {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        use std::task::Poll;
        if self.over {
            return Poll::Ready(None);
        }
        match self.rx.poll_recv(cx).map(|piece| piece.map(|(data, _)| data)) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.over = true;
                Poll::Ready(Some(Err("the Worker's answer broke off".into())))
            }
            Poll::Ready(Some(Err(e))) => {
                self.over = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Some(Ok(data))) if data.is_empty() => {
                self.over = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(data))) => {
                if let Some(left) = self.length.as_mut() {
                    *left = left.saturating_sub(data.len() as u64);
                }
                Poll::Ready(Some(Ok(hyper::body::Frame::data(data))))
            }
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.length.map_or_else(hyper::body::SizeHint::default, hyper::body::SizeHint::with_exact)
    }
}

/// What a finished op answers its promise.
pub(super) enum Answer {
    Text(String),
    Bytes(Bytes),
    /// A body to hold for it: the answer is its number.
    Keep(Bytes),
    /// A `fetch()`'s answer.
    Fetched(Box<Fetched>),
    Null,
}

pub(super) struct Fetched {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub url: String,
    pub redirected: bool,
    pub body: HostBody,
    /// The WebSocket a `101` came with.
    pub socket: Option<tokio::io::DuplexStream>,
}

pub(super) enum Event {
    Done(u64, Result<Answer, String>),
    /// A message on a WebSocket of the script's, or its end.
    Socket(super::sockets::News),
    /// The visitor of a streamed answer is gone.
    Left(usize),
    Timer(u64),
}

/// What an invocation has under way.
pub(super) struct Ops {
    tx: mpsc::UnboundedSender<Event>,
    rx: Option<mpsc::UnboundedReceiver<Event>>,
    last: u64,
    running: HashMap<u64, tokio::task::AbortHandle>,
    timers: BTreeSet<(Instant, u64)>,
    timer_at: HashMap<u64, Instant>,
    /// Bodies being written, by number: [`ANSWER`], and those of the
    /// script's `fetch()`es after it.
    out: Vec<Option<mpsc::Sender<Piece>>>,
    watchers: Vec<Option<tokio::task::AbortHandle>>,
    codecs: Vec<Codec>,
    /// Text decoders in use (crate::workers::web), and whether they are `fatal`.
    pub(super) decoders: Vec<Option<(encoding_rs::Decoder, bool)>>,
    /// `HTMLRewriter`s at work, by number (crate::workers::html).
    pub(super) rewriters: HashMap<u64, super::html::Rewriter>,
    pub(super) sockets: super::sockets::Sockets,
    /// What `connect()` opened (crate::workers::tcp).
    conns: super::tcp::Conns,
    /// Bytes read into memory so far (see [`READ_BUDGET`]).
    read: Arc<std::sync::atomic::AtomicUsize>,
    /// Bytes read before the script asked for them (see [`AHEAD_BUDGET`]).
    ahead: Arc<std::sync::atomic::AtomicUsize>,
    /// Bytes written that are still on their way out (see [`WRITTEN_BUDGET`]).
    written: Arc<std::sync::atomic::AtomicUsize>,
    /// The `fetch()`es that wait for their answer (see [`MAX_ASKING`]).
    asking: Arc<tokio::sync::Semaphore>,
}

/// The number of the body that is the invocation's answer.
const ANSWER: usize = 0;
/// `fetch()`es of one invocation that wait for the head of their answer at a
/// time; more wait for their turn (Cloudflare: 6).
const MAX_ASKING: usize = 32;
/// Bytes of answers one invocation is given whole, before it asks for them;
/// after that they stay where they come from until it does.
const AHEAD_BUDGET: usize = 64 * 1024 * 1024;

/// Bytes of incoming bodies one invocation may read into the script in all,
/// but for the one it streams on: past it a read fails.
const READ_BUDGET: usize = 256 * 1024 * 1024;
/// Bytes one invocation may have on their way out at a time, over all bodies
/// and connections it writes to: they are copies on the node's side, which
/// the script's own limit (crate::workers::mem) does not see.
const WRITTEN_BUDGET: usize = 8 * WORKER_BODY_LIMIT;
/// Timers one invocation may have at a time.
const MAX_TIMERS: usize = 10_000;
/// How long a piece of an answer waits for the visitor to read those before it.
const WRITE_WAIT: Duration = Duration::from_secs(100);
/// Codecs one invocation may open.
const MAX_CODECS: usize = 64;

impl Default for Ops {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Ops {
            tx,
            rx: Some(rx),
            last: 0,
            running: HashMap::new(),
            timers: BTreeSet::new(),
            timer_at: HashMap::new(),
            out: vec![None],
            watchers: vec![None],
            codecs: Vec::new(),
            decoders: Vec::new(),
            sockets: Default::default(),
            conns: Default::default(),
            rewriters: HashMap::new(),
            read: Arc::default(),
            ahead: Arc::default(),
            written: Arc::default(),
            asking: Arc::new(tokio::sync::Semaphore::new(MAX_ASKING)),
        }
    }
}

impl Drop for Ops {
    fn drop(&mut self) {
        self.running.values().chain(self.watchers.iter().flatten()).for_each(|task| task.abort());
    }
}

impl Ops {
    /// Is an answer still being written?
    pub(super) fn writing(&self) -> bool {
        self.out[ANSWER].is_some()
    }

    /// Is the body of a `fetch()` still being written?
    pub(super) fn uploading(&self) -> bool {
        self.out.iter().skip(ANSWER + 1).any(Option::is_some)
    }

    /// Where events for the script go.
    pub(super) fn events(&self) -> mpsc::UnboundedSender<Event> {
        self.tx.clone()
    }

    /// Nothing is under way that could make the script go on. (An answer it
    /// has not finished is nothing by itself: no one is left to finish it.)
    fn idle(&self) -> bool {
        self.running.is_empty() && self.timers.is_empty() && !self.sockets.any_open()
    }

    /// Run `work` beside the script: its number.
    pub(super) fn start(&mut self, runtime: &tokio::runtime::Handle, work: impl std::future::Future<Output = Result<Answer, String>> + Send + 'static) -> u64 {
        self.last += 1;
        let (id, tx) = (self.last, self.tx.clone());
        let task = runtime.spawn(async move {
            let done = work.await;
            let _ = tx.send(Event::Done(id, done));
        });
        self.running.insert(id, task.abort_handle());
        id
    }

    /// Open the answer to write to: the body for the visitor.
    pub(super) fn open_answer(&mut self, runtime: &tokio::runtime::Handle, length: Option<u64>) -> Body {
        self.open(runtime, ANSWER, length)
    }

    fn open(&mut self, runtime: &tokio::runtime::Handle, n: usize, length: Option<u64>) -> Body {
        let (tx, rx) = mpsc::channel(2);
        if n == self.out.len() {
            self.out.push(None);
            self.watchers.push(None);
        }
        self.out[n] = Some(tx.clone());
        let events = self.tx.clone();
        let watcher = runtime.spawn(async move {
            tx.closed().await;
            let _ = events.send(Event::Left(n));
        });
        self.watchers[n] = Some(watcher.abort_handle());
        Piped { rx, length, over: false }.boxed()
    }
}

/// What the loop of an invocation has to do next.
pub(super) enum Next {
    Event(Event),
    /// Nothing is under way that could settle a promise.
    Nothing,
    /// The invocation's time is up.
    TimeUp,
}

/// Wait for the next thing an invocation waits for. Blocks the thread.
pub(super) fn next_event() -> Next {
    super::mem::apart(wait)
}

fn wait() -> Next {
    let taken = STATE.with_borrow_mut(|s| {
        let s = s.as_mut()?;
        let until = s.until;
        let ops = &mut s.ops;
        // (a visitor who has left may be heard of already)
        if ops.idle() && ops.rx.as_ref().is_none_or(|rx| rx.is_empty()) {
            return None;
        }
        Some((s.runtime.clone(), ops.rx.take()?, ops.timers.first().copied(), until))
    });
    let Some((runtime, mut rx, timer, until)) = taken else { return Next::Nothing };
    let first = match (timer.map(|(at, _)| at), until) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let next = runtime.block_on(async {
        match first {
            None => rx.recv().await,
            Some(at) => {
                // (what is there already goes before a timer that is due)
                if let Ok(event) = rx.try_recv() {
                    return Some(event);
                }
                tokio::time::timeout_at(at.into(), rx.recv()).await.unwrap_or(None)
            }
        }
    });
    STATE.with_borrow_mut(|s| {
        let Some(s) = s.as_mut() else { return Next::Nothing };
        s.ops.rx = Some(rx);
        match next {
            Some(event) => {
                if let Event::Done(id, _) = &event {
                    s.ops.running.remove(id);
                }
                Next::Event(event)
            }
            None => {
                let now = Instant::now();
                if until.is_some_and(|u| u <= now) {
                    return Next::TimeUp;
                }
                match timer {
                    Some((at, id)) if at <= now => {
                        s.ops.timers.remove(&(at, id));
                        s.ops.timer_at.remove(&id);
                        Next::Event(Event::Timer(id))
                    }
                    // (woke a little early: asked again)
                    _ => Next::Event(Event::Timer(0)),
                }
            }
        }
    })
}

/// Hand an event to the script (`I.settle`, `I.fire`, `I.left` of the prelude).
pub(super) fn dispatch(hooks: &JsObject, event: Event, ctx: &mut Context) -> JsResult<()> {
    let (name, args) = match event {
        Event::Timer(0) => return Ok(()),
        Event::Timer(id) => (js_string!("fire"), vec![JsValue::from(id as f64)]),
        Event::Socket(news) => (js_string!("socket"), super::sockets::arguments(news, ctx)?),
        Event::Left(id) => (js_string!("left"), vec![JsValue::from(id as u32)]),
        Event::Done(id, done) => {
            let (ok, value, json) = match done {
                Err(why) => (false, JsString::from(why.as_str()).into(), false),
                Ok(Answer::Null) => (true, JsValue::null(), false),
                // (what came from another thread is not the script's to give back)
                Ok(Answer::Text(text)) => {
                    let value = JsString::from(text.as_str());
                    super::mem::apart(|| drop(text));
                    (true, value.into(), false)
                }
                Ok(Answer::Bytes(data)) => {
                    let value = super::array_buffer(&data, ctx)?;
                    super::mem::apart(|| drop(data));
                    (true, value, false)
                }
                Ok(Answer::Keep(data)) => (true, JsValue::from(push(HostBody::Whole(data, None))? as f64), false),
                Ok(Answer::Fetched(got)) => {
                    let coming = matches!(got.body, HostBody::Coming(_));
                    let id = push(got.body)?;
                    let mut out = serde_json::json!({ "status": got.status, "headers": got.headers, "url": got.url, "redirected": got.redirected });
                    if let Some(end) = got.socket {
                        let n = STATE.with_borrow_mut(|s| s.as_mut().ok_or("no worker state".to_string())?.ops.sockets.add(end, tokio_tungstenite::tungstenite::protocol::Role::Client)).map_err(throw)?;
                        out["socket"] = n.into();
                    }
                    out[if coming { "remote" } else { "bodyId" }] = id.into();
                    (true, JsString::from(out.to_string().as_str()).into(), true)
                }
            };
            (js_string!("settle"), vec![JsValue::from(id as f64), ok.into(), value, json.into()])
        }
    };
    call(hooks, name, &args, ctx)
}

fn push(body: HostBody) -> JsResult<usize> {
    STATE.with_borrow_mut(|s| s.as_mut().map(|s| s.push_body(body))).ok_or_else(|| throw("no worker state"))
}

pub(super) fn call(hooks: &JsObject, name: JsString, args: &[JsValue], ctx: &mut Context) -> JsResult<()> {
    let f = hooks.get(name, ctx)?.as_callable().ok_or_else(|| throw("no such hook"))?;
    f.call(&JsValue::undefined(), args, ctx).map(|_| ())
}

/// The end of an invocation in a context that is kept: what it had under way
/// is nothing to the next one.
pub(super) fn forget(hooks: &JsObject, ctx: &mut Context) {
    let _ = call(hooks, js_string!("forget"), &[], ctx);
}

// ---- the host functions ----

#[derive(Deserialize)]
struct FetchCall {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default, rename = "bodyId")]
    body_id: Option<usize>,
    /// A body still coming in, to be passed on as it comes.
    #[serde(default)]
    remote: Option<usize>,
    #[serde(default)]
    redirect: String,
    /// A WebSocket is asked for: the answer may be one.
    #[serde(default)]
    socket: bool,
    #[serde(default)]
    cf: Option<crate::edge::cacheapi::FetchCache>,
}

#[derive(Deserialize)]
struct BodyCall {
    id: usize,
}

/// The ArrayBuffer passed as argument `i`, copied.
fn buffer_arg(args: &[JsValue], i: usize) -> JsResult<Bytes> {
    let obj = args.get(i).and_then(JsValue::as_object).ok_or_else(|| throw("expected an ArrayBuffer"))?;
    Ok(JsArrayBuffer::from_object(obj)?.to_vec().ok_or_else(|| throw("the ArrayBuffer is detached"))?.into())
}

/// Bytes a script wrote that nobody took yet, counted until dropped. (What
/// was taken is its taker's: a visitor's connection passes it on, the cache
/// may keep it, each within limits of its own.)
struct Written(usize, Arc<std::sync::atomic::AtomicUsize>);

impl Written {
    /// Count `n` with what is on its way out already, if it fits.
    fn count(all: &Arc<std::sync::atomic::AtomicUsize>, n: usize) -> Result<Written, String> {
        let counted = Written(n, all.clone());
        if all.fetch_add(n, std::sync::atomic::Ordering::Relaxed) + n > WRITTEN_BUDGET {
            return Err("too many bytes were written that nobody has read yet: wait for earlier writes to finish".into());
        }
        Ok(counted)
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        self.1.fetch_sub(self.0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What a request does not take along to another origin than the one its
/// headers were meant for.
fn leave_behind(headers: &mut Vec<(String, String)>) {
    headers.retain(|(n, _)| !["authorization", "proxy-authorization", "cookie"].iter().any(|h| n.eq_ignore_ascii_case(h)));
}

/// Redirects one `fetch()` follows.
const MAX_REDIRECTS: usize = 20;
/// A body of no more than this, whose length is known, is read before the
/// script gets the answer: most are, and what it does with it is then free.
const READ_AHEAD: usize = 1024 * 1024;
/// How long it is waited for.
const AT_ONCE: Duration = Duration::from_millis(20);

/// What a `fetch()` sends.
enum Sent {
    Whole(Bytes),
    /// Passed on as it comes: once.
    Once(Option<Body>),
}

async fn fetch(state: FetchState, call: FetchCall, body: Sent) -> Result<Answer, String> {
    let FetchState { edge, snap, info, name, owner, depth, scope, began, .. } = &state;
    let caller = || crate::edge::Caller { script: name, owner: owner.as_deref(), depth: *depth };
    let _turn = state.asking.acquire().await.map_err(|e| e.to_string())?;
    // (what Access guards is one person's: neither kept nor given from what is kept)
    let mut guarded = edge.guards(snap, &call.url);
    let place = call.cf.as_ref().and_then(|cf| cf.place(&call.method, &call.url, &call.headers)).filter(|_| !guarded);
    if let Some((status, headers, body)) = place.as_ref().and_then(|place| edge.worker_fetch_cached(scope, place)) {
        return Ok(Answer::Fetched(Box::new(Fetched { status: status.as_u16(), headers: crate::edge::worker_pairs(&headers), url: call.url, redirected: false, body: HostBody::Whole(body, None), socket: None })));
    }
    if call.socket {
        let (answer, socket) = edge.subrequest_socket(snap, info, caller(), &call.url, call.headers).await?;
        let (parts, body) = answer.into_parts();
        let body = if socket.is_some() { HostBody::Whole(Bytes::new(), None) } else { Coming::new(body, coding_of(&parts.headers)) };
        return Ok(Answer::Fetched(Box::new(Fetched { status: parts.status.as_u16(), headers: crate::edge::worker_pairs(&parts.headers), url: call.url, redirected: false, body, socket })));
    }
    let asked = call.url.clone();
    let (mut method, mut url, mut headers, mut body) = (call.method, call.url, call.headers, body);
    let mut redirects = 0;
    let resp = loop {
        let sent = match &mut body {
            Sent::Whole(data) => crate::edge::ReqBody::Buffered(data.clone()),
            Sent::Once(body) => crate::edge::ReqBody::Stream(body.take().ok_or("A request with a one-time-use body (it was initialized from a stream, not a buffer) encountered a redirect requiring the body to be retransmitted. To avoid this error in the future, construct this request from a buffer-like body initializer.")?),
        };
        let resp = edge.subrequest_stream(snap, info, caller(), &method, &url, headers.clone(), sent).await?;
        let status = resp.status().as_u16();
        if call.redirect == "manual" || !matches!(status, 301 | 302 | 303 | 307 | 308) {
            break resp;
        }
        let Some(to) = resp.headers().get(hyper::header::LOCATION).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()) else { break resp };
        redirects += 1;
        if redirects > MAX_REDIRECTS {
            return Err("TypeError: Too many redirects.".into());
        }
        state.count()?;
        let from = url::Url::parse(&url).map_err(|e| e.to_string())?;
        let mut next = from.join(&to).map_err(|_| format!("the redirect to '{}' is no URL", to.chars().take(200).collect::<String>()))?;
        if !matches!(next.scheme(), "http" | "https") {
            return Err(format!("a redirect to {}: is not followed", next.scheme()));
        }
        if next.fragment().is_none() {
            next.set_fragment(from.fragment());
        }
        if status == 303 && method != "HEAD" || matches!(status, 301 | 302) && method == "POST" {
            method = "GET".into();
            body = Sent::Whole(Bytes::new());
            headers.retain(|(n, _)| !n.to_ascii_lowercase().starts_with("content-"));
        }
        if next.origin() != from.origin() {
            leave_behind(&mut headers);
        }
        url = next.into();
        guarded |= edge.guards(snap, &url);
    };
    let (mut parts, body) = resp.into_parts();
    let coding = coding_of(&parts.headers);
    let size = hyper::body::Body::size_hint(&body).exact();
    let mut keep = place.as_ref().filter(|_| !guarded).and_then(|place| Some((place, call.cf.as_ref()?.lifetime(parts.status.as_u16(), &parts.headers)?)));
    let mut ahead = if keep.is_some() { WORKER_BODY_LIMIT } else { READ_AHEAD };
    let room = size.map_or(ahead, |n| usize::try_from(n).unwrap_or(usize::MAX).min(ahead));
    let reading = Reading::new(&Whose::of(name, owner.as_deref()));
    if state.ahead.fetch_add(room, std::sync::atomic::Ordering::Relaxed) + room > AHEAD_BUDGET || !reading.more_now(room) {
        (keep, ahead) = (None, 0);
    }
    // (one of unknown length may be a stream that never ends: read only when it is to be kept)
    let body = if size.map_or(keep.is_some(), |n| n <= ahead as u64) {
        // (what comes slowly is no reason for the Worker to wait for its status)
        match crate::edge::whole_or_coming(body, ahead, keep.is_none().then_some(AT_ONCE)).await {
            Ok(data) => {
                if let Some((place, ttl)) = keep {
                    let given = crate::edge::cacheapi::Given { status: parts.status.as_u16(), headers: parts.headers.clone(), body: data.clone() };
                    let tags = call.cf.as_ref().map(|cf| cf.cache_tags.as_slice()).unwrap_or_default();
                    edge.worker_fetch_keep(scope, place, &asked, given, ttl, tags, *began);
                }
                let coding = coding.filter(|_| !data.is_empty());
                HostBody::Whole(reading.done(data), coding)
            }
            Err(rest) => Coming::new(rest, coding),
        }
    } else {
        Coming::new(body, coding)
    };
    if place.is_some() {
        parts.headers.insert("cf-cache-status", hyper::header::HeaderValue::from_static("MISS"));
    }
    Ok(Answer::Fetched(Box::new(Fetched { status: parts.status.as_u16(), headers: crate::edge::worker_pairs(&parts.headers), url, redirected: redirects > 0, body, socket: None })))
}

pub(super) fn coding_of(headers: &hyper::HeaderMap) -> Option<Coding> {
    headers.get(hyper::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).and_then(Coding::of)
}

/// What a `fetch()` needs of its invocation.
struct FetchState {
    edge: Arc<crate::edge::Edge>,
    snap: Arc<crate::store::Snapshot>,
    info: crate::expr::ReqInfo,
    name: String,
    owner: Option<String>,
    depth: u8,
    scope: crate::edge::cacheapi::Scope,
    began: crate::edge::cache::Moment,
    subrequests: Arc<std::sync::atomic::AtomicU32>,
    ahead: Arc<std::sync::atomic::AtomicUsize>,
    asking: Arc<tokio::sync::Semaphore>,
}

impl FetchState {
    /// One more subrequest (a followed redirect is one).
    fn count(&self) -> Result<(), String> {
        count(&self.subrequests)
    }
}

pub(super) fn count(n: &std::sync::atomic::AtomicU32) -> Result<(), String> {
    if n.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= super::MAX_SUBREQUESTS {
        return Err("Too many subrequests.".into());
    }
    Ok(())
}

/// `__op(kind, json, bytes)`: start one, its number.
pub(super) fn host_op(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let kind = arg_string(args, ctx)?;
    let json = arg_string(&args[1.min(args.len())..], ctx)?;
    let bad = |e: serde_json::Error| throw(e.to_string());
    let bytes = if args.get(2).is_some_and(|v| v.is_object()) { Some(buffer_arg(args, 2)?) } else { None };
    let id = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        let runtime = s.runtime.clone();
        let coming = |s: &State, id: usize| match s.host_body(id) {
            Some(HostBody::Coming(c)) => Ok(c.clone()),
            _ => Err(throw("unknown body")),
        };
        Ok::<u64, boa_engine::JsError>(match kind.as_str() {
            "fetch" => {
                let mut call: FetchCall = serde_json::from_str(&json).map_err(bad)?;
                count(&s.subrequests).map_err(throw)?;
                let body = match (call.body.take(), call.body_id, call.remote) {
                    (Some(text), ..) => Sent::Whole(Bytes::from(text)),
                    (None, Some(id), _) => Sent::Whole(s.host_body(id).ok_or_else(|| throw("unknown body"))?.plain().map_err(throw)?),
                    (None, None, Some(id)) => {
                        let (body, coding) = take_coming(s, id).map_err(throw)?;
                        let _in = runtime.enter();
                        Sent::Once(Some(match coding {
                            Some(coding) => through(body, Codec::decoder(coding).map_err(|e| throw(e.to_string()))?),
                            None => body,
                        }))
                    }
                    (None, None, None) => Sent::Whole(Bytes::new()),
                };
                let state = FetchState {
                    edge: s.edge.clone(),
                    snap: s.snap.clone(),
                    info: s.info.clone(),
                    name: s.name.clone(),
                    owner: s.owner.clone(),
                    depth: s.depth,
                    scope: s.cache_scope.clone(),
                    began: s.began,
                    subrequests: s.subrequests.clone(),
                    ahead: s.ops.ahead.clone(),
                    asking: s.ops.asking.clone(),
                };
                s.ops.start(&runtime, fetch(state, call, body))
            }
            "bodyText" | "bodyBytes" | "bodyKeep" | "bodyChunk" => {
                let call: BodyCall = serde_json::from_str(&json).map_err(bad)?;
                let from = coming(s, call.id)?;
                let read = s.ops.read.clone();
                let whose = s.whose();
                s.ops.start(&runtime, async move {
                    let mut from = from.lock().await;
                    let budget = |n: usize| {
                        if read.fetch_add(n, std::sync::atomic::Ordering::Relaxed) + n > READ_BUDGET {
                            return Err("too many body bytes read in one invocation".to_string());
                        }
                        Ok(())
                    };
                    if kind == "bodyChunk" {
                        return Ok(match from.chunk().await? {
                            Some(data) => Answer::Bytes(data),
                            None => Answer::Null,
                        });
                    }
                    let data = from.rest(&whose, budget).await?;
                    Ok(match kind.as_str() {
                        "bodyText" => Answer::Text(String::from_utf8_lossy(&data).into_owned()),
                        "bodyKeep" => Answer::Keep(data),
                        _ => Answer::Bytes(data),
                    })
                })
            }
            "bodyWrite" => {
                let call: BodyCall = serde_json::from_str(&json).map_err(bad)?;
                let to = s.ops.out.get(call.id).and_then(Clone::clone).ok_or_else(|| throw("the answer is over"))?;
                let data = bytes.ok_or_else(|| throw("expected an ArrayBuffer"))?;
                let counted = Written::count(&s.ops.written, data.len()).map_err(throw)?;
                s.ops.start(&runtime, async move {
                    // (nothing is what the end is said with)
                    if data.is_empty() {
                        return Ok(Answer::Null);
                    }
                    // (a visitor that reads nothing for so long is gone)
                    match tokio::time::timeout(WRITE_WAIT, to.send((Ok(data), Some(counted)))).await {
                        Ok(Ok(())) => Ok(Answer::Null),
                        _ => Err("the visitor is gone".to_string()),
                    }
                })
            }
            "tcpOpen" => {
                let call: super::tcp::Open = serde_json::from_str(&json).map_err(bad)?;
                count(&s.subrequests).map_err(throw)?;
                let (n, conn) = s.ops.conns.add().map_err(throw)?;
                s.ops.start(&runtime, conn.open(s.edge.clone(), call, n))
            }
            "tcpRead" | "tcpWrite" | "tcpFinish" | "tcpClose" | "tcpTls" => {
                let call: super::tcp::Of = serde_json::from_str(&json).map_err(bad)?;
                let conn = s.ops.conns.get(call.id).map_err(throw)?;
                match kind.as_str() {
                    "tcpRead" => s.ops.start(&runtime, conn.read()),
                    "tcpWrite" => {
                        let data = bytes.ok_or_else(|| throw("expected an ArrayBuffer"))?;
                        let counted = Written::count(&s.ops.written, data.len()).map_err(throw)?;
                        s.ops.start(&runtime, async move {
                            let _counted = counted;
                            conn.write(data).await
                        })
                    }
                    "tcpFinish" => s.ops.start(&runtime, conn.finish()),
                    "tcpClose" => s.ops.start(&runtime, conn.close()),
                    _ => s.ops.start(&runtime, conn.start_tls(s.edge.clone(), call.host)),
                }
            }
            _ => return Err(throw("unknown op")),
        })
    })?;
    Ok(JsValue::from(id as f64))
}

/// `__opCancel(id)`: end one; its promise is not answered.
pub(super) fn host_op_cancel(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.first().cloned().unwrap_or_default().to_number(ctx)? as u64;
    STATE.with_borrow_mut(|s| {
        if let Some(task) = s.as_mut().and_then(|s| s.ops.running.remove(&id)) {
            task.abort();
        }
    });
    Ok(JsValue::undefined())
}

/// `__timer(id, ms)`: have `I.fire(id)` called in `ms`; -1: not after all.
pub(super) fn host_timer(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.first().cloned().unwrap_or_default().to_number(ctx)? as u64;
    let ms = args.get(1).cloned().unwrap_or_default().to_number(ctx)?;
    STATE.with_borrow_mut(|s| {
        // (at the top level of a script there is no invocation to fire it in, as on Cloudflare)
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if let Some(at) = s.ops.timer_at.remove(&id) {
            s.ops.timers.remove(&(at, id));
        }
        if ms >= 0.0 {
            if s.ops.timers.len() >= MAX_TIMERS {
                return Err(throw("too many timers"));
            }
            let at = Instant::now() + Duration::from_millis(ms as u64);
            s.ops.timers.insert((at, id));
            s.ops.timer_at.insert(id, at);
        }
        Ok(JsValue::undefined())
    })
}

/// `__bodyDrop(id)`: the script reads no more of a body that is coming in.
pub(super) fn host_body_drop(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.first().cloned().unwrap_or_default().to_u32(ctx)? as usize;
    STATE.with_borrow_mut(|s| {
        if let Some(body) = s.as_mut().and_then(|s| s.host_body_mut(id)) {
            *body = HostBody::Gone;
        }
    });
    Ok(JsValue::undefined())
}

/// `__bodyEnd(id, whole)`: the end of an answer the script wrote; `whole`
/// false: it broke off, and so does what the visitor gets.
pub(super) fn host_body_end(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.first().cloned().unwrap_or_default().to_u32(ctx)? as usize;
    let whole = args.get(1).is_some_and(JsValue::to_boolean);
    STATE.with_borrow_mut(|s| {
        let Some(s) = s.as_mut() else { return };
        let Some(tx) = s.ops.out.get_mut(id).and_then(Option::take) else { return };
        if let Some(watcher) = s.ops.watchers.get_mut(id).and_then(Option::take) {
            watcher.abort();
        }
        // (what is left has its own time once the answer is out)
        if s.deliver.is_none() {
            s.go_on();
        }
        let end = if whole { Ok(OVER) } else { Err("the Worker's answer broke off".into()) };
        s.runtime.spawn(async move { tx.send((end, None)).await });
    });
    Ok(JsValue::undefined())
}

/// `__bodyOpen(length)`: a body of a `fetch()` that the script writes piece by
/// piece: the number to write to, and that of the body, in JSON. `length`: -1
/// for one that is not known.
pub(super) fn host_body_open(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let length = args.first().cloned().unwrap_or_default().to_number(ctx)?;
    STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        let (runtime, n) = (s.runtime.clone(), s.ops.out.len());
        let body = s.ops.open(&runtime, n, (length >= 0.0).then_some(length as u64));
        let id = s.push_body(Coming::new(body, None));
        Ok(JsString::from(format!("[{n},{id}]").as_str()).into())
    })
}

/// A body that is coming in, to go on somewhere else: it is gone for the script.
fn take_coming(s: &mut State, id: usize) -> Result<(Body, Option<Coding>), String> {
    let runtime = s.runtime.clone();
    let Some(HostBody::Coming(coming)) = s.host_body_mut(id).map(|b| std::mem::replace(b, HostBody::Gone)) else { return Err("unknown body".into()) };
    let mut coming = runtime.block_on(coming.lock());
    let body = coming.body.take().ok_or("the body was read already")?;
    Ok((body, coming.coding))
}

/// `__codec(format, compress)`: a codec, its number.
pub(super) fn host_codec(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let coding = Coding::of_format(&arg_string(args, ctx)?).ok_or_else(|| throw("unknown compression format"))?;
    let codec = if args.get(1).is_some_and(JsValue::to_boolean) { Codec::encoder(coding) } else { Codec::decoder(coding) }.map_err(|e| throw(e.to_string()))?;
    STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if s.ops.codecs.len() >= MAX_CODECS {
            return Err(throw("too many compression streams"));
        }
        s.ops.codecs.push(codec);
        Ok(JsValue::from((s.ops.codecs.len() - 1) as u32))
    })
}

/// `__codecPush(id, buffer, last)`: what comes out of it for that.
pub(super) fn host_codec_push(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.first().cloned().unwrap_or_default().to_u32(ctx)? as usize;
    let data = buffer_arg(args, 1)?;
    let last = args.get(2).is_some_and(JsValue::to_boolean);
    let out = STATE.with_borrow_mut(|s| {
        let codec = s.as_mut().and_then(|s| s.ops.codecs.get_mut(id)).ok_or_else(|| throw("unknown codec"))?;
        let mut out = Vec::new();
        for part in data.chunks(16 * 1024) {
            out.extend(codec.push(part, false).map_err(|_| throw("Decompression failed."))?);
            if out.len() > 2 * WORKER_BODY_LIMIT {
                return Err(throw("too much comes out of the compressed data at once"));
            }
        }
        if last {
            out.extend(codec.finish().map_err(|_| throw("Called close() on a decompression stream with incomplete data"))?);
        }
        Ok(out)
    })?;
    super::array_buffer(&out, ctx)
}

/// The body of a fetch handler's answer: what it is made of, and its
/// `Content-Encoding` made to fit.
#[derive(Deserialize)]
pub(super) struct OutBody {
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default, rename = "bodyId")]
    pub body_id: Option<usize>,
    #[serde(default)]
    pub remote: Option<usize>,
    /// The length of a streamed answer that has one (`FixedLengthStream`);
    /// -1 for one that has not; absent for an answer that is not streamed.
    #[serde(default)]
    pub stream: Option<i64>,
    /// "manual": the bytes are compressed already, whatever they look like.
    #[serde(default, rename = "encodeBody")]
    pub encode: String,
}

impl OutBody {
    /// The body for the visitor, compressed as `said` (the answer's
    /// `Content-Encoding`) has it: one that came that way goes on as it is,
    /// anything else is compressed here, as Cloudflare does.
    pub(super) fn take(&self, said: Option<&str>) -> Result<Body, String> {
        let wanted = said.and_then(Coding::of);
        // (what Cloudflare compresses in by itself)
        let made = wanted.filter(|c| matches!(c, Coding::Gzip | Coding::Brotli) && self.encode != "manual");
        STATE.with_borrow_mut(|s| {
            let s = s.as_mut().ok_or("no worker state")?;
            if let Some(length) = self.stream {
                let runtime = s.runtime.clone();
                let body = s.ops.open_answer(&runtime, u64::try_from(length).ok().filter(|_| made.is_none()));
                s.go_on();
                return Ok(match made {
                    Some(coding) => {
                        let _in = runtime.enter();
                        through(body, Codec::encoder(coding).map_err(|e| e.to_string())?)
                    }
                    None => body,
                });
            }
            if let Some(id) = self.remote {
                let runtime = s.runtime.clone();
                let (body, coding) = take_coming(s, id)?;
                if coding == wanted {
                    return Ok(body);
                }
                let _in = runtime.enter();
                let plain = match coding {
                    Some(coding) => through(body, Codec::decoder(coding).map_err(|e| e.to_string())?),
                    None => body,
                };
                return Ok(match made {
                    Some(coding) => through(plain, Codec::encoder(coding).map_err(|e| e.to_string())?),
                    None => plain,
                });
            }
            let (data, coding) = match (&self.body, self.body_id) {
                (Some(text), _) => (Bytes::from(text.clone()), None),
                (None, Some(id)) => match s.host_body(id) {
                    Some(HostBody::Whole(data, coding)) => (data.clone(), *coding),
                    // (one of an earlier request, kept in a global: its bytes are gone)
                    _ => return Err("the answer's body is not of this request".into()),
                },
                (None, None) => (Bytes::new(), None),
            };
            if coding == wanted || data.is_empty() {
                return Ok(full(data));
            }
            // a script that compressed it itself and did not say so (`encodeBody: "manual"`)
            if coding.is_none() && wanted == Some(Coding::Gzip) && data.starts_with(&[0x1f, 0x8b]) {
                return Ok(full(data));
            }
            let plain = HostBody::Whole(data, coding).plain()?;
            if plain.len() > WORKER_BODY_LIMIT {
                return Err("response body too large".into());
            }
            Ok(full(match made {
                Some(coding) => super::codec::encode(coding, &plain).map_err(|e| e.to_string())?,
                None => plain,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_counted_until_it_is_taken() {
        let all: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let held = || all.load(std::sync::atomic::Ordering::Relaxed);
        let (a, b) = (Written::count(&all, WRITTEN_BUDGET / 2).ok().unwrap(), Written::count(&all, WRITTEN_BUDGET / 2).ok().unwrap());
        assert!(Written::count(&all, 1).is_err());
        assert_eq!(held(), WRITTEN_BUDGET, "what was refused is not counted");
        drop(a);
        assert!(Written::count(&all, 1).is_ok());
        drop(b);
        assert_eq!(held(), 0);
    }

    /// What waits in a body's channel counts; what was taken out of it does
    /// not, however long its taker keeps it.
    #[tokio::test]
    async fn a_piece_counts_until_the_body_gives_it() {
        let all: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let held = || all.load(std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Piece>(2);
        let mut body = Piped { rx, length: None, over: false };
        for _ in 0..2 {
            tx.send((Ok(Bytes::from_static(b"abc")), Written::count(&all, 3).ok())).await.unwrap();
        }
        assert_eq!(held(), 6);
        let kept = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!((&kept[..], held()), (&b"abc"[..], 3));
        drop(body);
        assert_eq!(held(), 0, "a visitor who leaves takes what waits along");
    }

    #[test]
    fn another_origin_gets_no_credentials() {
        let mut headers: Vec<(String, String)> = ["Authorization", "cookie", "Proxy-Authorization", "accept"].iter().map(|n| (n.to_string(), "v".to_string())).collect();
        leave_behind(&mut headers);
        assert_eq!(headers, [("accept".to_string(), "v".to_string())]);
    }
}
