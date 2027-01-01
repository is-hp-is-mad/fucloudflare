//! WebSockets of Workers. A WebSocket is a byte pipe the host holds until the
//! script takes it (`accept()`) or hands it on as its answer:
//!
//! - One a script opened with `fetch()` (`Upgrade: websocket`) or
//!   `new WebSocket()`, handed on as it came: the edge joins the visitor's
//!   connection and that pipe (crate::edge::websocket::relay), and no
//!   script runs any more. That is how a Worker in front of a site lets the
//!   site's WebSockets through.
//! - One the script takes: a task here speaks the protocol on its end of the
//!   pipe, and the script gets its messages as events. The invocation goes on
//!   until all of these are closed, on a thread and in a context of its own,
//!   so a node has only so many of them ([`TAKEN`]).

use super::ops::Event;
use super::text::buffer_arg;
use super::{array_buffer, throw, STATE};
use bytes::Bytes;
use boa_engine::{Context, JsResult, JsString, JsValue};
use futures_util::{SinkExt, StreamExt};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::DuplexStream;
use super::room::{Place, Places};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;

/// The largest message, in and out (Cloudflare: 32 MiB).
const MESSAGE_LIMIT: usize = super::WORKER_BODY_LIMIT;
/// Bytes one WebSocket may have waiting to go out.
const QUEUE_LIMIT: usize = 2 * MESSAGE_LIMIT;
/// Bytes all WebSockets of one invocation may have waiting to go out.
const QUEUES_LIMIT: usize = 8 * MESSAGE_LIMIT;
/// KiB of messages that wait for the script at a time, over all its
/// WebSockets; the senders wait with more.
const INBOXES_KIB: usize = (4 * MESSAGE_LIMIT) >> 10;
/// Messages that wait for the script at a time; the sender waits with more.
const INBOX: usize = 32;
/// How long a script's WebSocket may live.
pub(super) const LIFE: Duration = Duration::from_secs(24 * 3600);
/// Bytes in the pipe between the edge and the script's end.
const PIPE: usize = 64 * 1024;
/// WebSockets one invocation may have.
const MAX_SOCKETS: usize = 64;

/// Invocations that keep WebSockets of their own open: half of those there
/// may be at a time, so that a node still answers requests.
static TAKEN: LazyLock<Places> = LazyLock::new(|| Places::new((super::max_concurrent_workers() / 2).max(8)));

pub(super) fn pipe() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(PIPE)
}

/// The Worker's end of the WebSocket it answered a visitor with, on that answer.
#[derive(Clone)]
pub struct Answered(Arc<Mutex<Option<DuplexStream>>>);

impl Answered {
    pub(super) fn new(end: DuplexStream) -> Self {
        Answered(Arc::new(Mutex::new(Some(end))))
    }

    pub fn take(&self) -> Option<DuplexStream> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

pub(super) enum Socket {
    /// Nobody has taken it yet; the part this end plays.
    Raw(DuplexStream, Role),
    Open { out: mpsc::UnboundedSender<Message>, queued: Arc<std::sync::atomic::AtomicUsize>, _task: Task },
    /// Handed on, or closed.
    Gone,
}

/// The task that talks for one; it ends with the invocation.
pub(super) struct Task(tokio::task::AbortHandle);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What an invocation has of them.
pub(super) struct Sockets {
    all: Vec<Socket>,
    slot: Option<Place>,
    /// Room for what waits for the script (see [`INBOXES_KIB`]).
    room: Arc<Semaphore>,
}

impl Default for Sockets {
    fn default() -> Self {
        Sockets { all: Vec::new(), slot: None, room: Arc::new(Semaphore::new(INBOXES_KIB)) }
    }
}

/// The room a message of `len` bytes takes, in KiB.
fn room_of(len: usize) -> u32 {
    u32::try_from((len >> 10) + 1).unwrap_or(u32::MAX).min(INBOXES_KIB as u32)
}

impl Sockets {
    pub(super) fn add(&mut self, end: DuplexStream, role: Role) -> Result<usize, String> {
        if self.all.len() >= MAX_SOCKETS {
            return Err("too many WebSockets in one invocation".into());
        }
        self.all.push(Socket::Raw(end, role));
        Ok(self.all.len() - 1)
    }

    pub(super) fn any_open(&self) -> bool {
        self.all.iter().any(|s| matches!(s, Socket::Open { .. }))
    }

    /// Hand on one that the script did not take.
    pub(super) fn hand_on(&mut self, id: usize) -> Result<DuplexStream, String> {
        let slot = self.all.get_mut(id).ok_or("unknown WebSocket")?;
        match std::mem::replace(slot, Socket::Gone) {
            Socket::Raw(end, _) => return Ok(end),
            other => *slot = other,
        }
        Err("the WebSocket was accepted by the Worker already, so it cannot be its answer".into())
    }
}

/// Something that happened to a WebSocket.
pub(super) enum Happened {
    Text(String),
    Bytes(Bytes),
    /// The other side closed it (or was gone: 1006, not clean).
    Closed(u16, String, bool),
}

/// A message on its way to the script, holding its place in the inbox and its room.
pub(super) struct News(pub usize, pub Happened, [Option<OwnedSemaphorePermit>; 2]);

async fn talk(id: usize, end: DuplexStream, role: Role, mut orders: mpsc::UnboundedReceiver<Message>, queued: Arc<std::sync::atomic::AtomicUsize>, room: Arc<Semaphore>, events: mpsc::UnboundedSender<Event>) {
    let config = WebSocketConfig::default().max_message_size(Some(MESSAGE_LIMIT)).max_frame_size(Some(MESSAGE_LIMIT));
    let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(end, role, Some(config)).await;
    let (mut to, mut from) = ws.split();
    let inbox = Arc::new(Semaphore::new(INBOX));
    let answer = tokio::sync::Notify::new();
    // (both at once: a side that only sends, or only reads, while the other
    // waits for it to do both would stand still for good)
    let sending = async {
        loop {
            tokio::select! {
                order = orders.recv() => {
                    let Some(message) = order else { return };
                    let size = message.len();
                    let closing = matches!(message, Message::Close(_));
                    if to.send(message).await.is_err() {
                        // (how it ended is heard on the other half)
                        break;
                    }
                    queued.fetch_sub(size, std::sync::atomic::Ordering::Relaxed);
                    if closing {
                        break;
                    }
                }
                // (a ping was answered, and that waits to go out)
                () = answer.notified() => { let _ = to.flush().await; }
            }
        }
        // (the other side says so too, or is given up on)
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    let hearing = async {
        loop {
            let place = inbox.clone().acquire_owned().await.ok();
            match from.next().await {
                Some(Ok(Message::Text(text))) => {
                    let room = room.clone().acquire_many_owned(room_of(text.len())).await.ok();
                    let _ = events.send(Event::Socket(News(id, Happened::Text(text.as_str().to_string()), [place, room])));
                }
                Some(Ok(Message::Binary(data))) => {
                    let room = room.clone().acquire_many_owned(room_of(data.len())).await.ok();
                    let _ = events.send(Event::Socket(News(id, Happened::Bytes(data), [place, room])));
                }
                Some(Ok(Message::Close(frame))) => {
                    return Some(frame.map_or((1005, String::new(), true), |f| (f.code.into(), f.reason.as_str().to_string(), true)));
                }
                Some(Ok(_)) => answer.notify_one(),
                Some(Err(_)) | None => return None,
            }
        }
    };
    let closed = tokio::select! {
        closed = hearing => closed,
        () = sending => None,
    };
    let _ = to.flush().await;
    let (code, reason, clean) = closed.unwrap_or((1006, "WebSocket disconnected without sending Close frame.".into(), false));
    let _ = to.close().await;
    let _ = events.send(Event::Socket(News(id, Happened::Closed(code, reason, clean), [None, None])));
}

/// `__socketPair()`: a pipe between the script and its visitor: the number of
/// the script's end; the visitor's is the next one.
pub(super) fn host_socket_pair(_: &JsValue, _: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let (ours, theirs) = pipe();
    STATE.with_borrow_mut(|s| {
        let sockets = &mut s.as_mut().ok_or_else(|| throw("no worker state"))?.ops.sockets;
        let id = sockets.add(ours, Role::Server).map_err(throw)?;
        sockets.add(theirs, Role::Client).map_err(throw)?;
        Ok(JsValue::from(id as u32))
    })
}

fn id_arg(args: &[JsValue], ctx: &mut Context) -> JsResult<usize> {
    Ok(args.first().cloned().unwrap_or_default().to_u32(ctx)? as usize)
}

/// `__socketOpen(id)`: the script takes it: its messages come as events from now on.
pub(super) fn host_socket_open(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = id_arg(args, ctx)?;
    STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if s.ops.sockets.slot.is_none() {
            s.ops.sockets.slot = Some(TAKEN.take_now(&s.whose(), &s.name).ok_or_else(|| throw("too many WebSockets are open in Workers of this node"))?);
        }
        let (events, room) = (s.ops.events(), s.ops.sockets.room.clone());
        let slot = s.ops.sockets.all.get_mut(id).ok_or_else(|| throw("unknown WebSocket"))?;
        let Socket::Raw(end, role) = std::mem::replace(slot, Socket::Gone) else { return Err(throw("the WebSocket is not there to accept")) };
        let (out, orders) = mpsc::unbounded_channel();
        let queued: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let task = s.runtime.spawn(talk(id, end, role, orders, queued.clone(), room, events)).abort_handle();
        *slot = Socket::Open { out, queued, _task: Task(task) };
        // (one taken before the answer lives on from there, see `State::go_on`)
        if s.deliver.is_none() {
            s.go_on();
        }
        Ok(JsValue::undefined())
    })
}

fn order(id: usize, message: Message) -> JsResult<JsValue> {
    STATE.with_borrow(|s| {
        let all = s.as_ref().map_or(&[][..], |s| &s.ops.sockets.all);
        let Some(Socket::Open { out, queued, .. }) = all.get(id) else { return Err(throw("Can't call WebSocket send() after close().")) };
        let size = message.len();
        // (only this thread adds to it)
        let waits = queued.load(std::sync::atomic::Ordering::Relaxed);
        let waiting = |s: &Socket| if let Socket::Open { queued, .. } = s { queued.load(std::sync::atomic::Ordering::Relaxed) } else { 0 };
        let over = || waits + size > QUEUE_LIMIT || all.iter().map(waiting).sum::<usize>() + size > QUEUES_LIMIT;
        if !matches!(message, Message::Close(_)) && (size > MESSAGE_LIMIT || over()) {
            return Err(throw("too much waits to be sent on this WebSocket"));
        }
        queued.fetch_add(size, std::sync::atomic::Ordering::Relaxed);
        // (one that is gone already is heard of as an event)
        let _ = out.send(message);
        Ok(JsValue::undefined())
    })
}

/// `__socketSend(id, text or ArrayBuffer)`.
pub(super) fn host_socket_send(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = id_arg(args, ctx)?;
    let message = match args.get(1) {
        Some(v) if v.is_object() => Message::Binary(buffer_arg(args, 1)?.into()),
        v => Message::Text(v.cloned().unwrap_or_default().to_string(ctx)?.to_std_string_lossy().into()),
    };
    order(id, message)
}

/// `__socketClose(id, code, reason)`; a code of 0: none.
pub(super) fn host_socket_close(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = id_arg(args, ctx)?;
    let code = args.get(1).cloned().unwrap_or_default().to_u32(ctx)?;
    let reason = args.get(2).cloned().unwrap_or_default().to_string(ctx)?.to_std_string_lossy();
    let frame = (code != 0).then(|| CloseFrame { code: CloseCode::from(code as u16), reason: reason.into() });
    order(id, Message::Close(frame))
}

/// The arguments of the prelude's `socket` hook for an event; one that closes
/// the last WebSocket starts the time after the answer.
pub(super) fn arguments(news: News, ctx: &mut Context) -> JsResult<Vec<JsValue>> {
    let News(id, happened, _place) = news;
    let mut out = vec![JsValue::from(id as u32)];
    match happened {
        Happened::Text(text) => {
            out.push(JsString::from(text.as_str()).into());
            super::mem::apart(|| drop(text));
        }
        Happened::Bytes(data) => {
            out.push(array_buffer(&data, ctx)?);
            super::mem::apart(|| drop(data));
        }
        Happened::Closed(code, reason, clean) => {
            STATE.with_borrow_mut(|s| {
                let Some(s) = s.as_mut() else { return };
                if let Some(slot) = s.ops.sockets.all.get_mut(id) {
                    *slot = Socket::Gone;
                }
                if !s.ops.sockets.any_open() && s.deliver.is_none() {
                    s.go_on();
                }
            });
            out.extend([JsValue::null(), JsValue::from(u32::from(code)), JsString::from(reason.as_str()).into(), clean.into()]);
        }
    }
    Ok(out)
}
