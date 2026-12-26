//! `HTMLRewriter` (`js/html.js`) on `lol_html`, the library Cloudflare's own
//! runtime has it from.
//!
//! `lol_html` calls its handlers in the middle of `write()` and wants them
//! done when they return. A script's handler may be `async`: it has to run on
//! the script's thread, between the jobs of that thread, and may take any
//! time. So each rewriter runs on a small thread of its own that is used as a
//! coroutine: at any moment either the script's thread runs or the
//! rewriter's, never both. The script gives an [`Order`] (a piece of the
//! page, "go on") and waits, the rewriter runs up to where it needs something
//! ([`Said`]: more input, a handler, a piece of a stream to put in) and waits
//! in turn, as long as the script likes ([`Rewriter::order`], [`Fiber::say`]).
//!
//! - The script's thread only waits while `lol_html` works on what it was
//!   given, never for anything a script does: there is nothing to deadlock
//!   on. The processor time of that counts as the script's (`cpu::charge`).
//! - A [`Rewriter`] belongs to its invocation (`Ops`). However that ends, the
//!   rewriter is dropped with it, its thread finds the channel closed where
//!   it waits, and ends.
//! - While a handler runs, the rewriter's thread stands still inside
//!   `lol_html`'s call of it, and the script works on the very element there
//!   ([`Lent`]), so what `getAttribute` says after `setAttribute`, which names
//!   are refused, and what `replace` does to an earlier `append` are
//!   `lol_html`'s own answers.
//! - What comes out is taken in pieces of about [`PIECE`], and `lol_html` may
//!   keep no more than [`MEMORY`] of a page: a page of any size goes through.

use super::text::{buffer_arg, string_arg};
use super::{array_buffer, cpu, throw, STATE};
use boa_engine::{Context, JsResult, JsString, JsValue};
use lol_html::html_content::{Comment, ContentType, Doctype, DocumentEnd, EndTag, StreamingHandler, StreamingHandlerSink, TextChunk};
use lol_html::send::{DocumentContentHandlers, Element, ElementContentHandlers, HtmlRewriter, Settings};
use lol_html::{AsciiCompatibleEncoding, HandlerResult, MemorySettings, OutputSink, Selector};
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// What `lol_html` may keep of a page at a time (a tag that has begun and not
/// ended, the elements that are open), as on Cloudflare.
const MEMORY: usize = 3 * 1024 * 1024;
/// So much output is handed on before more is made.
const PIECE: usize = 64 * 1024;
/// How long to look out for the other thread before going to sleep.
const SOON: Duration = Duration::from_micros(20);
/// Rewriters one invocation may have at work at a time, and the whole node.
const MAX_REWRITERS: usize = 128;
const MAX_THREADS: usize = 2048;
/// What a selector may be long, and how many `(` it may have: `:not(…)` may
/// be inside `:not(…)`, and each takes some kilobytes of the stack to read. A
/// stack that overflows takes the whole process with it.
const MAX_SELECTOR: usize = 64 * 1024;
const MAX_BRACKETS: usize = 64;

/// The rewriters' threads there are.
static THREADS: AtomicUsize = AtomicUsize::new(0);

/// What the script tells the rewriter to go on with.
enum Order {
    /// The next piece of the page.
    Input(Vec<u8>),
    /// The page is over.
    End,
    /// The handler is done, or the output taken.
    Go,
    /// The next piece of the stream it asked for.
    Piece(Vec<u8>),
    /// That stream is over.
    PieceEnd,
}

/// Why the rewriter waits.
enum Said {
    Hungry,
    /// There is output to take before it goes on.
    Full,
    /// Handler `.0` (see [`Which`]) is to run, on this.
    Call(u32, Lent),
    /// The next piece of the script's stream of this number.
    Want(u32),
    /// The page is through.
    Ended,
    Failed(String),
}

/// Which handler a call is for: its place in what the script registered
/// (for an end tag, the number the script gave it) times eight, plus this.
#[repr(u32)]
#[derive(Clone, Copy)]
enum Which {
    Element = 0,
    Comments = 1,
    Text = 2,
    EndTag = 3,
    Doctype = 4,
    DocComments = 5,
    DocText = 6,
    DocEnd = 7,
}

fn code(i: usize, which: Which) -> u32 {
    i as u32 * 8 + which as u32
}

/// What a handler works on. It lives in the stack of the rewriter's thread,
/// inside the call of the handler.
#[derive(Clone, Copy)]
enum Lent {
    Element(*mut Element<'static, 'static>),
    EndTag(*mut EndTag<'static>),
    Text(*mut TextChunk<'static>),
    Comment(*mut Comment<'static>),
    Doctype(*mut Doctype<'static>),
    End(*mut DocumentEnd<'static>),
}

// SAFETY: the pointer is only used while the rewriter's thread waits in
// `Fiber::call`, which made it from the `&mut` it was given and touches that
// no more until the script's thread has given its next order. That order, or
// the end of the `Rewriter`, takes the pointer away first (`Rewriter::order`),
// and both are handed over through a channel, so all either thread did
// happened before the other goes on: one mutable borrow, lent to another
// thread and given back. What is behind it is bound to no thread
// (`lol_html::send::HtmlRewriter`, which owns all of it, is `Send`).
unsafe impl Send for Lent {}

/// The rewriter's side: what its thread, and `lol_html`'s handlers on it, hold.
struct Fiber {
    orders: Mutex<Receiver<Order>>,
    said: Sender<(Said, Duration)>,
    out: Arc<Mutex<Vec<u8>>>,
    /// Processor time of this thread when it last went on, in nanoseconds.
    since: AtomicU64,
    /// A handler is running: whatever is called now is called by the script's thread.
    lent: AtomicBool,
    /// The script is gone.
    over: AtomicBool,
}

/// Wait for what the other thread says. That mostly comes within
/// microseconds, and to be woken for it takes many more: so look for it a
/// moment first, giving way to whoever wants the processor.
fn hear<T>(from: &Receiver<T>) -> Option<T> {
    let began = Instant::now();
    loop {
        match from.try_recv() {
            Ok(said) => return Some(said),
            Err(TryRecvError::Disconnected) => return None,
            Err(TryRecvError::Empty) if began.elapsed() > SOON => return from.recv().ok(),
            Err(TryRecvError::Empty) => std::thread::yield_now(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn gone() -> Box<dyn std::error::Error + Send + Sync> {
    "the script has stopped".into()
}

impl Fiber {
    /// Wait for the first order.
    fn begin(&self) -> Option<Order> {
        let order = hear(&lock(&self.orders));
        self.since.store(cpu::thread_nanos(), Ordering::Relaxed);
        order
    }

    /// Tell the script, and wait for what it says; `None`: it is gone.
    fn say(&self, what: Said) -> Option<Order> {
        if self.over.load(Ordering::Relaxed) {
            return None;
        }
        self.tell(what);
        let order = self.begin();
        if order.is_none() {
            self.over.store(true, Ordering::Relaxed);
        }
        order
    }

    fn tell(&self, what: Said) {
        let spent = cpu::thread_nanos().saturating_sub(self.since.load(Ordering::Relaxed));
        let _ = self.said.send((what, Duration::from_nanos(spent)));
    }

    /// Have the script's handler run on `what`.
    fn call(&self, code: u32, what: Lent) -> HandlerResult {
        self.lent.store(true, Ordering::Relaxed);
        let order = self.say(Said::Call(code, what));
        self.lent.store(false, Ordering::Relaxed);
        match order {
            Some(Order::Go) => Ok(()),
            _ => Err(gone()),
        }
    }
}

struct Out(Arc<Fiber>);

impl OutputSink for Out {
    fn handle_chunk(&mut self, chunk: &[u8]) {
        let fiber = &self.0;
        if chunk.is_empty() || fiber.over.load(Ordering::Relaxed) {
            return;
        }
        let full = {
            let mut out = lock(&fiber.out);
            out.extend_from_slice(chunk);
            out.len() >= PIECE
        };
        // (`append` of the document's end writes at once, from the script's thread)
        if full && !fiber.lent.load(Ordering::Relaxed) {
            let _ = fiber.say(Said::Full);
        }
    }
}

/// A stream of the script's put into the page: read when its place comes.
struct Stream {
    fiber: Arc<Fiber>,
    n: u32,
    kind: ContentType,
}

impl StreamingHandler for Stream {
    fn write_all(self: Box<Self>, sink: &mut StreamingHandlerSink<'_>) -> HandlerResult {
        loop {
            match self.fiber.say(Said::Want(self.n)) {
                Some(Order::Piece(data)) => sink.write_utf8_chunk(&data, self.kind)?,
                Some(Order::PieceEnd) => return Ok(()),
                _ => return Err(gone()),
            }
        }
    }
}

/// What a script registered: for each selector and each `onDocument()`, the
/// kinds of handlers it has.
#[derive(Deserialize)]
struct Handlers {
    charset: String,
    on: Vec<(String, u8)>,
    doc: Vec<u8>,
}

fn selector(text: &str) -> Result<Selector, String> {
    if text.len() > MAX_SELECTOR || text.bytes().filter(|b| *b == b'(').count() > MAX_BRACKETS {
        return Err("The selector is too long.".into());
    }
    text.parse().map_err(|e: lol_html::errors::SelectorError| e.to_string())
}

fn encoding(label: &str) -> Result<AsciiCompatibleEncoding, String> {
    let known = encoding_rs::Encoding::for_label_no_replacement(label.as_bytes()).ok_or("Unknown character encoding has been provided.")?;
    AsciiCompatibleEncoding::new(known).ok_or_else(|| "Expected ASCII-compatible encoding.".into())
}

fn settings(handlers: &Handlers, encoding: AsciiCompatibleEncoding, fiber: &Arc<Fiber>) -> Result<Settings<'static, 'static>, String> {
    let mut settings = Settings::new_send().with_encoding(encoding).with_memory_settings(MemorySettings::new().with_max_allowed_memory_usage(MEMORY));
    // (a pointer to the same thing, the lifetimes left out: see `Lent`)
    for (i, (text, kinds)) in handlers.on.iter().enumerate() {
        let mut on = ElementContentHandlers::default();
        if kinds & 1 != 0 {
            let fiber = fiber.clone();
            on = on.element(move |x: &mut Element<'_, '_>| fiber.call(code(i, Which::Element), Lent::Element((x as *mut Element<'_, '_>).cast())));
        }
        if kinds & 2 != 0 {
            let fiber = fiber.clone();
            on = on.comments(move |x: &mut Comment<'_>| fiber.call(code(i, Which::Comments), Lent::Comment((x as *mut Comment<'_>).cast())));
        }
        if kinds & 4 != 0 {
            let fiber = fiber.clone();
            on = on.text(move |x: &mut TextChunk<'_>| fiber.call(code(i, Which::Text), Lent::Text((x as *mut TextChunk<'_>).cast())));
        }
        settings = settings.append_element_content_handler((Cow::Owned(selector(text)?), on));
    }
    for (i, kinds) in handlers.doc.iter().enumerate() {
        let mut on = DocumentContentHandlers::default();
        if kinds & 1 != 0 {
            let fiber = fiber.clone();
            on = on.doctype(move |x: &mut Doctype<'_>| fiber.call(code(i, Which::Doctype), Lent::Doctype((x as *mut Doctype<'_>).cast())));
        }
        if kinds & 2 != 0 {
            let fiber = fiber.clone();
            on = on.comments(move |x: &mut Comment<'_>| fiber.call(code(i, Which::DocComments), Lent::Comment((x as *mut Comment<'_>).cast())));
        }
        if kinds & 4 != 0 {
            let fiber = fiber.clone();
            on = on.text(move |x: &mut TextChunk<'_>| fiber.call(code(i, Which::DocText), Lent::Text((x as *mut TextChunk<'_>).cast())));
        }
        if kinds & 8 != 0 {
            let fiber = fiber.clone();
            on = on.end(move |x: &mut DocumentEnd<'_>| fiber.call(code(i, Which::DocEnd), Lent::End((x as *mut DocumentEnd<'_>).cast())));
        }
        settings = settings.append_document_content_handler(on);
    }
    Ok(settings)
}

/// The rewriter's thread, start to end.
fn rewrite(settings: Settings<'static, 'static>, fiber: &Arc<Fiber>) {
    let mut rewriter = HtmlRewriter::new(settings, Out(fiber.clone()));
    let mut order = fiber.begin();
    let done = loop {
        match order {
            Some(Order::Input(data)) => {
                if let Err(e) = rewriter.write(&data) {
                    break Err(e);
                }
                drop(data);
                order = fiber.say(Said::Hungry);
            }
            Some(Order::End) => break rewriter.end(),
            _ => return,
        }
    };
    if !fiber.over.load(Ordering::Relaxed) {
        fiber.tell(done.map_or_else(|e| Said::Failed(e.to_string()), |()| Said::Ended));
    }
}

/// Counts a thread for as long as it is there.
struct Counted;

impl Counted {
    fn new() -> Option<Counted> {
        let there = THREADS.fetch_add(1, Ordering::Relaxed);
        let counted = Counted;
        (there < MAX_THREADS).then_some(counted)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        THREADS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The script's side of a rewriter.
pub(super) struct Rewriter {
    orders: Sender<Order>,
    said: Receiver<(Said, Duration)>,
    /// (weak: both channels end with the rewriter's thread, however that ends)
    fiber: Weak<Fiber>,
    out: Arc<Mutex<Vec<u8>>>,
    /// What the running handler works on.
    lent: Option<Lent>,
}

impl Rewriter {
    fn open(handlers: &Handlers) -> Result<Rewriter, String> {
        let encoding = encoding(&handlers.charset)?;
        let (orders, to_do) = channel();
        let (say, said) = channel();
        let fiber = Arc::new(Fiber {
            orders: Mutex::new(to_do),
            said: say,
            out: Arc::default(),
            since: AtomicU64::new(0),
            lent: AtomicBool::new(false),
            over: AtomicBool::new(false),
        });
        let settings = settings(handlers, encoding, &fiber)?;
        let counted = Counted::new().ok_or("Too many HTMLRewriters are at work.")?;
        let (ours, out) = (Arc::downgrade(&fiber), fiber.out.clone());
        std::thread::Builder::new()
            .name("html-rewriter".into())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let _counted = counted;
                rewrite(settings, &fiber);
            })
            .map_err(|e| format!("The HTMLRewriter did not start: {e}"))?;
        Ok(Rewriter { orders, said, fiber: ours, out, lent: None })
    }

    /// Let the rewriter go on with that until it needs something again.
    fn order(&mut self, order: Order) -> Said {
        // (before the other thread moves: the handler's element is its own again)
        self.lent = None;
        if self.orders.send(order).is_err() {
            return Said::Failed("The rewriter has ended.".into());
        }
        // (closed without a word: it panicked)
        let Some((said, spent)) = hear(&self.said) else { return Said::Failed("The rewriter broke down.".into()) };
        cpu::charge(spent);
        if let Said::Call(_, lent) = said {
            self.lent = Some(lent);
        }
        said
    }
}

fn number(args: &[JsValue], i: usize) -> f64 {
    args.get(i).and_then(JsValue::as_number).unwrap_or(-1.0)
}

fn js_text(text: impl AsRef<str>) -> JsValue {
    JsString::from(text.as_ref()).into()
}

fn with<T>(args: &[JsValue], f: impl FnOnce(&mut Rewriter) -> T) -> JsResult<T> {
    let id = number(args, 0) as u64;
    STATE.with_borrow_mut(|s| s.as_mut().and_then(|s| s.ops.rewriters.get_mut(&id)).map(f)).ok_or_else(|| throw("unknown HTMLRewriter"))
}

/// `__htmlSelector(text)`: what is wrong with a selector, or undefined.
pub(super) fn host_html_selector(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = string_arg(args, 0, ctx)?.to_std_string_lossy();
    Ok(selector(&text).map_or_else(js_text, |_| JsValue::undefined()))
}

/// `__htmlOpen(json)`: a rewriter with those [`Handlers`]: its number, or why there is none.
pub(super) fn host_html_open(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    // (never used again, so that one left over from an earlier invocation in a kept context names nothing)
    static LAST: AtomicU64 = AtomicU64::new(0);
    let handlers: Handlers = serde_json::from_str(&string_arg(args, 0, ctx)?.to_std_string_lossy()).map_err(|e| throw(e.to_string()))?;
    STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if s.ops.rewriters.len() >= MAX_REWRITERS {
            return Ok(js_text("Too many HTMLRewriters are at work in this request."));
        }
        Ok(match Rewriter::open(&handlers) {
            Ok(rewriter) => {
                let id = LAST.fetch_add(1, Ordering::Relaxed) + 1;
                s.ops.rewriters.insert(id, rewriter);
                JsValue::from(id as f64)
            }
            Err(why) => js_text(why),
        })
    })
}

/// `__htmlRun(id, order, buffer)`: let it go on: 0 as it is, 1 with a piece
/// of the page, 2 with its end, 3 with a piece of the stream it asked for, 4
/// with the end of that. What it needs then: -1 more of the page, -2 its
/// output taken, -3 nothing, it is through; -10 - n a piece of stream n;
/// from 0 on the handler to call ([`code`]); a string: what went wrong.
pub(super) fn host_html_run(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let order = match number(args, 1) as i32 {
        0 => Order::Go,
        1 => Order::Input(buffer_arg(args, 2)?),
        2 => Order::End,
        3 => Order::Piece(buffer_arg(args, 2)?),
        _ => Order::PieceEnd,
    };
    let said = with(args, |r| r.order(order))?;
    Ok(match said {
        Said::Hungry => JsValue::from(-1),
        Said::Full => JsValue::from(-2),
        Said::Ended => JsValue::from(-3),
        Said::Want(n) => JsValue::from(-10.0 - f64::from(n)),
        Said::Call(code, _) => JsValue::from(code),
        Said::Failed(why) => js_text(why),
    })
}

/// `__htmlOut(id)`: what has come out since it was last asked, or null.
pub(super) fn host_html_out(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let out = with(args, |r| std::mem::take(&mut *lock(&r.out)))?;
    if out.is_empty() {
        return Ok(JsValue::null());
    }
    array_buffer(&out, ctx)
}

/// `__htmlClose(id)`: it is not needed any more.
pub(super) fn host_html_close(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let id = number(args, 0) as u64;
    let closed = STATE.with_borrow_mut(|s| s.as_mut().and_then(|s| s.ops.rewriters.remove(&id)));
    drop(closed);
    Ok(JsValue::undefined())
}

/// What a script puts into the page: text, or a stream of its own by number.
enum Content {
    Text(String),
    Stream(u32),
}

/// `before`, `after`, … of a token, for text and for a stream.
macro_rules! put {
    ($x:ident, $fiber:ident, $content:ident, $kind:ident, $text:ident, $stream:ident) => {
        match $content {
            Content::Text(text) => $x.$text(&text, $kind),
            Content::Stream(n) => $x.$stream(Box::new(Stream { fiber: $fiber, n, kind: $kind })),
        }
    };
}

/// `__htmlToken(id, what, a, b)`: read or change what the running handler
/// works on. A change that is refused answers why, as a string.
pub(super) fn host_html_token(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let what = string_arg(args, 1, ctx)?.to_std_string_lossy();
    let b = args.get(3).cloned().unwrap_or_default();
    let html = b.to_boolean();
    let second = if b.is_string() { b.to_string(ctx)?.to_std_string_lossy() } else { String::new() };
    let content = match args.get(2) {
        Some(v) if v.is_number() => Content::Stream(number(args, 2) as u32),
        Some(v) if !v.is_undefined() => Content::Text(v.to_string(ctx)?.to_std_string_lossy()),
        _ => Content::Text(String::new()),
    };
    with(args, |r| {
        // (js/html.js refuses a token whose handler has ended; there is none here then either)
        let lent = r.lent.ok_or_else(|| throw("no handler is running"))?;
        let fiber = r.fiber.upgrade().ok_or_else(|| throw("the rewriter has ended"))?;
        token(lent, fiber, &what, content, &second, html).ok_or_else(|| throw("no such step"))
    })?
}

fn token(lent: Lent, fiber: Arc<Fiber>, what: &str, content: Content, second: &str, html: bool) -> Option<JsValue> {
    let kind = if html { ContentType::Html } else { ContentType::Text };
    let named = match &content {
        Content::Text(text) => text.as_str(),
        Content::Stream(_) => "",
    };
    let or_null = |v: Option<String>| v.map_or(JsValue::null(), js_text);
    let refused = |e: String| js_text(e);
    let nothing = JsValue::undefined();
    match lent {
        Lent::Element(x) => {
            // SAFETY: see `Lent`; this is the only reference made of it, and it ends with this call.
            let x = unsafe { &mut *x };
            match what {
                "name" => return Some(js_text(x.tag_name())),
                "setName" => return Some(x.set_tag_name(named).map_or_else(|e| refused(e.to_string()), |()| nothing)),
                "space" => return Some(js_text(x.namespace_uri())),
                "removed" => return Some(x.removed().into()),
                "list" => {
                    let list: Vec<(String, String)> = x.attributes().iter().map(|a| (a.name(), a.value())).collect();
                    return Some(js_text(serde_json::json!(list).to_string()));
                }
                "get" => return Some(or_null(x.get_attribute(named))),
                "has" => return Some(x.has_attribute(named).into()),
                "set" => return Some(x.set_attribute(named, second).map_or_else(|e| refused(e.to_string()), |()| nothing)),
                "unset" => x.remove_attribute(named),
                "before" => put!(x, fiber, content, kind, before, streaming_before),
                "after" => put!(x, fiber, content, kind, after, streaming_after),
                "prepend" => put!(x, fiber, content, kind, prepend, streaming_prepend),
                "append" => put!(x, fiber, content, kind, append, streaming_append),
                "replace" => put!(x, fiber, content, kind, replace, streaming_replace),
                "inner" => put!(x, fiber, content, kind, set_inner_content, streaming_set_inner_content),
                "remove" => x.remove(),
                "unwrap" => x.remove_and_keep_content(),
                "onEnd" => {
                    let Content::Stream(n) = content else { return None };
                    let Some(handlers) = x.end_tag_handlers() else { return Some(js_text("No end tag.")) };
                    // (the last one given is the one that runs, as on Cloudflare)
                    handlers.clear();
                    handlers.push(Box::new(move |x: &mut EndTag<'_>| fiber.call(code(n as usize, Which::EndTag), Lent::EndTag((x as *mut EndTag<'_>).cast()))));
                }
                _ => return None,
            }
        }
        Lent::EndTag(x) => {
            // SAFETY: as above.
            let x = unsafe { &mut *x };
            match what {
                "name" => return Some(js_text(x.name())),
                "setName" => x.set_name(named),
                "before" => put!(x, fiber, content, kind, before, streaming_before),
                "after" => put!(x, fiber, content, kind, after, streaming_after),
                "remove" => x.remove(),
                _ => return None,
            }
        }
        Lent::Text(x) => {
            // SAFETY: as above.
            let x = unsafe { &mut *x };
            match what {
                "text" => return Some(js_text(x.as_str())),
                "last" => return Some(x.last_in_text_node().into()),
                "removed" => return Some(x.removed().into()),
                "before" => put!(x, fiber, content, kind, before, streaming_before),
                "after" => put!(x, fiber, content, kind, after, streaming_after),
                "replace" => put!(x, fiber, content, kind, replace, streaming_replace),
                "remove" => x.remove(),
                _ => return None,
            }
        }
        Lent::Comment(x) => {
            // SAFETY: as above.
            let x = unsafe { &mut *x };
            match what {
                "text" => return Some(js_text(x.text())),
                "setText" => return Some(x.set_text(named).map_or_else(|e| refused(e.to_string()), |()| nothing)),
                "removed" => return Some(x.removed().into()),
                "before" => put!(x, fiber, content, kind, before, streaming_before),
                "after" => put!(x, fiber, content, kind, after, streaming_after),
                "replace" => put!(x, fiber, content, kind, replace, streaming_replace),
                "remove" => x.remove(),
                _ => return None,
            }
        }
        Lent::Doctype(x) => {
            // SAFETY: as above.
            let x = unsafe { &mut *x };
            return Some(match what {
                "name" => or_null(x.name()),
                "publicId" => or_null(x.public_id()),
                "systemId" => or_null(x.system_id()),
                _ => return None,
            });
        }
        Lent::End(x) => {
            // SAFETY: as above.
            let x = unsafe { &mut *x };
            match (what, content) {
                ("append", Content::Text(text)) => x.append(&text, kind),
                _ => return None,
            }
        }
    }
    Some(nothing)
}

/// The rewriters' threads there are, for the tests.
#[cfg(test)]
pub(super) fn threads() -> usize {
    THREADS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All that comes out of `page` for a rewriter with one selector, whose handler does nothing.
    fn through(selector: &str, page: &[u8]) -> (usize, String) {
        let mut r = Rewriter::open(&Handlers { charset: "utf-8".into(), on: vec![(selector.into(), 1)], doc: vec![] }).unwrap();
        let (mut calls, mut said) = (0, r.order(Order::Input(page.to_vec())));
        loop {
            said = match said {
                Said::Hungry => r.order(Order::End),
                Said::Call(..) => {
                    calls += 1;
                    r.order(Order::Go)
                }
                Said::Ended => return (calls, String::from_utf8_lossy(&lock(&r.out)).into_owned()),
                Said::Full | Said::Want(_) => r.order(Order::Go),
                Said::Failed(why) => panic!("{why}"),
            };
        }
    }

    #[test]
    fn a_selector_as_deep_as_it_may_be_fits_the_stack() {
        let deep = |n: usize| format!("{}p{}", ":not(".repeat(n), ")".repeat(n));
        assert_eq!(through(&deep(2), b"<p>a</p><b>c</b>"), (1, "<p>a</p><b>c</b>".into()));
        assert_eq!(through(&deep(MAX_BRACKETS), b"<p>a</p><b>c</b>").0, 1);
        assert_eq!(selector(&deep(MAX_BRACKETS + 1)).err().as_deref(), Some("The selector is too long."));
        // (blocks of other kinds, one in another, are read without the stack)
        assert!(selector(&"[".repeat(MAX_SELECTOR)).is_err() && selector(&format!("p{}", "{[".repeat(MAX_SELECTOR / 4))).is_err());
        assert_eq!(selector("p >").err().as_deref(), Some("Dangling combinator in selector."));
        assert!(encoding("utf-16le").is_err() && encoding("nonsense").is_err() && encoding("gbk").is_ok());
    }

    #[test]
    fn what_a_token_is_not_asked_is_refused() {
        let mut r = Rewriter::open(&Handlers { charset: "utf-8".into(), on: vec![("p".into(), 1)], doc: vec![] }).unwrap();
        assert!(matches!(r.order(Order::Input(b"<p>x".to_vec())), Said::Call(0, _)));
        let lent = r.lent.unwrap();
        assert!(token(lent, r.fiber.upgrade().unwrap(), "name", Content::Text(String::new()), "", false).is_some());
        assert!(token(lent, r.fiber.upgrade().unwrap(), "publicId", Content::Text(String::new()), "", false).is_none());
        // an order that does not fit the place stops the rewriter
        assert!(matches!(r.order(Order::PieceEnd), Said::Failed(_)));
        assert!(r.lent.is_none());
        assert!(matches!(r.order(Order::Go), Said::Failed(_)));
    }
}
