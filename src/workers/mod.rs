//! Workers: user JavaScript executed at the edge (Boa engine).
//!
//! Every invocation (a request, an email, a cron tick) gets a fresh JS
//! context on a blocking thread; see [`invoke`] for why nothing is reused.
//! The Fetch API lives in `prelude.js`; this module provides the host
//! functions under it and converts between HTTP and the JSON the prelude
//! speaks. Bodies cross the boundary as host-side byte buffers, so binary
//! payloads pass through untouched. What takes time beside the script
//! (`fetch`, timers, bodies on their way in and out) is in [`ops`].
//!
//! Scripts use the Cloudflare shapes:
//! `export default { async fetch(request, env, ctx) { ... } }` or
//! `addEventListener("fetch", event => event.respondWith(...))`, as one file
//! (`upload` takes wrangler's multipart form with a single module).

pub mod analytics_engine;
pub mod auth_service;
pub mod codec;
pub mod cpu;
pub mod cron;
pub mod crypto;
pub mod db;
pub mod domains;
mod html;
pub mod hyperdrive;
mod isolate;
pub mod kv;
mod mem;
mod modules;
mod ops;
pub mod room;
pub mod services;
pub mod snippets;
pub mod sockets;
mod tcp;
pub mod quota;
pub mod text;
pub mod upload;
mod web;
pub mod workflows;

use crate::edge::{full, Body, Edge, EdgeError, WORKER_BODY_LIMIT};
use crate::expr::ReqInfo;
use crate::items::WorkerScript;
use crate::store::Snapshot;
use boa_engine::object::builtins::{AlignedVec, JsArrayBuffer};
use boa_engine::property::Attribute;
use boa_engine::{js_string, Context, JsError, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Script, Source};
use bytes::Bytes;
use hyper::{Response, StatusCode};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

/// How long an invocation may take to its answer: a request's, as long as an
/// origin has; a cron run's, as at Cloudflare.
const FETCH_LIMIT: Duration = Duration::from_secs(100);
const CRON_LIMIT: Duration = Duration::from_secs(15 * 60);
const WALL_LIMIT: Duration = Duration::from_secs(60);
/// How long a script may go on writing one answer.
const STREAM_LIMIT: Duration = Duration::from_secs(60 * 60);
/// How long what `waitUntil` was given may go on after the answer (as on
/// Cloudflare): no new wait for others starts after it, and one under way ends.
const AFTER_ANSWER: Duration = Duration::from_secs(30);
const LOOP_LIMIT: u64 = 20_000_000;
/// Subrequests of one invocation (redirects followed count too).
const MAX_SUBREQUESTS: u32 = 500;
/// How often one invocation may call `match`, `put` and `delete` of its
/// caches (as on Cloudflare's paid plan).
const MAX_CACHE_CALLS: u32 = 1000;
/// Bytes one invocation may put into its caches, and as many it may match:
/// past it a `put` keeps nothing and a `match` finds nothing.
const CACHE_BYTES: usize = 4 * WORKER_BODY_LIMIT;
/// A Worker's `fetch()` to another Worker's host runs that Worker (see
/// `Edge::subrequest`); a chain of them stops at this many.
pub const MAX_WORKER_DEPTH: u8 = 4;
/// Invocations at a time: one for every 16 MB of the process's memory
/// limit, 16 to 64, 32 without one (one that waits, for a `fetch` say, costs its memory only).
fn max_concurrent_workers() -> usize {
    match crate::memlimit::own_limit() {
        Some(bytes) => usize::try_from(bytes / (16 << 20)).unwrap_or(64).clamp(16, 64),
        None => 32,
    }
}
/// Bytes one invocation may hand to the host as bodies (`new Response(bytes)`,
/// a byte request body for `fetch`). Each body is also capped at
/// `WORKER_BODY_LIMIT`; this total keeps a loop of puts from copying one
/// buffer into host memory over and over.
const BODY_PUT_BUDGET: usize = 4 * WORKER_BODY_LIMIT;

static WORKER_SLOTS: std::sync::LazyLock<room::Places> = std::sync::LazyLock::new(|| room::Places::new(max_concurrent_workers()));

/// Where an invocation goes on whose answer is out (a stream the visitor
/// reads slowly, `waitUntil`), so that visitors who read slowly do not keep
/// the next ones waiting: as many again, and then the first kind's.
static LINGER_SLOTS: std::sync::LazyLock<room::Places> = std::sync::LazyLock::new(|| room::Places::new(max_concurrent_workers()));

/// Per-invocation state reachable from the host functions. A worker runs
/// start-to-finish on one blocking thread, so a thread-local is enough.
struct State {
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    info: ReqInfo,
    name: String,
    /// The account the script is of (`None`: the administrators').
    owner: Option<String>,
    runtime: tokio::runtime::Handle,
    /// Byte buffers referenced from JS by number: `body_base` plus their
    /// index, the request body first. A kept context (crate::workers::isolate)
    /// numbers on from its last invocation, so a body kept in a global
    /// from an earlier request names nothing of this one.
    bodies: Vec<ops::HostBody>,
    body_base: usize,
    /// Bytes added to `bodies` from JS so far (see `BODY_PUT_BUDGET`).
    put_bytes: usize,
    subrequests: Arc<std::sync::atomic::AtomicU32>,
    /// How many Workers ran this one through `fetch()` (0 for a visitor's
    /// request, a cron or an email), see [`MAX_WORKER_DEPTH`].
    depth: u8,
    kv: Option<Arc<kv::KvStore>>,
    d1: Option<Arc<db::D1Store>>,
    allowed_kv: HashSet<String>,
    allowed_d1: HashSet<String>,
    /// Hyperdrive config ids the script is bound to.
    allowed_hyperdrive: HashSet<String>,
    /// The script's Hyperdrive bindings as `env` shows them (see
    /// [`hyperdrive::binding_env`]), read from the store once per invocation.
    hyperdrive_env: serde_json::Map<String, serde_json::Value>,
    /// The workflows the script has bindings to, by name.
    allowed_workflows: HashSet<String>,
    /// Analytics Engine datasets the script is bound to, and the points it
    /// wrote in this invocation (see [`host_ae_write`]).
    allowed_ae: HashSet<String>,
    ae_points: u32,
    /// The CPU milliseconds of the invocation (crate::workers::cpu).
    cpu_ms: u64,
    /// Whether the script's context is kept for its next invocation
    /// (crate::workers::isolate, `warm_isolates` of the Worker limits).
    keeps_isolate: bool,
    /// An email handler's message (what `message.reply()` answers, see
    /// [`host_send_email`]).
    email: Option<Inbound>,
    /// Whose `caches` the script's are (crate::edge::cacheapi), and how
    /// often this invocation has asked them.
    cache_scope: crate::edge::cacheapi::Scope,
    cache_calls: u32,
    /// Bytes its `put`s and `match`es moved (see [`CACHE_BYTES`]), and the
    /// point in the order of purges it began at.
    cache_put_bytes: usize,
    cache_match_bytes: usize,
    began: crate::edge::cache::Moment,
    /// Hands the outcome to the one waiting for it: called with the answer
    /// as soon as the script has one ([`host_answer`]), what `waitUntil` was
    /// given going on after it, or with how the invocation ended.
    deliver: Option<Deliver>,
    /// The place it takes among the invocations of this node.
    slot: Option<room::Place>,
    /// Until when the invocation may wait for others (`fetch`, a database):
    /// set once the answer is out, see [`AFTER_ANSWER`].
    until: Option<std::time::Instant>,
    /// How the prelude says the invocation ended (`__finished`, `__fail`).
    finished: Option<Result<(), String>>,
    /// What is under way beside the script.
    ops: ops::Ops,
}

type Deliver = Box<dyn FnOnce(Result<String, String>) + Send>;

/// Whose script runs on this thread.
fn running() -> room::Whose {
    STATE.try_with(|s| s.try_borrow().ok()?.as_ref().map(State::whose)).ok().flatten().unwrap_or(room::Whose::Administrators)
}

/// Call the invocation's [`State::deliver`], the first time.
fn deliver(outcome: Result<String, String>) {
    let f = STATE.with_borrow_mut(|s| {
        let s = s.as_mut()?;
        let f = s.deliver.take();
        if f.is_some() {
            s.go_on();
            if let Some(place) = LINGER_SLOTS.take_now(&s.whose(), &s.name) {
                s.slot = Some(place);
            }
        }
        f
    });
    if let Some(f) = f {
        f(outcome);
    }
}

/// The KV namespaces and D1 databases that `script` would reach.
#[cfg(test)]
pub fn reach_for_test(edge: &Arc<Edge>, script: &WorkerScript) -> Vec<String> {
    let s = State::new(edge.clone(), edge.store.snapshot(), script, ReqInfo::default(), Vec::new());
    s.allowed_kv.into_iter().chain(s.allowed_d1).collect()
}

impl State {
    /// Whose share of the node it takes from ([`room`]).
    fn whose(&self) -> room::Whose {
        room::Whose::of(&self.name, self.owner.as_deref())
    }

    /// How long the invocation may go on now that its answer is out: for as
    /// long as a WebSocket of its own may live, or a stream (the answer, or the
    /// body of a `fetch()`), or else for what
    /// is left to be done after the answer.
    fn go_on(&mut self) {
        let life = if self.ops.sockets.any_open() {
            sockets::LIFE
        } else if self.ops.writing() || self.ops.uploading() {
            STREAM_LIMIT
        } else {
            AFTER_ANSWER
        };
        self.until = Some(std::time::Instant::now() + life);
    }

    /// The state for one invocation of `script`; must be called inside the
    /// tokio runtime, whose handle the host functions block on.
    fn new(edge: Arc<Edge>, snap: Arc<Snapshot>, script: &WorkerScript, info: ReqInfo, bodies: Vec<ops::HostBody>) -> Self {
        let cpu_ms = snap.worker_limits.cpu_ms_for(script.owner.as_deref());
        let keeps_isolate = snap.worker_limits.keeps_isolate(script.owner.as_deref());
        // Bindings are checked when they are written (crate::api); here
        // again, so that a binding left over from before an object changed
        // hands reaches nothing of another account (crate::tenancy).
        let owner = script.owner.as_deref();
        let fits = |to: Option<&str>| crate::tenancy::may_reference(owner, to);
        let kv = edge.kv.get().cloned();
        let d1 = edge.d1.get().cloned();
        // the auth service's storage, with its signing key, is its own script's alone
        let closed: HashSet<&String> = if script.name == auth_service::SCRIPT_NAME {
            HashSet::new()
        } else {
            edge.store.with_data(|d| script.kv_bindings.values().chain(script.d1_bindings.values()).filter(|id| auth_service::is_reserved(d, id)).collect())
        };
        let allowed_kv = script
            .kv_bindings
            .values()
            .filter(|id| !closed.contains(id))
            .filter(|id| owner.is_none() || kv.as_ref().and_then(|k| k.get_namespace(id)).is_some_and(|ns| fits(ns.owner.as_deref())))
            .cloned()
            .collect();
        let allowed_d1 = script
            .d1_bindings
            .values()
            .filter(|id| !closed.contains(id))
            .filter(|id| owner.is_none() || d1.as_ref().and_then(|d| d.get_database(id)).is_some_and(|db| fits(db.owner.as_deref())))
            .cloned()
            .collect();
        let allowed_workflows = edge.store.with_data(|d| {
            script
                .workflow_bindings
                .values()
                .filter(|name| owner.is_none() || d.workflows.iter().any(|wf| &wf.name == *name && fits(wf.owner.as_deref())))
                .cloned()
                .collect()
        });
        // Hyperdrive and Analytics Engine are the administrators' alone (see crate::api)
        let admins = owner.is_none();
        let hyperdrive_env = script
            .hyperdrive_bindings
            .iter()
            .filter(|_| admins)
            .map(|(name, id)| (name.clone(), hyperdrive::binding_env(id, edge.store.get_hyperdrive_config(id).as_ref())))
            .collect();
        let zone_id = snap.edge_zone(&info.host).map(|z| z.zone.id.as_str());
        let cache_scope = crate::edge::cacheapi::Scope::new(script, zone_id);
        let began = edge.cache.moment();
        State {
            kv,
            d1,
            edge,
            snap,
            info,
            name: script.name.clone(),
            owner: script.owner.clone(),
            runtime: tokio::runtime::Handle::current(),
            bodies,
            body_base: 0,
            put_bytes: 0,
            subrequests: Arc::default(),
            depth: 0,
            allowed_kv,
            allowed_d1,
            allowed_hyperdrive: script.hyperdrive_bindings.values().filter(|_| admins).cloned().collect(),
            hyperdrive_env,
            allowed_workflows,
            allowed_ae: script.analytics_engine_bindings.values().filter(|_| admins).cloned().collect(),
            ae_points: 0,
            cpu_ms,
            keeps_isolate,
            email: None,
            cache_scope,
            cache_calls: 0,
            cache_put_bytes: 0,
            cache_match_bytes: 0,
            began,
            deliver: None,
            slot: None,
            until: None,
            finished: None,
            ops: ops::Ops::default(),
        }
    }
}

impl State {
    fn host_body(&self, id: usize) -> Option<&ops::HostBody> {
        self.bodies.get(id.checked_sub(self.body_base)?)
    }

    fn host_body_mut(&mut self, id: usize) -> Option<&mut ops::HostBody> {
        self.bodies.get_mut(id.checked_sub(self.body_base)?)
    }

    /// The bytes of the body JS knows as `id`.
    fn body(&self, id: usize) -> Option<Bytes> {
        self.host_body(id)?.plain().ok()
    }

    /// Hand a body to JS: the number it knows it by.
    fn push_body(&mut self, body: ops::HostBody) -> usize {
        self.bodies.push(body);
        self.body_base + self.bodies.len() - 1
    }

    /// One more subrequest, if there may be one.
    fn count_subrequest(&self) -> JsResult<()> {
        ops::count(&self.subrequests).map_err(throw)
    }
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Holds an invocation's `State` in the thread-local and takes it out again
/// when dropped, also when the job panics: blocking threads are pooled, and
/// one visitor's request body must not stay parked on a thread after the
/// invocation that owned it.
struct InstalledState;

impl InstalledState {
    fn install(state: State) -> Self {
        STATE.set(Some(state));
        InstalledState
    }
}

impl Drop for InstalledState {
    fn drop(&mut self) {
        STATE.set(None);
    }
}

fn throw(msg: impl Into<String>) -> JsError {
    JsNativeError::typ().with_message(msg.into()).into()
}

fn arg_string(args: &[JsValue], ctx: &mut Context) -> JsResult<String> {
    Ok(args.first().cloned().unwrap_or_default().to_string(ctx)?.to_std_string_lossy())
}

#[derive(Deserialize)]
struct CacheCall {
    /// The cache's name; `caches.default` has the empty one.
    name: String,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    status: u16,
    #[serde(default)]
    body: Option<String>,
    #[serde(default, rename = "bodyId")]
    body_id: Option<usize>,
}

/// A call on one of the script's caches (crate::edge::cacheapi), counted.
fn cache_call(args: &[JsValue], ctx: &mut Context) -> JsResult<(CacheCall, Arc<Edge>, crate::edge::cacheapi::Scope)> {
    let call: CacheCall = serde_json::from_str(&arg_string(args, ctx)?).map_err(|e| throw(e.to_string()))?;
    STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        s.cache_calls += 1;
        if s.cache_calls > MAX_CACHE_CALLS {
            return Err(throw("too many cache API calls in one invocation"));
        }
        Ok((call, s.edge.clone(), s.cache_scope.clone()))
    })
}

/// `__cacheMatch(json)`: the kept answer as `__fetch` gives one, or null.
fn host_cache_match(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (call, edge, scope) = cache_call(args, ctx)?;
    let runtime = STATE.with_borrow(|s| s.as_ref().map(|s| s.runtime.clone())).ok_or_else(|| throw("no worker state"))?;
    let headers = crate::edge::header_map(&call.headers);
    let Some((status, headers, body)) = runtime.block_on(edge.worker_cache_match(&scope, &call.name, &call.url, &headers)) else {
        return Ok(JsValue::null());
    };
    let id = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().expect("worker state");
        s.cache_match_bytes = s.cache_match_bytes.saturating_add(body.len());
        (s.cache_match_bytes <= CACHE_BYTES).then(|| s.push_body(ops::HostBody::Whole(body, None)))
    });
    let Some(id) = id else { return Ok(JsValue::null()) };
    let out = serde_json::json!({ "status": status.as_u16(), "headers": crate::edge::worker_pairs(&headers), "bodyId": id });
    Ok(JsString::from(out.to_string()).into())
}

/// `__cachePut(json)`: keep an answer; whether it was kept.
fn host_cache_put(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (call, edge, scope) = cache_call(args, ctx)?;
    let body = match (call.body, call.body_id) {
        (Some(text), _) => Bytes::from(text),
        (None, Some(id)) => STATE.with_borrow(|s| s.as_ref().and_then(|s| s.body(id))).ok_or_else(|| throw("unknown body"))?,
        (None, None) => Bytes::new(),
    };
    // (uncompressed on the way in: what counts is what that comes to, or what it took to find that it is too much)
    let compressed = call.headers.iter().any(|(n, _)| n == "content-encoding");
    let (query, began, room) = STATE.with_borrow(|s| {
        let s = s.as_ref().expect("worker state");
        (s.info.query.clone(), s.began, CACHE_BYTES.saturating_sub(s.cache_put_bytes))
    });
    if body.len() > room.min(WORKER_BODY_LIMIT) {
        return Ok(JsValue::from(false));
    }
    let given_bytes = body.len();
    let given = crate::edge::cacheapi::Given { status: call.status, headers: crate::edge::header_map(&call.headers), body };
    let took = edge.worker_cache_put(&scope, &call.name, &call.url, given, &query, began, room);
    let cost = if took == 0 && compressed { WORKER_BODY_LIMIT } else { took.max(given_bytes) };
    STATE.with_borrow_mut(|s| s.as_mut().expect("worker state").cache_put_bytes += cost);
    Ok(JsValue::from(took > 0))
}

/// `__cacheDelete(json)`: whether there was one to delete.
fn host_cache_delete(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (call, edge, scope) = cache_call(args, ctx)?;
    Ok(JsValue::from(edge.worker_cache_delete(&scope, &call.name, &call.url)))
}

fn body_of(args: &[JsValue], ctx: &mut Context) -> JsResult<Bytes> {
    let id = args.first().cloned().unwrap_or_default().to_u32(ctx)? as usize;
    STATE.with_borrow(|s| s.as_ref().and_then(|s| s.host_body(id)).ok_or("unknown body".to_string()).and_then(ops::HostBody::plain)).map_err(throw)
}

fn host_body_text(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let body = body_of(args, ctx)?;
    Ok(JsString::from(String::from_utf8_lossy(&body).into_owned()).into())
}

/// A fresh `ArrayBuffer` holding `bytes`; each call copies, so JS may change
/// what it gets without touching the host-side body.
fn array_buffer(bytes: &[u8], ctx: &mut Context) -> JsResult<JsValue> {
    let mut block = AlignedVec::with_capacity(0, bytes.len());
    block.extend_from_slice(bytes);
    Ok(JsArrayBuffer::from_byte_block(block, ctx)?.into())
}

/// `__bodyBytes(id)`: a body's exact bytes, for `arrayBuffer()` / `bytes()`.
fn host_body_bytes(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let body = body_of(args, ctx)?;
    array_buffer(&body, ctx)
}

/// `__textBytes(string)`: the UTF-8 bytes the host would send for a text
/// body (lone surrogates become U+FFFD, as on the way out).
fn host_text_bytes(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = arg_string(args, ctx)?;
    array_buffer(text.as_bytes(), ctx)
}

/// `__bodyPut(arrayBuffer)`: copy a JS buffer into a new host-side body and
/// return its id, so a byte body leaves the worker without a detour through
/// strings or base64.
fn host_body_put(_: &JsValue, args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let obj = args.first().and_then(JsValue::as_object).ok_or_else(|| throw("expected an ArrayBuffer"))?;
    let bytes = JsArrayBuffer::from_object(obj)?.to_vec().ok_or_else(|| throw("the ArrayBuffer is detached"))?;
    if bytes.len() > WORKER_BODY_LIMIT {
        return Err(throw("body too large"));
    }
    let id = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if s.put_bytes + bytes.len() > BODY_PUT_BUDGET {
            return Err(throw("too many body bytes in one invocation"));
        }
        s.put_bytes += bytes.len();
        let bytes = room::hold(&s.whose(), bytes.into()).ok_or_else(|| throw(room::NO_ROOM))?;
        Ok(s.push_body(ops::HostBody::Whole(bytes, None)))
    })?;
    Ok(JsValue::from(id as u32))
}

/// `__answer(json)`: the fetch handler's answer, which goes to the visitor
/// now; the invocation goes on with what `waitUntil` was given.
fn host_answer(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    deliver(Ok(arg_string(args, ctx)?));
    Ok(JsValue::undefined())
}

/// `__finished()`: nothing of the invocation is left to do.
fn host_finished(_: &JsValue, _: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    STATE.with_borrow_mut(|s| s.as_mut().map(|s| s.finished.get_or_insert(Ok(())).is_ok()));
    Ok(JsValue::undefined())
}

/// `__fail(message)`: the handler threw.
fn host_fail(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let why = arg_string(args, ctx)?;
    STATE.with_borrow_mut(|s| s.as_mut().map(|s| s.finished.get_or_insert(Err(why)).is_ok()));
    Ok(JsValue::undefined())
}

fn host_log(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let msg: String = arg_string(args, ctx)?.chars().take(2048).collect();
    let name = STATE.with_borrow(|s| s.as_ref().map(|s| s.name.clone()).unwrap_or_default());
    tracing::info!(worker = %name, "{msg}");
    Ok(JsValue::undefined())
}

fn with_kv(
    args: &[JsValue],
    ctx: &mut Context,
    f: impl FnOnce(&Arc<kv::KvStore>, &tokio::runtime::Handle, &str) -> Result<String, String>,
) -> JsResult<JsValue> {
    let arg = arg_string(args, ctx)?;
    let parsed: serde_json::Value = serde_json::from_str(&arg).map_err(|e| throw(e.to_string()))?;
    let ns_id = parsed
        .get("ns_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| throw("missing ns_id"))?;
    let (kv, rt) = STATE.with_borrow(|s| {
        let s = s.as_ref().ok_or_else(|| throw("no worker state"))?;
        if !s.allowed_kv.contains(ns_id) {
            return Err(throw("unauthorized KV namespace binding"));
        }
        let kv = s.kv.clone().ok_or_else(|| throw("KV store not configured"))?;
        Ok::<_, JsError>((kv, s.runtime.clone()))
    })?;
    let out = f(&kv, &rt, &arg).map_err(throw)?;
    Ok(JsString::from(out).into())
}

fn with_d1(
    args: &[JsValue],
    ctx: &mut Context,
    f: impl FnOnce(&Arc<db::D1Store>, &tokio::runtime::Handle, &str) -> Result<String, String>,
) -> JsResult<JsValue> {
    let arg = arg_string(args, ctx)?;
    let parsed: serde_json::Value = serde_json::from_str(&arg).map_err(|e| throw(e.to_string()))?;
    let db_id = parsed
        .get("db_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| throw("missing db_id"))?;
    let (d1, rt) = STATE.with_borrow(|s| {
        let s = s.as_ref().ok_or_else(|| throw("no worker state"))?;
        if !s.allowed_d1.contains(db_id) {
            return Err(throw("unauthorized D1 database binding"));
        }
        let d1 = s.d1.clone().ok_or_else(|| throw("D1 store not configured"))?;
        Ok::<_, JsError>((d1, s.runtime.clone()))
    })?;
    let out = f(&d1, &rt, &arg).map_err(throw)?;
    Ok(JsString::from(out).into())
}

/// Run a workflow binding's host call: the JSON argument names the
/// workflow, which must be one the script is bound to.
fn with_workflows(
    args: &[JsValue],
    ctx: &mut Context,
    f: impl FnOnce(&Arc<crate::store::Store>, &tokio::runtime::Handle, &str) -> Result<String, String>,
) -> JsResult<JsValue> {
    let arg = arg_string(args, ctx)?;
    let parsed: serde_json::Value = serde_json::from_str(&arg).map_err(|e| throw(e.to_string()))?;
    let workflow = parsed.get("workflow").and_then(|v| v.as_str()).ok_or_else(|| throw("missing workflow"))?;
    let (store, rt) = STATE.with_borrow(|s| {
        let s = s.as_ref().ok_or_else(|| throw("no worker state"))?;
        if !s.allowed_workflows.contains(workflow) {
            return Err(throw("unauthorized workflow binding"));
        }
        Ok::<_, JsError>((s.edge.store.clone(), s.runtime.clone()))
    })?;
    let out = f(&store, &rt, &arg).map_err(throw)?;
    Ok(JsString::from(out).into())
}

fn host_wf_create(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_workflows(args, ctx, workflows::host_create)
}
fn host_wf_status(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_workflows(args, ctx, workflows::host_status)
}
fn host_wf_control(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_workflows(args, ctx, workflows::host_control)
}

fn host_kv_get(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_kv(args, ctx, kv::host_kv_get)
}
fn host_kv_put(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_kv(args, ctx, kv::host_kv_put)
}
fn host_kv_delete(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_kv(args, ctx, kv::host_kv_delete)
}
fn host_kv_list(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_kv(args, ctx, kv::host_kv_list)
}

fn host_d1_query(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_d1(args, ctx, db::host_d1_query)
}
fn host_d1_batch(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_d1(args, ctx, db::host_d1_batch)
}
fn host_d1_exec(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    with_d1(args, ctx, db::host_d1_exec)
}

/// `__hyperdriveQuery(json)`: one statement on a pooled connection of the
/// bound config (see [`hyperdrive::run_query`]). Each query counts as a
/// subrequest, so one invocation cannot hold a pool's connections for
/// more than [`MAX_SUBREQUESTS`] round trips.
fn host_hyperdrive_query(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let call: hyperdrive::QueryCall = serde_json::from_str(&arg_string(args, ctx)?).map_err(|e| throw(e.to_string()))?;
    let (edge, rt) = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if !s.allowed_hyperdrive.contains(&call.id) {
            return Err(throw("unauthorized Hyperdrive binding"));
        }
        s.count_subrequest()?;
        Ok((s.edge.clone(), s.runtime.clone()))
    })?;
    let out = rt.block_on(hyperdrive::run_query(&edge.store, &edge.hyperdrive, &call));
    Ok(JsString::from(out.to_string()).into())
}

/// `__aeWrite(json)`: one Analytics Engine data point for a bound dataset
/// (see [`analytics_engine`]). Wrong types throw; the rest never does: a
/// point past [`analytics_engine::MAX_POINTS_PER_INVOCATION`], or one the
/// node cannot keep, is dropped and counted, and nothing waits on the disk.
fn host_ae_write(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let call: analytics_engine::WriteCall = serde_json::from_str(&arg_string(args, ctx)?).map_err(|e| throw(e.to_string()))?;
    let (edge, over) = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        if !s.allowed_ae.contains(&call.dataset) {
            return Err(throw("unauthorized Analytics Engine binding"));
        }
        s.ae_points = s.ae_points.saturating_add(1);
        Ok((s.edge.clone(), s.ae_points > analytics_engine::MAX_POINTS_PER_INVOCATION))
    })?;
    let engine = &edge.analytics_engine;
    let (point, truncated) = analytics_engine::parse_point(&call.dataset, &call.point, chrono::Utc::now().timestamp()).map_err(|e| {
        engine.counters.rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        throw(e)
    })?;
    if over {
        engine.counters.dropped_invocation_limit.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else {
        engine.write(point, truncated);
    }
    Ok(JsValue::undefined())
}

#[derive(Deserialize)]
struct SendEmailCall {
    /// The `send_email` binding it goes through; none for `message.reply()`.
    #[serde(default)]
    binding: Option<String>,
    #[serde(default)]
    reply: bool,
    from: String,
    to: Vec<String>,
    /// The raw message, put with `__bodyPut`.
    #[serde(rename = "bodyId")]
    body_id: usize,
}

/// How long `send()` / `reply()` waits for the message to be taken (it
/// goes on being sent after that: the script is told it may still arrive).
const SEND_EMAIL_WAIT: Duration = Duration::from_secs(20);

/// The message an email handler was given, as far as a reply needs it.
#[derive(Debug, Clone, Default)]
pub struct Inbound {
    /// The envelope sender (MAIL FROM) and the address it came to.
    pub sender: String,
    pub recipient: String,
    /// Its Message-ID, without the angle brackets.
    pub message_id: Option<String>,
    /// The server it came from, and the name it greeted with: whether the
    /// sender's domain vouches for it (SPF) decides whether it is replied to.
    pub client: Option<(std::net::IpAddr, String)>,
    /// Sent by a program, not a person (Auto-Submitted, Precedence: bulk,
    /// junk or list): not replied to, so that two auto-responders do not
    /// answer each other for ever (RFC 3834).
    pub automatic: bool,
}

/// Send a checked message from this node and wait at most
/// [`SEND_EMAIL_WAIT`] for it: the sending goes on if that runs out.
fn send_and_wait(runtime: &tokio::runtime::Handle, out: Arc<crate::mail_out::Outbound>, mail: crate::mail_out::WorkerMail) -> JsResult<JsValue> {
    let message_id = mail.message_id.clone();
    let sending = runtime.spawn(async move { out.send_worker_mail(mail).await });
    match runtime.block_on(async { tokio::time::timeout(SEND_EMAIL_WAIT, sending).await }) {
        Err(_) => Err(throw("sending timed out: the message may still arrive")),
        Ok(Err(_)) => Err(throw("sending stopped")),
        Ok(Ok(Err(why))) => Err(throw(why)),
        Ok(Ok(Ok(()))) => Ok(JsString::from(message_id).into()),
    }
}

/// `__sendEmail(json)`: a message from a `send_email` binding or a
/// `message.reply()`, checked (crate::mail_out::worker_mail), signed by the
/// sender's zone and sent the way this node sends mail. Answers its
/// Message-ID; throws why it did not go.
fn host_send_email(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let call: SendEmailCall = serde_json::from_str(&arg_string(args, ctx)?).map_err(|e| throw(e.to_string()))?;
    let (edge, snap, name, email, runtime, raw) = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        s.count_subrequest()?;
        let raw = s.body(call.body_id).ok_or_else(|| throw("unknown body"))?;
        Ok::<_, JsError>((s.edge.clone(), s.snap.clone(), s.name.clone(), s.email.clone(), s.runtime.clone(), raw))
    })?;
    let script = snap.workers.get(&name).cloned().ok_or_else(|| throw("the Worker is gone"))?;
    let owner = script.owner.as_deref();
    if call.reply {
        let inbound = email.as_ref().ok_or_else(|| throw("reply() answers only the message an email handler was given"))?;
        if inbound.automatic {
            return Err(throw("the message was sent automatically (Auto-Submitted or Precedence), so it is not replied to"));
        }
        let how = crate::mail_out::Sending::Reply { owner, sender: &inbound.sender, recipient: &inbound.recipient, message_id: inbound.message_id.as_deref() };
        let mail = crate::mail_out::worker_mail(&edge.store, how, &call.from, &call.to, &raw, chrono::Utc::now()).map_err(throw)?;
        let out = crate::mail_out::own().ok_or_else(|| throw("this node does not send mail"))?;
        // anyone can name any sender: a reply goes back only where the sender's domain says the mail came from
        let (ip, helo) = inbound.client.clone().ok_or_else(|| throw("where this message came from is not known, so it is not replied to"))?;
        let vouched = runtime.block_on({
            let (out, sender) = (out.clone(), inbound.sender.clone());
            async move { out.sender_vouched(ip, &sender, &helo).await }
        });
        if !vouched {
            return Err(throw(format!("a reply goes only to a sender whose domain vouches (SPF) for the server the message came from, and {} does not", inbound.sender)));
        }
        return send_and_wait(&runtime, out, mail);
    }
    let binding_name = call.binding.clone().unwrap_or_default();
    let binding = script.send_email_bindings.get(&binding_name).ok_or_else(|| throw(format!("'{binding_name}' is not a send_email binding of this Worker")))?;
    match crate::mail_out::own() {
        Some(out) => {
            let mail = crate::mail_out::worker_mail(&edge.store, crate::mail_out::Sending::Binding { owner, binding }, &call.from, &call.to, &raw, chrono::Utc::now()).map_err(throw)?;
            send_and_wait(&runtime, out, mail)
        }
        // an accelerate node holds no signing keys and sends nothing: a full node checks and sends it
        None => {
            let Some(fwd) = crate::mail_out::accelerate_forward() else {
                // (what is wrong with the message, before that nothing sends it)
                crate::mail_out::worker_mail(&edge.store, crate::mail_out::Sending::Binding { owner, binding }, &call.from, &call.to, &raw, chrono::Utc::now()).map_err(throw)?;
                return Err(throw("this node does not send mail"));
            };
            let req = serde_json::json!({
                "store": "mail",
                "op": "send",
                "script": name,
                "binding": binding_name,
                "from": call.from,
                "to": call.to,
                "raw": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw),
            });
            let answer = runtime.block_on(async move {
                tokio::task::spawn_blocking(move || {
                    let node = fwd.leader();
                    fwd.call_within(&node, req, SEND_EMAIL_WAIT + Duration::from_secs(5))
                })
                .await
            });
            match answer {
                Ok(Ok(v)) => Ok(JsString::from(v["message_id"].as_str().unwrap_or_default()).into()),
                Ok(Err(crate::sync::storage::Fwd::Refused(why))) => Err(throw(why)),
                Ok(Err(_)) | Err(_) => Err(throw("no node that sends mail could be reached right now")),
            }
        }
    }
}

fn register_natives(ctx: &mut Context) -> Result<(), String> {
    ctx.register_global_property(js_string!("__BODY_LIMIT"), WORKER_BODY_LIMIT as f64, Attribute::all()).map_err(|e| e.to_string())?;
    let natives: [(JsString, usize, fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>); 86] = [
        (js_string!("__bufferTake"), 1, web::host_buffer_take),
        (js_string!("__asyncContext"), 1, cpu::host_async_context),
        (js_string!("__op"), 3, ops::host_op),
        (js_string!("__opCancel"), 1, ops::host_op_cancel),
        (js_string!("__timer"), 2, ops::host_timer),
        (js_string!("__bodyDrop"), 1, ops::host_body_drop),
        (js_string!("__bodyOpen"), 1, ops::host_body_open),
        (js_string!("__bodyEnd"), 2, ops::host_body_end),
        (js_string!("__codec"), 2, ops::host_codec),
        (js_string!("__codecPush"), 3, ops::host_codec_push),
        (js_string!("__socketPair"), 0, sockets::host_socket_pair),
        (js_string!("__socketOpen"), 1, sockets::host_socket_open),
        (js_string!("__socketSend"), 2, sockets::host_socket_send),
        (js_string!("__socketClose"), 3, sockets::host_socket_close),
        (js_string!("__finished"), 0, host_finished),
        (js_string!("__fail"), 1, host_fail),
        (js_string!("__part"), 1, web::host_part),
        (js_string!("__urlParse"), 2, web::host_url_parse),
        (js_string!("__urlSet"), 3, web::host_url_set),
        (js_string!("__formParse"), 1, web::host_form_parse),
        (js_string!("__formEncode"), 1, web::host_form_encode),
        (js_string!("__intlLocales"), 0, web::host_intl_locales),
        (js_string!("__intlData"), 2, web::host_intl_data),
        (js_string!("__percentDecode"), 1, web::host_percent_decode),
        (js_string!("__multipart"), 2, web::host_multipart),
        (js_string!("__textDecoder"), 3, web::host_text_decoder),
        (js_string!("__textDecodeStream"), 3, web::host_text_decode_stream),
        (js_string!("__htmlSelector"), 1, html::host_html_selector),
        (js_string!("__htmlOpen"), 1, html::host_html_open),
        (js_string!("__htmlRun"), 3, html::host_html_run),
        (js_string!("__htmlOut"), 1, html::host_html_out),
        (js_string!("__htmlClose"), 1, html::host_html_close),
        (js_string!("__htmlToken"), 4, html::host_html_token),
        (js_string!("__answer"), 1, host_answer),
        (js_string!("__cacheMatch"), 1, host_cache_match),
        (js_string!("__cachePut"), 1, host_cache_put),
        (js_string!("__cacheDelete"), 1, host_cache_delete),
        (js_string!("__bodyText"), 1, host_body_text),
        (js_string!("__bodyBytes"), 1, host_body_bytes),
        (js_string!("__textBytes"), 1, host_text_bytes),
        (js_string!("__bodyPut"), 1, host_body_put),
        (js_string!("__log"), 1, host_log),
        (js_string!("__cryptoRandom"), 1, crypto::host_crypto_random),
        (js_string!("__cryptoUuid"), 0, crypto::host_crypto_uuid),
        (js_string!("__cryptoDigest"), 2, crypto::host_crypto_digest),
        (js_string!("__cryptoHasher"), 1, crypto::host_crypto_hasher),
        (js_string!("__cryptoHasherPush"), 2, crypto::host_crypto_hasher_push),
        (js_string!("__cryptoHasherEnd"), 1, crypto::host_crypto_hasher_end),
        (js_string!("__cryptoHmac"), 3, crypto::host_crypto_hmac),
        (js_string!("__cryptoEqual"), 2, crypto::host_crypto_equal),
        (js_string!("__cryptoCipher"), 7, crypto::host_crypto_cipher),
        (js_string!("__cryptoKdf"), 6, crypto::host_crypto_kdf),
        (js_string!("__cryptoKeyImport"), 3, crypto::host_crypto_key_import),
        (js_string!("__cryptoKeyGenerate"), 2, crypto::host_crypto_key_generate),
        (js_string!("__cryptoKeyInfo"), 1, crypto::host_crypto_key_info),
        (js_string!("__cryptoKeyExport"), 2, crypto::host_crypto_key_export),
        (js_string!("__cryptoKeySign"), 5, crypto::host_crypto_key_sign),
        (js_string!("__cryptoKeyVerify"), 6, crypto::host_crypto_key_verify),
        (js_string!("__cryptoOaep"), 5, crypto::host_crypto_oaep),
        (js_string!("__cryptoAgree"), 2, crypto::host_crypto_agree),
        (js_string!("__kvGet"), 1, host_kv_get),
        (js_string!("__kvPut"), 1, host_kv_put),
        (js_string!("__kvDelete"), 1, host_kv_delete),
        (js_string!("__kvList"), 1, host_kv_list),
        (js_string!("__d1Query"), 1, host_d1_query),
        (js_string!("__d1Batch"), 1, host_d1_batch),
        (js_string!("__d1Exec"), 1, host_d1_exec),
        (js_string!("__hyperdriveQuery"), 1, host_hyperdrive_query),
        (js_string!("__wfCreate"), 1, host_wf_create),
        (js_string!("__wfStatus"), 1, host_wf_status),
        (js_string!("__wfControl"), 1, host_wf_control),
        (js_string!("__aeWrite"), 1, host_ae_write),
        (js_string!("__sendEmail"), 1, host_send_email),
        (js_string!("__b64enc"), 1, text::host_b64enc),
        (js_string!("__b64dec"), 1, text::host_b64dec),
        (js_string!("__btoa"), 1, text::host_btoa),
        (js_string!("__bufferText"), 2, text::host_buffer_text),
        (js_string!("__bufferBytes"), 2, text::host_buffer_bytes),
        (js_string!("__bufferFind"), 4, text::host_buffer_find),
        (js_string!("__crc32"), 2, text::host_crc32),
        (js_string!("__cryptoHasherCopy"), 1, crypto::host_crypto_hasher_copy),
        (js_string!("__heedRejections"), 0, cpu::host_heed_rejections),
        (js_string!("__bufferCompare"), 2, text::host_buffer_compare),
        (js_string!("__atob"), 1, text::host_atob),
        (js_string!("__encodingName"), 1, text::host_encoding_name),
        (js_string!("__textDecode"), 4, text::host_text_decode),
    ];
    for (name, len, f) in natives {
        // (what these hand to other threads, or get from them, is counted out)
        const HAND_ON: [&str; 24] = [
            "__bodyPut", "__htmlRun", "__htmlOut", "__htmlToken", "__op", "__answer", "__socketSend", "__log", "__cacheMatch", "__cachePut", "__kvGet", "__kvPut", "__kvDelete", "__kvList", "__d1Query", "__d1Batch",
            "__d1Exec", "__hyperdriveQuery", "__wfCreate", "__wfStatus", "__wfControl", "__aeWrite", "__sendEmail", "__bodyDrop",
        ];
        let native = if HAND_ON.iter().any(|n| name == *n) {
            NativeFunction::from_copy_closure(move |this, args, ctx| mem::called(f, this, args, ctx))
        } else {
            NativeFunction::from_fn_ptr(f)
        };
        ctx.register_global_callable(name, len, native)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The `env` the prelude builds the script's bindings from.
fn env_json(script: &WorkerScript, hyperdrive: &serde_json::Map<String, serde_json::Value>) -> String {
    serde_json::json!({
        "__vars": script.vars,
        "__kv": script.kv_bindings,
        "__d1": script.d1_bindings,
        "__hd": hyperdrive,
        "__wf": script.workflow_bindings,
        "__ae": script.analytics_engine_bindings,
        "__se": script.send_email_bindings.keys().collect::<Vec<_>>(),
    })
    .to_string()
}

/// Module-style scripts run as classic scripts: `export default X` and
/// esbuild's closing export list (`export { X as default };`, what
/// `wrangler deploy` bundles to) become a global assignment. The other
/// names a script exports (in such a list, or as `export class X`,
/// `export function X`, `export const X`) are gathered into
/// `globalThis.__exports` at the end of the script, which is where a
/// workflow's class is looked up (crate::workers::workflows). The only
/// imports are the runtime's own `cloudflare:workers` and
/// `cloudflare:workflows` names, which become constants taken from
/// `globalThis.__cloudflare`. Single-file workers only: any other `import`
/// or `export` (another module, a name these runtime modules do not have) is
/// left as it is and fails to parse as a script; such a one runs as a module
/// of the engine ([`modules`]).
pub(super) fn transform(src: &str) -> String {
    use regex::{Captures, Regex};
    use std::sync::LazyLock;
    static EXPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(\s*)export\s+default\s+").expect("regex"));
    static EXPORT_LIST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^([ \t]*)export\s*\{([^}]*)\}\s*;?").expect("regex"));
    static EXPORT_DECL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^([ \t]*)export\s+((?:async\s+)?function\b\s*\*?\s*|class\s+|const\s+|let\s+|var\s+)([A-Za-z_$][A-Za-z0-9_$]*)").expect("regex")
    });
    static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?m)^([ \t]*)import\s*\{([^}]*)\}\s*from\s*["'](cloudflare:workers|cloudflare:workflows|cloudflare:email)["']\s*;?"#).expect("regex")
    });
    static IDENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_$][A-Za-z0-9_$]*$").expect("regex"));
    /// `a` or `a as b`, as (name, alias); None if either is not a plain name.
    fn item(text: &str) -> Option<(String, String)> {
        let words: Vec<&str> = text.split_whitespace().collect();
        let (name, alias) = match words.as_slice() {
            [a] => (*a, *a),
            [a, "as", b] => (*a, *b),
            _ => return None,
        };
        (IDENT.is_match(name) && IDENT.is_match(alias)).then(|| (name.to_string(), alias.to_string()))
    }
    fn items(list: &str) -> Option<Vec<(String, String)>> {
        list.split(',').map(str::trim).filter(|t| !t.is_empty()).map(item).collect()
    }
    let src = IMPORT
        .replace_all(src, |c: &Captures| {
            let known: &[&str] = match &c[3] {
                "cloudflare:workers" => &["WorkflowEntrypoint"],
                "cloudflare:email" => &["EmailMessage"],
                _ => &["NonRetryableError"],
            };
            match items(&c[2]) {
                Some(list) if !list.is_empty() && list.iter().all(|(name, _)| known.contains(&name.as_str())) => {
                    let names: Vec<String> = list.iter().map(|(name, alias)| if name == alias { name.clone() } else { format!("{name}: {alias}") }).collect();
                    format!("{}const {{ {} }} = globalThis.__cloudflare[\"{}\"];", &c[1], names.join(", "), &c[3])
                }
                _ => c[0].to_string(),
            }
        })
        .into_owned();
    let src = EXPORT.replace(&src, "${1}globalThis.__default = ").into_owned();
    let mut named: Vec<(String, String)> = Vec::new();
    let src = EXPORT_LIST
        .replace_all(&src, |c: &Captures| {
            let Some(list) = items(&c[2]) else { return c[0].to_string() };
            let mut out = c[1].to_string();
            for (name, alias) in list {
                if alias == "default" {
                    out.push_str(&format!("globalThis.__default = {name};"));
                } else {
                    named.push((alias, name));
                }
            }
            out
        })
        .into_owned();
    let src = EXPORT_DECL
        .replace_all(&src, |c: &Captures| {
            named.push((c[3].to_string(), c[3].to_string()));
            format!("{}{}{}", &c[1], &c[2], &c[3])
        })
        .into_owned();
    if named.is_empty() {
        return src;
    }
    let pairs: Vec<String> = named.iter().map(|(alias, name)| format!("{alias}: {name}")).collect();
    format!("{src}\n;globalThis.__exports = Object.assign(globalThis.__exports || {{}}, {{ {} }});", pairs.join(", "))
}

pub(super) fn describe(e: JsError, ctx: &mut Context) -> String {
    match e.try_native(ctx) {
        Ok(native) => native.to_string(),
        Err(_) => e.to_string(),
    }
}

/// A script as the engine takes it: a module, as Cloudflare has them, or a
/// script in the service worker's way.
enum Code {
    /// As a classic script (see [`transform`]); whether it has nothing of a
    /// module in it, which is how scripts in the service worker's way are.
    Script(Script, bool),
    Module(boa_engine::Module),
}

fn parse(src: &str, ctx: &mut Context) -> Result<Code, String> {
    // (the name it has in the stack of an error)
    let source = |code| Source::from_bytes(code).with_path(std::path::Path::new("worker.js"));
    let why = match modules::parse(src, ctx) {
        Some(Ok(module)) => return Ok(Code::Module(module)),
        Some(Err(why)) => Some(why),
        None => None,
    };
    match Script::parse(source(src.as_bytes()), None, ctx) {
        Ok(script) => return Ok(Code::Script(script, true)),
        Err(e) if why.is_none() => return Err(describe(e, ctx)),
        Err(_) => {}
    }
    // one that is no module by the rules of modules (`with`, a name without a
    // declaration that strict code may not have), but was taken before those held
    match Script::parse(source(transform(src).as_bytes()), None, ctx) {
        Ok(script) => Ok(Code::Script(script, false)),
        Err(_) => Err(why.unwrap_or_default()),
    }
}

/// Reject scripts that do not parse, at upload time.
pub fn check_syntax(src: &str) -> Result<(), String> {
    isolate::on_a_deep_stack(|| check_syntax_here(src))?
}

fn check_syntax_here(src: &str) -> Result<(), String> {
    let say = |why: String| format!("script does not parse: {why}");
    // (as much as a script has by itself: what it imports is made here too)
    let meter = cpu::Meter::start(10_000);
    let (mut ctx, _) = set_up(10_000, false, &meter)?;
    match parse(src, &mut ctx).map_err(say)? {
        Code::Script(..) => Ok(()),
        Code::Module(module) => {
            // (what it imports is made with a time of its own)
            meter.restart(&mut ctx);
            modules::link(&module, &mut ctx).map_err(say)
        }
    }
}

#[derive(Deserialize)]
struct Output {
    status: u16,
    headers: Vec<(String, String)>,
    /// What it is made of (see [`ops::OutBody`]).
    #[serde(flatten)]
    body: ops::OutBody,
    /// The WebSocket it answers with, by the host's number.
    #[serde(default)]
    socket: Option<usize>,
    #[serde(skip)]
    answered: Option<sockets::Answered>,
    /// The script threw this after `ctx.passThroughOnException()`: the
    /// origin answers instead.
    #[serde(default, rename = "passThrough")]
    pass_through: Option<String>,
}

/// The handlers a script can be invoked for, as the prelude names them.
#[derive(Clone, Copy)]
enum Handler {
    Fetch,
    Email,
    Scheduled,
    Workflow,
}

impl Handler {
    /// Whether an invocation may run in a kept context (see [`invoke`]).
    fn keeps_context(self) -> bool {
        !matches!(self, Handler::Workflow)
    }

    /// How long it may take to its outcome.
    fn limit(self) -> Duration {
        match self {
            Handler::Fetch => FETCH_LIMIT,
            Handler::Scheduled => CRON_LIMIT,
            Handler::Email | Handler::Workflow => WALL_LIMIT,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Handler::Fetch => "fetch",
            Handler::Email => "email",
            Handler::Scheduled => "scheduled",
            Handler::Workflow => "workflow",
        }
    }

    /// The prelude call that dispatches to the handler; `__input` is the
    /// handler's JSON argument and `__env` the script's bindings.
    fn call(self) -> &'static str {
        match self {
            Handler::Fetch => "__run(__input, __env)",
            Handler::Email => "__runEmail(__input, __env)",
            Handler::Scheduled => "__runScheduled(__input, __env)",
            Handler::Workflow => "__runWorkflow(__input, __env)",
        }
    }
}

/// Set up a context for `script`: the host functions, the prelude, the
/// bindings (`env`) and the script's top level. The prelude is the
/// runtime's work: its instructions are added to the budget and the meter
/// starts after it, so the script's top level counts against the
/// invocation that loads it. `kept`: a context that may be kept for more
/// invocations (crate::workers::isolate), with room in its budget for them.
///
/// Every context is its own: globals, prototypes, module-level variables
/// and pending promises of one script never reach another. A parsed
/// `Script` is tied to the realm of the context that parsed it and its `Gc`
/// handles to the thread, so what is kept is the whole context, on its
/// thread. Swapping the engine means rewriting this, [`invoke`] and the host
/// functions above, nothing else.
fn load(script: &WorkerScript, env: String, cpu_ms: u64, kept: bool) -> Result<isolate::Isolate, String> {
    let meter = cpu::Meter::start(cpu_ms);
    let (mut ctx, hooks) = set_up(cpu_ms, kept, &meter)?;
    for (name, value) in [(js_string!("__input"), String::new()), (js_string!("__env"), env.clone())] {
        ctx.register_global_property(name, JsString::from(value), Attribute::all()).map_err(|e| e.to_string())?;
    }
    // (names of Node a script uses without asking whether they are there)
    let globals = modules::node_globals(&script.script);
    if !globals.is_empty() {
        let offer = hooks.get(js_string!("offer"), &mut ctx).ok().and_then(|f| f.as_callable()).ok_or("the prelude left no hooks")?;
        offer.call(&JsValue::undefined(), &[JsString::from(globals).into()], &mut ctx).map_err(|e| describe(e, &mut ctx))?;
    }
    match parse(&script.script, &mut ctx)? {
        Code::Script(code, plain) => {
            if plain {
                let bind = hooks.get(js_string!("bindGlobals"), &mut ctx).ok().and_then(|f| f.as_callable()).ok_or("the prelude left no hooks")?;
                bind.call(&JsValue::undefined(), &[JsString::from(env).into()], &mut ctx).map_err(|e| describe(e, &mut ctx))?;
            }
            cpu::run(&mut ctx, &code, &meter).map_err(|e| fail(e, &mut ctx))?;
        }
        Code::Module(module) => modules::run(&module, &mut ctx)?,
    }
    meter.memory().loaded();
    Ok(isolate::Isolate { ctx, meter, hooks, next_body: 0, holds: 0 })
}

fn prelude() -> &'static str {
    web::source("prelude", include_str!("prelude.js"))
}

/// A context with the host functions and the prelude, and the prelude's hooks
/// (what the loop of [`invoke`] calls), out of the script's sight.
fn set_up(cpu_ms: u64, kept: bool, meter: &cpu::Meter) -> Result<(Context, boa_engine::JsObject), String> {
    static SETUP: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        cpu::cost_of(|ctx, meter| {
            register_natives(ctx)?;
            cpu::evaluate(ctx, prelude(), meter).map_err(|e| describe(e, ctx))
        })
    });
    let mut ctx = if kept { cpu::kept_context(cpu_ms, *SETUP, meter)? } else { cpu::context(cpu_ms, *SETUP, meter)? };
    ctx.runtime_limits_mut().set_loop_iteration_limit(LOOP_LIMIT);
    // (about where V8 stops; calls between functions of the script take no stack of the thread's)
    ctx.runtime_limits_mut().set_recursion_limit(10_000);
    ctx.runtime_limits_mut().set_stack_size_limit(1 << 20);

    register_natives(&mut ctx)?;
    // (on a clock of its own: it is the runtime's work)
    cpu::evaluate(&mut ctx, prelude(), &cpu::Meter::start(u64::MAX / 2)).map_err(|e| format!("prelude: {}", fail(e, &mut ctx)))?;
    let hooks = ctx.global_object().get(js_string!("__hooks"), &mut ctx).ok().and_then(|v| v.as_object()).ok_or("the prelude left no hooks")?;
    ctx.global_object().delete_property_or_throw(js_string!("__hooks"), &mut ctx).map_err(|e| e.to_string())?;
    if let Some(loader) = ctx.downcast_module_loader::<modules::Runtime>() {
        loader.set_hooks(hooks.clone());
    }
    meter.restart(&mut ctx);
    ctx.set_watch(meter.watch());
    ctx.set_memory_watch(meter.memory_watch());
    Ok((ctx, hooks))
}

/// The error an invocation ends with: the CPU limit's own message when that
/// is what stopped it.
fn fail(e: JsError, ctx: &mut Context) -> String {
    // (where the engine expects a call of its own to go well it says so instead)
    if cpu::is_exceeded(&e) || e.as_engine().is_some() && cpu::ran_out(ctx) {
        cpu::exceeded().to_string()
    } else {
        describe(e, ctx)
    }
}

/// Run one handler of `script` until it is done; its outcome goes to
/// [`State::deliver`] as soon as there is one. Blocking, with the
/// invocation's `State` installed.
///
/// The context is the one this thread keeps for the script, when it keeps
/// one, else a new one (see [`load`]); after an invocation that ended well
/// it is kept for the next (crate::workers::isolate, which says what that
/// means for what a script sees). Workflows get a new context every time:
/// an execution leaves promises pending on purpose.
///
/// The loop runs the script's promise jobs until none is left, then waits
/// for the next thing it waits for: an answer to a `fetch`, a timer, a piece
/// of a body ([`ops::next_event`]). It ends when the prelude says that all is
/// done, when nothing is left to wait for, or when the time is up.
///
/// The invocation may spend `cpu_ms` of CPU (crate::workers::cpu), the
/// prelude not counted; the clock is read between the instructions of the
/// top-level code and before every promise job, and an instruction budget
/// stops what runs in between.
fn invoke(script: &WorkerScript, handler: Handler, input: String, env: String, cpu_ms: u64, key: Option<&isolate::Key>) -> Result<(), String> {
    let warm = key.and_then(isolate::take);
    let mut iso = match warm {
        Some(mut iso) => {
            iso.meter.restart(&mut iso.ctx);
            iso.meter.memory().resume(iso.holds);
            iso
        }
        None => load(script, env, cpu_ms, key.is_some())?,
    };
    let base = iso.next_body;
    STATE.with_borrow_mut(|s| s.as_mut().map(|s| s.body_base = base));
    let ctx = &mut iso.ctx;
    let global = ctx.global_object();
    for (name, value) in [(js_string!("__input"), JsValue::from(JsString::from(input))), (js_string!("__bodyBase"), JsValue::from(base as f64))] {
        global.set(name, value, true, ctx).map_err(|e| e.to_string())?;
    }

    cpu::evaluate(ctx, handler.call(), &iso.meter).map_err(|e| fail(e, ctx))?;
    let mut time_up = false;
    let ended = loop {
        ctx.run_jobs().map_err(|e| fail(e, ctx))?;
        // (a script that listens for it hears of promises nobody handles)
        for (promise, reason) in cpu::unheeded(ctx) {
            ops::call(&iso.hooks, js_string!("unhandled"), &[promise, reason], ctx).map_err(|e| fail(e, ctx))?;
            ctx.run_jobs().map_err(|e| fail(e, ctx))?;
        }
        if cpu::ran_out(ctx) || iso.meter.over_instructions(ctx) {
            return Err(cpu::exceeded().to_string());
        }
        if let Some(ended) = STATE.with_borrow_mut(|s| s.as_mut().and_then(|s| s.finished.take())) {
            break Some(ended);
        }
        match ops::next_event() {
            ops::Next::Event(event) => {
                // (each message on a WebSocket has the time a request has, as at Cloudflare)
                if matches!(event, ops::Event::Socket(_)) {
                    iso.meter.restart(ctx);
                }
                ops::dispatch(&iso.hooks, event, ctx).map_err(|e| fail(e, ctx))?
            }
            ops::Next::Nothing => break None,
            ops::Next::TimeUp => {
                time_up = true;
                break None;
            }
        }
    };
    let answered = STATE.with_borrow(|s| s.as_ref().is_some_and(|s| s.deliver.is_none()));
    let settled = match ended {
        Some(Err(why)) => return Err(why),
        Some(Ok(())) => true,
        None => false,
    };
    if !answered {
        return Err(if time_up { "exceeded the time limit".into() } else { format!("the {} handler never settled", handler.name()) });
    }
    if time_up {
        tracing::warn!(worker = %script.name, "the time after the answer is up: what was left of waitUntil() or of the answer's stream was stopped");
    }
    // (one with work of `waitUntil` left that never ends is not kept: it would go on inside the next invocation)
    if let Some(key) = key.filter(|_| settled && cpu::reusable(&iso.ctx, cpu_ms)) {
        ops::forget(&iso.hooks, &mut iso.ctx);
        // what this invocation's bodies took of the numbers (crate::workers::isolate)
        let taken = STATE.with_borrow(|s| s.as_ref().map_or(0, |s| s.bodies.len()));
        iso.next_body = base + taken.max(1);
        if let Some(holds) = iso.meter.memory().put_away() {
            iso.holds = holds;
            isolate::keep(key.clone(), iso);
        }
    }
    Ok(())
}

/// Why an invocation produced no result.
enum RunError {
    /// No worker slot came free in time.
    Busy,
    TimedOut,
    Crashed(String),
    Failed(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Busy => f.write_str("too many concurrent worker executions"),
            RunError::TimedOut => f.write_str("exceeded the time limit"),
            RunError::Crashed(why) => write!(f, "crashed: {why}"),
            RunError::Failed(why) => f.write_str(why),
        }
    }
}

impl RunError {
    /// The error as the email and cron callers report it: the script's own
    /// error as it is, the runtime's failures named after the kind of worker.
    fn message(self, kind: &str) -> String {
        match self {
            RunError::Failed(why) => why,
            RunError::Busy => self.to_string(),
            RunError::TimedOut | RunError::Crashed(_) => format!("{kind} worker {self}"),
        }
    }
}

/// Run `handler` of `script` on a blocking thread, within the concurrency
/// and wall-clock limits. `finish` turns the outcome's JSON into the
/// result on that same thread, while the invocation's host-side bodies are
/// still installed.
async fn run_handler<T: Send + 'static>(
    state: State,
    script: Arc<WorkerScript>,
    handler: Handler,
    input: String,
    finish: fn(String) -> Result<T, String>,
) -> Result<T, RunError> {
    let limit = handler.limit();
    let slot = tokio::time::timeout(Duration::from_secs(5), WORKER_SLOTS.take(&state.whose(), &script.name)).await.map_err(|_| RunError::Busy)?;
    let cpu_ms = state.cpu_ms;
    let env = env_json(&script, &state.hyperdrive_env);
    let key = (state.keeps_isolate && handler.keeps_context() && isolate::cap() > 0).then(|| isolate::Key::new(&script.name, script.owner.as_deref(), cpu_ms, &env, &script.script));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let thread_key = key.clone();
    isolate::run(
        thread_key.as_ref(),
        Box::new(move || {
            let mut state = state;
            state.slot = Some(slot);
            state.until = Some(std::time::Instant::now() + limit);
            state.deliver = Some(Box::new(move |out| {
                let _ = tx.send(out.and_then(finish));
            }));
            let _state = InstalledState::install(state);
            let run = std::panic::AssertUnwindSafe(|| invoke(&script, handler, input, env, cpu_ms, key.as_ref()));
            let out = std::panic::catch_unwind(run).unwrap_or_else(|panic| match cpu::exceeded_in(&*panic) {
                Some(why) => Err(why.to_string()),
                None => std::panic::resume_unwind(panic),
            });
            if let Err(why) = out {
                // (once the answer is out, only the log hears of it)
                if STATE.with_borrow(|s| s.as_ref().is_some_and(|s| s.deliver.is_none())) {
                    tracing::warn!(worker = %script.name, "stopped after the answer: {why}");
                }
                deliver(Err(why));
            }
        }),
    );
    match tokio::time::timeout(limit + Duration::from_secs(5), rx).await {
        Err(_) => Err(RunError::TimedOut),
        Ok(Err(_)) => Err(RunError::Crashed("the worker thread panicked".into())),
        Ok(Ok(res)) => res.map_err(RunError::Failed),
    }
}

/// A fetch handler's `Output` and the body it names (see
/// [`ops::OutBody::take`]). Runs on the worker thread, with its state.
fn finish_fetch(out: String) -> Result<(Output, Body), String> {
    let mut out: Output = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    if let Some(id) = out.socket {
        let end = STATE.with_borrow_mut(|s| s.as_mut().ok_or("no worker state".to_string())?.ops.sockets.hand_on(id))?;
        out.answered = Some(sockets::Answered::new(end));
        return Ok((out, full(Bytes::new())));
    }
    let said = out.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("content-encoding")).map(|(_, v)| v.as_str());
    let body = if out.pass_through.is_some() { full(Bytes::new()) } else { out.body.take(said)? };
    Ok((out, body))
}

pub async fn run(
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    script: Arc<WorkerScript>,
    info: ReqInfo,
    body: Bytes,
) -> Result<Response<Body>, EdgeError> {
    let depth = info.workers_before;
    if depth > MAX_WORKER_DEPTH {
        return Err(EdgeError::new(508, "Loop detected", "too many Workers calling one another"));
    }
    run_at(edge, snap, script, info, body, depth).await
}

/// Headers that say who the visitor is, which only the edge may write: what
/// a visitor sends under these names is taken off, and the edge's own are
/// set, as Cloudflare does for a Worker.
pub(crate) const CLIENT_CLAIMS: &[&str] = &["cf-connecting-ip", "fcf-connecting-ip", "cf-ipcountry", "fcf-ipcountry", "cf-ray", "cf-visitor", "x-real-ip", "x-forwarded-proto"];

fn visitor_headers(info: &ReqInfo) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(ip) = info.ip {
        out.extend(["cf-connecting-ip", "x-real-ip"].map(|n| (n, ip.to_string())));
    }
    if !info.country.is_empty() {
        out.push(("cf-ipcountry", info.country.clone()));
    }
    if !info.ray.is_empty() {
        out.push(("cf-ray", info.ray.clone()));
    }
    let scheme = if info.ssl { "https" } else { "http" };
    out.push(("cf-visitor", format!("{{\"scheme\":\"{scheme}\"}}")));
    out.push(("x-forwarded-proto", scheme.into()));
    out
}

/// `request.cf`: `clientIp` is fucf's own, the rest have Cloudflare's names.
/// What is not known is not there.
fn request_cf(edge: &Edge, info: &ReqInfo) -> serde_json::Value {
    let mut cf = serde_json::json!({ "clientIp": info.ip.map(|i| i.to_string()), "country": info.country, "colo": edge.colo() });
    let text = [("continent", &info.continent), ("regionCode", &info.region), ("asOrganization", &info.as_org)];
    for (name, value) in text.into_iter().filter(|(_, v)| !v.is_empty()) {
        cf[name] = value.as_str().into();
    }
    if info.asn != 0 {
        cf["asn"] = info.asn.into();
    }
    if !info.protocol.is_empty() {
        cf["httpProtocol"] = info.protocol.into();
    }
    // (as strings, as at Cloudflare)
    if let Some(place) = info.ip.and_then(|ip| edge.place_of(ip)) {
        cf["city"] = place.city.into();
        cf["latitude"] = format!("{:.5}", place.latitude).into();
        cf["longitude"] = format!("{:.5}", place.longitude).into();
    }
    if info.bot_score > 0 {
        cf["botManagement"] = serde_json::json!({ "score": info.bot_score, "verifiedBot": info.verified_crawler, "ja4": info.ja4 });
    }
    cf
}

/// Where the built-in auth service's lines for the decision log go
/// (crate::edge::access::rules).
struct RuleNotes(Arc<Edge>);

impl RuleNotes {
    /// `v`: a list of them in percent-encoded JSON.
    fn take_notes(&self, v: &str) {
        let text = percent_encoding::percent_decode_str(v).decode_utf8_lossy();
        for note in serde_json::from_str::<Vec<crate::edge::access::rules::Note>>(&text).unwrap_or_default() {
            self.0.access_log.lock().unwrap().add(note);
        }
    }
}

/// The sessions the auth service says are over, off its header
/// ([`crate::edge::access::rules::ENDED_HEADER`]).
fn ended_sign_ins(v: &str) -> Vec<(String, String, u64)> {
    serde_json::from_str(&percent_encoding::percent_decode_str(v).decode_utf8_lossy()).unwrap_or_default()
}

/// [`run`] for a Worker that another one reached with `fetch()`, `depth`
/// Workers down the chain.
pub async fn run_at(
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    script: Arc<WorkerScript>,
    info: ReqInfo,
    body: Bytes,
    depth: u8,
) -> Result<Response<Body>, EdgeError> {
    let edges = visitor_headers(&info);
    let theirs = info.headers.iter().filter(|(n, _)| !CLIENT_CLAIMS.contains(&n.as_str())).map(|(n, v)| (n.as_str(), v.as_str()));
    let headers: Vec<(&str, &str)> = theirs.chain(edges.iter().map(|(n, v)| (*n, v.as_str()))).collect();
    let request = serde_json::json!({
        "url": format!("{}://{}{}", if info.ssl { "https" } else { "http" }, info.host, info.uri()),
        "method": info.method,
        "headers": headers,
        "hasBody": !body.is_empty(),
        "cf": request_cf(&edge, &info),
    })
    .to_string();
    let name = script.name.clone();
    let head = info.method == "HEAD";
    let origin = (edge.clone(), snap.clone(), info.clone(), body.clone());
    let log = RuleNotes(edge.clone());
    let mut state = State::new(edge, snap, &script, info, vec![ops::HostBody::Whole(body, None)]);
    state.depth = depth;
    let failed = |why: String| {
        tracing::warn!(worker = %name, "worker failed: {why}");
        EdgeError::new(500, "Worker threw exception", "the worker script for this route failed")
    };
    let (out, body) = match run_handler(state, script, Handler::Fetch, request, finish_fetch).await {
        Err(RunError::Busy) => return Err(EdgeError::new(503, "Worker busy", "too many concurrent worker executions")),
        Err(e) => return Err(failed(e.to_string())),
        Ok(x) => x,
    };
    if let Some(why) = out.pass_through {
        let (edge, snap, info, body) = origin;
        return match edge.past_the_worker(&snap, info, body).await {
            Some(answer) => {
                tracing::warn!(worker = %name, "worker failed, passed through to the origin: {why}");
                answer
            }
            None => Err(failed(why)),
        };
    }
    let bodyless = head || matches!(out.status, 304);
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(out.status).map_err(|_| failed("invalid status".into()))?;
    let ours = name == auth_service::SCRIPT_NAME;
    for (n, v) in &out.headers {
        // what the sign-in rules decided is for the log of this node, not for the visitor
        if ours && n.eq_ignore_ascii_case(crate::edge::access::rules::NOTE_HEADER) {
            log.take_notes(v);
            continue;
        }
        // told to the fleet before the visitor hears that they are signed out
        if ours && n.eq_ignore_ascii_case(crate::edge::access::rules::ENDED_HEADER) {
            if let Err(e) = log.0.store.sign_ins_over(ended_sign_ins(v)).await {
                tracing::error!("access: sites opened with a sign-in that ended may stay open until they expire: {}", auth_service::store_message(e));
            }
            continue;
        }
        // length and framing are recomputed for the body we actually send (an answer
        // to a HEAD has none: what it says is the length the page would have)
        let framing = n.eq_ignore_ascii_case("content-length") && !bodyless;
        if framing || matches!(n.to_ascii_lowercase().as_str(), "transfer-encoding" | "connection") {
            continue;
        }
        if let Some((n, v)) = crate::edge::worker_header(n, v) {
            resp.headers_mut().append(n, v);
        }
    }
    if let Some(answered) = out.answered {
        resp.extensions_mut().insert(answered);
    }
    Ok(resp)
}

/// Outcome of an Email Routing Worker (`export default { async email(message, env, ctx) }`).
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct EmailOutcome {
    pub reject: Option<String>,
    pub forwards: Vec<String>,
}

/// Parse RFC 5322 header lines (up to the first blank line) into `(name, value)` pairs.
fn parse_email_headers(raw: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().or_else(|| text.split("\n\n").next()).unwrap_or("");
    let mut out: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            if !name.is_empty() {
                out.push((name.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

fn finish_email(out: String) -> Result<EmailOutcome, String> {
    serde_json::from_str(&out).map_err(|e| e.to_string())
}

pub async fn run_email(
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    script: Arc<WorkerScript>,
    from: &str,
    to: &str,
    raw: Bytes,
    client: Option<(std::net::IpAddr, String)>,
) -> Result<EmailOutcome, String> {
    let headers = parse_email_headers(&raw);
    let message_id = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("message-id"))
        .map(|(_, v)| v.trim().trim_start_matches('<').trim_end_matches('>').to_string())
        .filter(|v| !v.is_empty());
    let automatic = headers.iter().any(|(k, v)| {
        let v = v.trim().to_ascii_lowercase();
        (k.eq_ignore_ascii_case("auto-submitted") && v != "no") || (k.eq_ignore_ascii_case("precedence") && matches!(v.as_str(), "bulk" | "junk" | "list"))
    });
    let msg_json = serde_json::json!({
        "from": from,
        "to": to,
        "headers": headers,
        "rawSize": raw.len(),
    })
    .to_string();
    let mut state = State::new(edge, snap, &script, ReqInfo::default(), vec![ops::HostBody::Whole(raw, None)]);
    state.email = Some(Inbound { sender: from.to_string(), recipient: to.to_string(), message_id, client, automatic });
    run_handler(state, script, Handler::Email, msg_json, finish_email)
        .await
        .map_err(|e| e.message("email"))
}

fn finish_scheduled(_: String) -> Result<(), String> {
    Ok(())
}

pub async fn run_scheduled(
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    script: Arc<WorkerScript>,
    cron: &str,
    scheduled_ms: u64,
) -> Result<(), String> {
    let ctrl_json = serde_json::json!({
        "cron": cron,
        "scheduledTime": scheduled_ms,
    })
    .to_string();
    let state = State::new(edge, snap, &script, ReqInfo::default(), Vec::new());
    run_handler(state, script, Handler::Scheduled, ctrl_json, finish_scheduled)
        .await
        .map_err(|e| e.message("scheduled"))
}

fn finish_workflow(out: String) -> Result<String, String> {
    Ok(out)
}

/// Run one execution of a workflow instance (crate::workers::workflows):
/// `input` names the class, the event and the steps done so far, and the
/// answer is the JSON outcome the prelude settled on. `Busy` when no worker
/// slot came free, so that nothing ran and nothing is to be counted.
pub async fn run_workflow(
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    script: Arc<WorkerScript>,
    input: String,
) -> Result<String, workflows::ExecError> {
    let state = State::new(edge, snap, &script, ReqInfo::default(), Vec::new());
    match run_handler(state, script, Handler::Workflow, input, finish_workflow).await {
        Ok(out) => Ok(out),
        Err(RunError::Busy) => Err(workflows::ExecError::Busy),
        Err(e) => Err(workflows::ExecError::Failed(e.message("workflow"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_check_and_transform() {
        assert!(check_syntax("export default { async fetch(request) { return new Response('hi'); } }").is_ok());
        assert!(check_syntax("addEventListener('fetch', e => e.respondWith(new Response('x')))").is_ok());
        assert!(check_syntax("export default { fetch( { ").is_err());
        assert_eq!(transform("  export default {}"), "  globalThis.__default = {}");
    }

    #[test]
    fn email_worker_forwards_and_rejects() {
        let raw = b"From: Alice <a@ex.com>\r\nSubject: Hello\r\n\r\nBody text".to_vec();
        let headers = parse_email_headers(&raw);
        assert!(headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("subject") && v == "Hello"));

        let script = WorkerScript {
            secret_vars: None,
            owner: None,
            name: "mail-router".into(),
            script: r#"
                export default {
                    async email(message, env, ctx) {
                        const subj = message.headers.get("subject");
                        if (subj === "SPAM") {
                            message.setReject("spam blocked");
                            return;
                        }
                        const body = await new Response(message.raw).text();
                        if (body.includes("Body")) {
                            await message.forward(env.DEST);
                        }
                    }
                }
            "#.into(),
            vars: std::collections::BTreeMap::from([("DEST".into(), "dest@other.example".into())]),
            kv_bindings: Default::default(),
            d1_bindings: Default::default(),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        let dir = std::env::temp_dir().join(format!("fucf-ew-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let edge = Arc::new(Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let out = rt.block_on(run_email(edge.clone(), store.snapshot(), Arc::new(script.clone()), "a@ex.com", "hi@fucloudflare.com", Bytes::from(raw), None)).unwrap();
        assert_eq!(out, EmailOutcome { reject: None, forwards: vec!["dest@other.example".into()] });

        let spam = b"Subject: SPAM\r\n\r\nbuy now".to_vec();
        let out2 = rt.block_on(run_email(edge, store.snapshot(), Arc::new(script), "s@ex.com", "hi@fucloudflare.com", Bytes::from(spam), None)).unwrap();
        assert_eq!(out2.reject.as_deref(), Some("spam blocked"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What the scripted PostgreSQL server answers in the binding test: the
    /// parameters echoed back as typed columns, or an error for `boom`.
    fn hyperdrive_answer(sql: &str, params: &[Option<String>]) -> Vec<u8> {
        use hyperdrive::conn::tests::{data_row, msg, text_columns};
        if sql.contains("boom") {
            return msg(b'E', b"SERROR\0VERROR\0C42P01\0Mrelation \"boom\" does not exist\0P15\0\0");
        }
        // PostgreSQL prints booleans as t and f, whatever spelling it read
        let values: Vec<Option<&str>> = params
            .iter()
            .map(|p| match p.as_deref() {
                Some("true") => Some("t"),
                Some("false") => Some("f"),
                p => p,
            })
            .collect();
        let mut out = text_columns(&["n", "s", "b", "j", "missing"], &[23, 25, 16, 3802, 25]);
        out.extend(data_row(&values));
        out.extend(msg(b'C', b"SELECT 1\0"));
        out
    }

    #[test]
    fn a_worker_queries_postgres_through_its_hyperdrive_binding_and_sees_no_real_password() {
        let dir = std::env::temp_dir().join(format!("fucf-hd-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let port = rt.block_on(hyperdrive::conn::tests::scripted_server(hyperdrive_answer));
        let config = rt
            .block_on(store.save_hyperdrive_config_async(
                None,
                serde_json::json!({
                    "name": "shop-db",
                    "origin": { "scheme": "postgres", "host": "127.0.0.1", "port": port, "database": "shop", "user": "app", "password": "test-only-password" },
                    "mtls": { "sslmode": "disable" },
                }),
                false,
                true,
            ))
            .unwrap();
        let edge_val = Edge::new(
            store.clone(),
            Arc::new(crate::edge::cache::Cache::new(1 << 20)),
            Arc::new(crate::edge::waf::Waf::new()),
            vec![],
        )
        .unwrap();
        edge_val.hyperdrive.set_allow_private(true);
        let edge = Arc::new(edge_val);

        let script = WorkerScript {
            secret_vars: None,
            owner: None,
            name: "hd-worker".into(),
            script: r#"
                export default {
                    async fetch(request, env) {
                        const hd = env.HYPERDRIVE;
                        let connectErr = "";
                        try { hd.connect(); } catch (e) { connectErr = String(e.message); }
                        const r = await hd.query("SELECT $1::int AS n, $2 AS s, $3 AS b, $4 AS j, $5 AS missing", [42, "o'k", true, { a: [1, 2] }, null]);
                        const arr = await hd.query({ text: "SELECT $1, $2, $3, $4, $5", values: [7, "x", false, undefined, [1, "a\"b"]], rowMode: "array" });
                        let err = {};
                        try { await hd.query("SELECT * FROM boom"); } catch (e) { err = { message: e.message, code: e.code, position: e.position }; }
                        let forged = "";
                        try { __hyperdriveQuery(JSON.stringify({ id: "someone-else", sql: "SELECT 1" })); } catch (e) { forged = String(e); }
                        return Response.json({
                            host: hd.host, port: hd.port, user: hd.user, database: hd.database,
                            password: hd.password, connectionString: hd.connectionString,
                            connectErr, command: r.command, rowCount: r.rowCount, row: r.rows[0],
                            fields: r.fields.map((f) => f.name + ":" + f.dataTypeID).join(","),
                            arr: arr.rows[0], err, forged,
                        });
                    },
                }
            "#
            .into(),
            vars: Default::default(),
            kv_bindings: Default::default(),
            d1_bindings: Default::default(),
            hyperdrive_bindings: std::collections::BTreeMap::from([("HYPERDRIVE".into(), config.id.clone())]),
            workflow_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: vec![],
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        let info = ReqInfo { method: "GET".into(), host: "test.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge.clone(), store.snapshot(), Arc::new(script), info, Bytes::new())).unwrap();
        assert_eq!(resp.status(), 200);
        let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains("test-only-password"));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let host = format!("{}.hyperdrive.local", config.id);
        assert_eq!(v["host"], host.as_str());
        assert_eq!((v["port"].as_u64(), v["user"].as_str(), v["database"].as_str()), (Some(5432), Some("app"), Some("shop")));
        assert_eq!(v["password"], hyperdrive::PLACEHOLDER_PASSWORD);
        let expected = format!("postgresql://app:{}@{host}:5432/shop?sslmode=disable", hyperdrive::PLACEHOLDER_PASSWORD);
        assert_eq!(v["connectionString"], expected.as_str());
        assert!(v["connectErr"].as_str().unwrap().contains("query(sql, params)"));
        assert_eq!((v["command"].as_str(), v["rowCount"].as_u64()), (Some("SELECT"), Some(1)));
        assert_eq!(v["fields"], "n:23,s:25,b:16,j:3802,missing:25");
        assert_eq!(v["row"], serde_json::json!({ "n": 42, "s": "o'k", "b": true, "j": { "a": [1, 2] }, "missing": null }));
        assert_eq!(v["arr"], serde_json::json!([7, "x", false, null, "{\"1\",\"a\\\"b\"}"]));
        assert_eq!(v["err"], serde_json::json!({ "message": "relation \"boom\" does not exist", "code": "42P01", "position": "15" }));
        assert!(v["forged"].as_str().unwrap().contains("unauthorized Hyperdrive binding"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_worker_writes_analytics_engine_points_without_waiting_and_a_query_reads_them_back() {
        let dir = std::env::temp_dir().join(format!("fucf-ae-w-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let edge_val = Edge::new(
            store.clone(),
            Arc::new(crate::edge::cache::Cache::new(1 << 20)),
            Arc::new(crate::edge::waf::Waf::new()),
            vec![],
        )
        .unwrap();
        edge_val.analytics_engine.enable(&dir.join("analytics-engine.sqlite"), 90, 16).unwrap();
        let edge = Arc::new(edge_val);
        let script = WorkerScript {
            secret_vars: None,
            owner: None,
            name: "ae-worker".into(),
            script: r#"
                export default {
                    async fetch(request, env) {
                        const r = env.CLICKS.writeDataPoint({ blobs: ["/home", new Uint8Array([104, 105]), null], doubles: [1.5, NaN], indexes: ["user-1"] });
                        env.CLICKS.writeDataPoint();
                        env.CLICKS.writeDataPoint({ indexes: ["x".repeat(200)] });
                        const errs = [];
                        const bad = [{ blobs: [1] }, { doubles: ["1"] }, { blobs: new Array(21).fill("") }, { indexes: ["a", "b"] }, "text", { blobs: "a" }, [1]];
                        for (const p of bad) {
                            try { env.CLICKS.writeDataPoint(p); errs.push("none"); } catch (e) { errs.push(e instanceof TypeError ? "TypeError" : String(e)); }
                        }
                        let forged = "";
                        try { __aeWrite(JSON.stringify({ dataset: "someone_else", point: {} })); } catch (e) { forged = String(e); }
                        // past 250 points in one invocation they are dropped, with no error
                        for (let i = 0; i < 300; i++) env.CLICKS.writeDataPoint({ doubles: [i] });
                        return Response.json({ returned: r === undefined ? "undefined" : String(r), errs, forged, hasOther: env.OTHER === undefined });
                    },
                }
            "#
            .into(),
            vars: Default::default(),
            kv_bindings: Default::default(),
            d1_bindings: Default::default(),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: std::collections::BTreeMap::from([("CLICKS".into(), "clicks".into())]),
            send_email_bindings: Default::default(),
            cache_options: None,
            workflow_bindings: Default::default(),
            crons: vec![],
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        let info = ReqInfo { method: "GET".into(), host: "test.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge.clone(), store.snapshot(), Arc::new(script), info, Bytes::new())).unwrap();
        assert_eq!(resp.status(), 200);
        let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["returned"], "undefined");
        assert_eq!(v["errs"], serde_json::json!(vec!["TypeError"; 7]));
        assert!(v["forged"].as_str().unwrap().contains("unauthorized Analytics Engine binding"), "{v}");
        assert_eq!(v["hasOther"], true);

        // nothing was written while the Worker ran: the points wait for the writer
        let engine = edge.analytics_engine.clone();
        let c = engine.counters.json();
        // 3 good points and the 2 refused on the host side count toward 250
        assert_eq!((c["accepted"].as_u64(), c["rejected"].as_u64(), c["dropped_invocation_limit"].as_u64(), c["truncated"].as_u64()), (Some(248), Some(2), Some(55), Some(1)));
        assert_eq!(c["written"], 0);
        assert_eq!(engine.flush().unwrap(), 248);
        let a = engine
            .query("SELECT blob1, blob2, blob3, double1, double2, index1, dataset FROM clicks WHERE blob1 = '/home'", analytics_engine::QUERY_TIME, 10)
            .unwrap();
        assert_eq!(a.rows, vec![vec![
            serde_json::json!("/home"), serde_json::json!("hi"), serde_json::json!(""), serde_json::json!(1.5), serde_json::Value::Null, serde_json::json!("user-1"), serde_json::json!("clicks"),
        ]]);
        let a = engine.query("SELECT max(length(index1)), count(*), max(double1) FROM clicks", analytics_engine::QUERY_TIME, 10).unwrap();
        assert_eq!(a.rows, vec![vec![serde_json::json!(96), serde_json::json!(248), serde_json::json!(244.0)]]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_worker_is_told_who_the_visitor_is_by_the_edge_not_by_the_visitor() {
        let dir = std::env::temp_dir().join(format!("fucf-who-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let edge = Arc::new(Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap());
        let code = r#"export default { fetch(request) {
            const h = (n) => request.headers.get(n);
            return Response.json({ cf: request.cf, claims: [h("cf-connecting-ip"), h("fcf-connecting-ip"), h("cf-ipcountry"), h("fcf-ipcountry"), h("x-real-ip"), h("cf-visitor"), h("cf-ray")], other: h("x-other") });
        } }"#;
        let change = crate::store::WorkerChange { script: Some(code.into()), ..Default::default() };
        let script = Arc::new(rt.block_on(store.change_worker_async(None, "who", change)).unwrap());
        let claims = ["cf-connecting-ip", "fcf-connecting-ip", "cf-ipcountry", "fcf-ipcountry", "x-real-ip", "cf-visitor", "cf-ray", "x-other"];
        let info = ReqInfo {
            method: "GET".into(), host: "test.example".into(), path: "/".into(), ssl: true,
            ip: Some("192.0.2.10".parse().unwrap()), country: "NL".into(),
            headers: claims.iter().map(|n| (n.to_string(), "claimed".to_string())).collect(),
            ..Default::default()
        };
        let resp = rt.block_on(run(edge, store.snapshot(), script, info, Bytes::new())).unwrap();
        let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((v["cf"]["clientIp"].as_str(), v["cf"]["country"].as_str()), (Some("192.0.2.10"), Some("NL")), "{v}");
        assert_eq!((v["claims"].clone(), v["other"].as_str()), (serde_json::json!(["192.0.2.10", null, "NL", null, "192.0.2.10", "{\"scheme\":\"https\"}", null]), Some("claimed")), "{v}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_worker_sends_mail_only_through_its_own_binding_and_as_its_zone() {
        let dir = std::env::temp_dir().join(format!("fucf-se-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        store.create_zone("example.com").unwrap();
        let edge = Arc::new(Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap());
        let code = r#"
            import { EmailMessage } from "cloudflare:email";
            export default {
                async fetch(request, env) {
                    const out = {};
                    const raw = "From: Shop <hello@example.com>\r\nTo: x@dest.example\r\nSubject: hi\r\n\r\nhello\r\n";
                    const attempt = async (key, f) => { try { out[key] = await f(); } catch (e) { out[key] = "error: " + (e && e.message || e); } };
                    await attempt("unkeyed", () => env.MAILER.send(new EmailMessage("hello@example.com", "x@dest.example", raw)));
                    await attempt("bytes", () => env.MAILER.send(new EmailMessage("hello@example.com", "x@dest.example", new TextEncoder().encode(raw))));
                    await attempt("forged", () => __sendEmail(JSON.stringify({ binding: "NOPE", reply: false, from: "hello@example.com", to: ["x@dest.example"], bodyId: 0 })));
                    await attempt("noReply", () => __sendEmail(JSON.stringify({ reply: true, from: "hello@example.com", to: ["x@dest.example"], bodyId: 0 })));
                    out.kind = typeof env.MAILER.send;
                    out.isClass = typeof EmailMessage;
                    return Response.json(out);
                },
            }
        "#;
        let change = crate::store::WorkerChange {
            script: Some(code.into()),
            send_email_bindings: Some(std::collections::BTreeMap::from([("MAILER".into(), crate::items::SendEmailBinding::default())])),
            ..Default::default()
        };
        let script = rt.block_on(store.change_worker_async(None, "mailer", change)).unwrap();
        let info = ReqInfo { method: "GET".into(), host: "test.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let call = |store: &Arc<crate::store::Store>| {
            let resp = rt.block_on(run(edge.clone(), store.snapshot(), Arc::new(script.clone()), info.clone(), Bytes::new())).unwrap();
            assert_eq!(resp.status(), 200);
            let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        };
        let v = call(&store);
        assert_eq!((v["kind"].as_str(), v["isClass"].as_str()), (Some("function"), Some("function")), "{v}");
        assert!(v["unkeyed"].as_str().unwrap().contains("DKIM"), "the zone has no key yet: {v}");
        assert!(v["forged"].as_str().unwrap().contains("not a send_email binding"), "{v}");
        assert!(v["noReply"].as_str().unwrap().contains("email handler"), "{v}");
        // with a key the message is fine; this test node has no sending side to hand it to
        let zone = store.list_zones()[0].id.clone();
        let body = serde_json::json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_2048() });
        rt.block_on(crate::dkim::patch(&store, &zone, &body)).unwrap();
        let v = call(&store);
        for key in ["unkeyed", "bytes"] {
            assert!(v[key].as_str().unwrap().contains("does not send mail"), "{key}: {v}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn worker_kv_d1_cron_and_webcrypto_integration() {
        let dir = std::env::temp_dir().join(format!("fucf-w2-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let kv_store = kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap();
        let d1_store = db::D1Store::open(dir.join("d1"), store.clock(), "au".into()).unwrap();
        let ns = kv_store.create_namespace("ns1").unwrap();
        let d1 = d1_store.create_database("db1").unwrap();

        let edge_val = Edge::new(
            store.clone(),
            Arc::new(crate::edge::cache::Cache::new(1 << 20)),
            Arc::new(crate::edge::waf::Waf::new()),
            vec![],
        )
        .unwrap();
        let _ = edge_val.kv.set(kv_store.clone());
        let _ = edge_val.d1.set(d1_store.clone());
        let edge = Arc::new(edge_val);

        let script = WorkerScript {
            secret_vars: None,
            owner: None,
            name: "m2-worker".into(),
            script: r#"
                export default {
                    async fetch(request, env, ctx) {
                        const u = new URL(request.url);
                        if (u.pathname === "/redir") {
                            return Response.redirect("https://example.com/next", 301);
                        }

                        // KV test
                        await env.KV.put("k1", JSON.stringify({ hello: "world" }), { metadata: { v: 1 } });
                        await env.KV.put("k2", "two");
                        const m = await env.KV.get(["k1", "k2"], { type: "text" });
                        const wm = await env.KV.getWithMetadata("k1", "json");
                        const lst = await env.KV.list({ prefix: "k" });
                        const st = await env.KV.get("k2", "stream");
                        const rdr = st.getReader();
                        const ch1 = await rdr.read();
                        const ch2 = await rdr.read();
                        const streamText = (!ch1.done && ch2.done) ? new TextDecoder().decode(ch1.value) : "bad";

                        // D1 test
                        await env.DB.exec("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, val TEXT);");
                        await env.DB.prepare("INSERT INTO items (id, val) VALUES (?, ?)").bind(1, "ok").run();
                        let undErr = false;
                        try { env.DB.prepare("SELECT ?").bind(undefined); } catch (e) { undErr = String(e).includes("D1_TYPE_ERROR"); }
                        const row = await env.DB.prepare("SELECT val FROM items WHERE id = ?").bind(1).first("val");

                        // WebCrypto + TextEncoder/TextDecoder + Map
                        const enc = new TextEncoder();
                        const dec = new TextDecoder();
                        const bytes = enc.encode("hello-fucf");
                        const sha = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

                        const hKey = await crypto.subtle.importKey("raw", enc.encode("secret"), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
                        const hSig = await crypto.subtle.sign("HMAC", hKey, bytes);
                        const hOk = await crypto.subtle.verify("HMAC", hKey, hSig, bytes);
                        // RFC 6238's SHA-1 key at T=59: the counter 1
                        const tKey = await crypto.subtle.importKey("raw", enc.encode("12345678901234567890"), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
                        const tMac = new Uint8Array(await crypto.subtle.sign("HMAC", tKey, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1])));
                        const tOff = tMac[19] & 15;
                        const totp = (((tMac[tOff] & 127) << 24) | (tMac[tOff + 1] << 16) | (tMac[tOff + 2] << 8) | tMac[tOff + 3]) % 100000000;

                        const ec = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
                        const eSig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ec.privateKey, bytes);
                        const eOk = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, ec.publicKey, eSig, bytes);

                        const aes = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
                        const iv = crypto.getRandomValues(new Uint8Array(12));
                        const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("aad") }, aes, bytes);
                        const pt = dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: enc.encode("aad") }, aes, ct));

                        const uuid = crypto.randomUUID();
                        return Response.json({
                            kvMapSize: m.size,
                            kvMeta: wm.metadata.v,
                            kvListLen: lst.keys.length,
                            kvStreamText: streamText,
                            d1Row: row,
                            d1UndefinedErr: undErr,
                            shaLen: sha.length,
                            hmacOk: hOk,
                            totp,
                            ecdsaOk: eOk,
                            aesRoundTrip: pt,
                            uuidLen: uuid.length,
                        });
                    },
                    async scheduled(controller, env, ctx) {
                        controller.noRetry();
                        ctx.waitUntil(env.KV.put("cron_last", controller.cron + "@" + controller.scheduledTime));
                    }
                }
            "#.into(),
            vars: Default::default(),
            kv_bindings: std::collections::BTreeMap::from([("KV".into(), ns.id.clone())]),
            d1_bindings: std::collections::BTreeMap::from([("DB".into(), d1.id.clone())]),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: vec!["*/5 * * * *".into()],
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };

        let rt = tokio::runtime::Runtime::new().unwrap();
        let info = ReqInfo {
            method: "GET".into(),
            host: "test.example".into(),
            path: "/test".into(),
            ssl: true,
            ..Default::default()
        };
        let resp = rt.block_on(run(edge.clone(), store.snapshot(), Arc::new(script.clone()), info, Bytes::new())).unwrap();
        assert_eq!(resp.status(), 200);
        let body_bytes = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(v["kvMapSize"], 2);
        assert_eq!(v["kvMeta"], 1);
        assert_eq!(v["kvListLen"], 2);
        assert_eq!(v["kvStreamText"], "two");
        assert_eq!(v["d1Row"], "ok");
        assert_eq!(v["d1UndefinedErr"], true);
        assert_eq!(v["shaLen"], 32);
        assert_eq!(v["hmacOk"], true);
        assert_eq!(v["totp"], 94287082, "RFC 6238 SHA-1 vector");
        assert_eq!(v["ecdsaOk"], true);
        assert_eq!(v["aesRoundTrip"], "hello-fucf");
        assert_eq!(v["uuidLen"], 36);

        // Redirect test
        let info_r = ReqInfo {
            method: "GET".into(),
            host: "test.example".into(),
            path: "/redir".into(),
            ssl: true,
            ..Default::default()
        };
        let resp_r = rt.block_on(run(edge.clone(), store.snapshot(), Arc::new(script.clone()), info_r, Bytes::new())).unwrap();
        assert_eq!(resp_r.status(), 301);
        assert_eq!(resp_r.headers().get("location").unwrap(), "https://example.com/next");

        // Scheduled cron execution test
        rt.block_on(run_scheduled(edge, store.snapshot(), Arc::new(script), "*/5 * * * *", 1700000000000)).unwrap();
        let cron_val = kv_store.get_with_metadata(&ns.id, "cron_last").unwrap().unwrap();
        assert_eq!(cron_val.0.as_ref(), b"*/5 * * * *@1700000000000");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn webcrypto_rsa_pkcs1_v1_5_sign_and_verify() {
        let dir = std::env::temp_dir().join(format!("fucf-rsa-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let edge = Arc::new(Edge::new(
            store.clone(),
            Arc::new(crate::edge::cache::Cache::new(1 << 20)),
            Arc::new(crate::edge::waf::Waf::new()),
            vec![],
        ).unwrap());
        let pkcs8_b64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCm7Bz6h24lK4NcqPbzbSGty7tHeaGKRMO1Zwuf9Z9hkR2fQbYZvpS7ehvbnd9k3eLyYRiu1YG7E9yefj44omWpTGfxzdHMQIAD0ZRjScCUmc8OcQ2rQ3rHZasUv+i9koBw63H/2jEMq7TmmARwlcTJLy5/mNvRmBxG2FTA8rXWVm1TZlRsZlVnR0mzr66wFPncqtk3IDmG0CYcghb5Xnz2jC9eajyhQumymZO9EVvIgPwMX8oGBoXSTMKwbWTgV+OsbblljPFzegCmipZMnRcyF4se8fxN/tH3ufdbonNa0+2YLteTheZzBNPdx65GTHXLBDfG3qqEVUCw8ci74rg/AgMBAAECggEATshG3xmXa1SvscaPk5Gw4Rm0gQYPr7ZH1nDVpEAl4sM+g2FcxKbWBOwbhNpsyusMx4/7Od1MVxMHQAjebhV7vN1ye8ZEHE5e/S5oBjqTea9kcfD63hfBtaWvCuKOwxaHp4QAcJy3JL9P6Lvb8JVHZRrvK8rmCPTtd6R3z/9dwlSRb7a31QBGEkuba3UlwKoeDKK2oC3vwZJ5TXJGx1zQ2I5d4nAIOG5Q70/GOHdWPlaMYv0GI7zKgYnJw2btUVfJ4I/0TSj3YV+y3oltOLrmesCEtfcclgJQbG/AYsyh4uJnqDATvqH0fucErzmd9CrxJRSZ/mLLIXmjG4yZ1Qoe9QKBgQDhrDkL38QX1tbz/ScZCWirWyO2xSk+mnuZDnBUqKupGyTxteyENLGTmN9CKqefM8+I3yKwyYH/DE2k3Qx8NqpSh8NujDesCebXEsYo8bqskd03uFRZFVy7BrmVHw5uw9AC+kXuxktHTmJmxsQASri7K1VA9TaHTjyIeFXKCLELKwKBgQC9WrXcAM/qxWoNIP3gE+WtM6/E74mGo+1FfGFNG8ddFYwKyggdw6J4MJKstYmS9BaPbHEX/RepVB+5DA/Me9WbK9eaNs7iLzSJb6WXaxSLbY5OZd5EZvX7wXLBkT/QEnmyaD+Fn9kc3LExzvqIY6DT79JDHViF5XU1CQbhf/WtPQKBgQCuGa/o+TjPK2+pzCPdrOSTTjy/RFwNcCDqc7k1lurYC5j04OUXGY/lzopvAXlP2SjC72JUASHJIjTEe8SmD4ZXJWYgYwyQLRNp2ZIHBHZ/rAh+dDaeg1yG7Sk/YjZAPdC8e1h4XYK2AELqB24uy3a47zVWZ9cpi7Inlq6YrxvnAQKBgFn0Y/zWLfAcRNtj1vfCvBPiQBhQq4bZDXk7M4ZMMhPYjqT5gY2SSPbMLIH75BV5+9W68KcyxzDcFA322vKLydhjpZNPgk0Vm+HGtmYOqr3qF/bKkiLwvt8Q8ZFfjW8tt763o6W5YI1DkrJU39Q3cEn+3maf5FQHw/ykAy7ReUcJAoGAT0gHWzQ6eeSHqPOaBoj9geCYJIEW9+4hLUc+56Z5cpa2egm15VoIRCWcwDwflVPtJoRdgyGTYHWwYjmufixkqgFpYAh/XKrel2UCDyQWS6g4ktYH29YwRD3ClFr62dURJS8h+8zTdcBCqqjPC7i5hp6DwqkL1c6As+R12zDv6Oo=";
        let spki_b64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApuwc+oduJSuDXKj2820hrcu7R3mhikTDtWcLn/WfYZEdn0G2Gb6Uu3ob253fZN3i8mEYrtWBuxPcnn4+OKJlqUxn8c3RzECAA9GUY0nAlJnPDnENq0N6x2WrFL/ovZKAcOtx/9oxDKu05pgEcJXEyS8uf5jb0ZgcRthUwPK11lZtU2ZUbGZVZ0dJs6+usBT53KrZNyA5htAmHIIW+V589owvXmo8oULpspmTvRFbyID8DF/KBgaF0kzCsG1k4FfjrG25ZYzxc3oApoqWTJ0XMheLHvH8Tf7R97n3W6JzWtPtmC7Xk4XmcwTT3ceuRkx1ywQ3xt6qhFVAsPHIu+K4PwIDAQAB";
        let script = WorkerScript {
            secret_vars: None,
            owner: None,
            name: "rsa-test".into(),
            script: r#"
                export default {
                    async fetch(req, env) {
                        const dec = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
                        const priv = await crypto.subtle.importKey("pkcs8", dec(env.PKCS8), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
                        const pub = await crypto.subtle.importKey("spki", dec(env.SPKI), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
                        const msg = new TextEncoder().encode("rsa-payload");
                        const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", priv, msg);
                        const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pub, sig, msg);
                        const bad = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pub, sig, new TextEncoder().encode("tampered"));
                        return Response.json({ ok, bad });
                    }
                }
            "#.into(),
            vars: std::collections::BTreeMap::from([
                ("PKCS8".into(), pkcs8_b64.into()),
                ("SPKI".into(), spki_b64.into()),
            ]),
            kv_bindings: Default::default(),
            d1_bindings: Default::default(),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let info = ReqInfo { method: "GET".into(), host: "t.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge, store.snapshot(), Arc::new(script), info, Bytes::new())).unwrap();
        let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["bad"], false);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn text_decoder_encodings_and_native_base64() {
        let dir = std::env::temp_dir().join(format!("fucf-text-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let edge = Arc::new(Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap());
        let script = WorkerScript {
            name: "text-test".into(),
            script: r#"
                export default {
                    async fetch() {
                        const r = {};
                        r.gbk = new TextDecoder("gb2312").decode(new Uint8Array([0xd6, 0xd0, 0xce, 0xc4]));
                        r.gbkName = new TextDecoder("GBK").encoding;
                        r.big5 = new TextDecoder("big5").decode(new Uint8Array([0xb4, 0xfa, 0xb8, 0xd5]));
                        r.utf8 = new TextDecoder().decode(new Uint8Array([0xef, 0xbb, 0xbf, 0xe4, 0xb8, 0xad]));
                        try { new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array([0xff])); r.fatal = "no"; } catch (e) { r.fatal = e.name; }
                        try { new TextDecoder("no-such"); r.unknown = "no"; } catch (e) { r.unknown = e.name; }
                        r.btoa = btoa("ÿ\u0000hi");
                        r.atob = atob(" /w Bo aQ== ").length;
                        try { btoa("中"); r.btoaWide = "no"; } catch (e) { r.btoaWide = "threw"; }
                        const big = new Uint8Array(256 * 1024); for (let i = 0; i < big.length; i += 4096) big[i + 4095] = 255;
                        const t = Date.now();
                        const b64 = big.toBase64();
                        const back = Uint8Array.fromBase64(b64);
                        r.roundTrip = back.length === big.length && back[4095] === 255 && back[262143] === 255;
                        r.ms = Date.now() - t;
                        r.url = new Uint8Array([251, 255]).toBase64({ alphabet: "base64url", omitPadding: true });
                        r.fromUrl = Array.from(Uint8Array.fromBase64("-_8", { alphabet: "base64url" })).join(",");
                        r.encodeInto = new TextEncoder().encodeInto("中a", new Uint8Array(8)).written;
                        return Response.json(r);
                    }
                }
            "#.into(),
            owner: None,
            vars: Default::default(),
            secret_vars: None,
            kv_bindings: Default::default(),
            d1_bindings: Default::default(),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let info = ReqInfo { method: "GET".into(), host: "t.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge, store.snapshot(), Arc::new(script), info, Bytes::new())).unwrap();
        let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["gbk"], "中文");
        assert_eq!(v["gbkName"], "gbk");
        assert_eq!(v["big5"], "測試");
        assert_eq!(v["utf8"], "中");
        assert_eq!(v["fatal"], "TypeError");
        assert_eq!(v["unknown"], "RangeError");
        assert_eq!(v["btoa"], "/wBoaQ==");
        assert_eq!(v["atob"], 4);
        assert_eq!(v["btoaWide"], "threw");
        assert_eq!(v["roundTrip"], true, "{v}");
        assert!(v["ms"].as_u64().unwrap() < 5_000, "256 KiB of base64 took {} ms", v["ms"]);
        assert_eq!(v["url"], "-_8");
        assert_eq!(v["fromUrl"], "251,255");
        assert_eq!(v["encodeInto"], 4);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cross_worker_kv_d1_isolation_and_pbkdf2() {
        let dir = std::env::temp_dir().join(format!("fucf-wk-iso-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("cfg.json"), vec![]).unwrap());
        let edge = Arc::new(Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap());
        let kv_store = kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap();
        let d1_store = db::D1Store::open(dir.join("d1"), store.clock(), "au".into()).unwrap();
        let ns_allowed = kv_store.create_namespace("allowed").unwrap();
        let ns_secret = kv_store.create_namespace("secret").unwrap();
        kv_store.put(&ns_secret.id, "k", b"topsecret", None, None, None).unwrap();
        let db_allowed = d1_store.create_database("allowed").unwrap();
        let db_secret = d1_store.create_database("secret").unwrap();
        d1_store.exec(&db_secret.id, "CREATE TABLE s (v TEXT); INSERT INTO s VALUES ('secret');").unwrap();
        let _ = edge.kv.set(kv_store);
        let _ = edge.d1.set(d1_store);

        let script = WorkerScript {
            secret_vars: None,
            owner: None,
            name: "iso-test".into(),
            script: format!(
                r#"
                export default {{
                    async fetch(req, env) {{
                        let kvBlocked = false;
                        try {{
                            JSON.parse(__kvGet(JSON.stringify({{ ns_id: "{ns_secret}", key: "k", type: "text" }})));
                        }} catch (e) {{
                            kvBlocked = String(e).includes("unauthorized");
                        }}
                        let d1Blocked = false;
                        try {{
                            JSON.parse(__d1Query(JSON.stringify({{ db_id: "{db_secret}", sql: "SELECT * FROM s", params: [] }})));
                        }} catch (e) {{
                            d1Blocked = String(e).includes("unauthorized");
                        }}
                        const pw = new TextEncoder().encode("password");
                        const salt = new TextEncoder().encode("salt");
                        const baseKey = await crypto.subtle.importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
                        const bits = await crypto.subtle.deriveBits({{ name: "PBKDF2", salt, iterations: 1, hash: "SHA-256" }}, baseKey, 256);
                        const hex = Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, "0")).join("");
                        return Response.json({{ kvBlocked, d1Blocked, hex }});
                    }}
                }}
                "#,
                ns_secret = ns_secret.id,
                db_secret = db_secret.id,
            ),
            vars: Default::default(),
            kv_bindings: std::collections::BTreeMap::from([("KV".into(), ns_allowed.id)]),
            d1_bindings: std::collections::BTreeMap::from([("DB".into(), db_allowed.id)]),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let info = ReqInfo { method: "GET".into(), host: "t.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge, store.snapshot(), Arc::new(script), info, Bytes::new())).unwrap();
        let body = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["kvBlocked"], true, "unauthorized KV access must be blocked: {v}");
        assert_eq!(v["d1Blocked"], true, "unauthorized D1 access must be blocked: {v}");
        // RFC 6070 test vector 1: PBKDF2-HMAC-SHA256("password", "salt", 1, 32)
        assert_eq!(v["hex"], "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        let _ = std::fs::remove_dir_all(dir);
    }


    /// A store and an edge in a fresh directory, for running scripts directly.
    fn test_edge(tag: &str) -> (std::path::PathBuf, Arc<crate::store::Store>, Arc<Edge>) {
        let dir = std::env::temp_dir().join(format!("fucf-{tag}-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let edge = Arc::new(
            Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap(),
        );
        (dir, store, edge)
    }

    fn script_named(name: &str, src: &str) -> Arc<WorkerScript> {
        Arc::new(WorkerScript {
            secret_vars: None,
            owner: None,
            name: name.into(),
            script: src.into(),
            vars: Default::default(),
            kv_bindings: Default::default(),
            d1_bindings: Default::default(),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        })
    }

    /// A runtime with a single blocking thread, so consecutive invocations
    /// run on the very same OS thread: whatever a thread-local or a reused
    /// engine kept would show up in the next one.
    fn one_thread_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().worker_threads(1).max_blocking_threads(1).enable_all().build().unwrap()
    }

    /// Run `script` for `POST https://t.example{path}` with `body`: the
    /// status, headers and body of the response, or the error's status.
    fn post(
        rt: &tokio::runtime::Runtime,
        edge: &Arc<Edge>,
        store: &Arc<crate::store::Store>,
        script: &Arc<WorkerScript>,
        path: &str,
        body: &[u8],
    ) -> (u16, hyper::HeaderMap, Bytes) {
        let info = ReqInfo { method: "POST".into(), host: "t.example".into(), path: path.into(), ssl: true, ..Default::default() };
        match rt.block_on(run(edge.clone(), store.snapshot(), script.clone(), info, Bytes::copy_from_slice(body))) {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let headers = resp.headers().clone();
                let bytes = rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
                (status, headers, bytes)
            }
            Err(e) => (e.status, hyper::HeaderMap::new(), Bytes::new()),
        }
    }

    /// `GET url` to `script`: the status and body, or the error's status.
    fn get(rt: &tokio::runtime::Runtime, edge: &Arc<Edge>, store: &Arc<crate::store::Store>, script: &Arc<WorkerScript>, url: &str) -> (u16, hyper::HeaderMap, String) {
        let uri: hyper::Uri = url.parse().unwrap();
        let info = ReqInfo {
            method: "GET".into(), host: uri.host().unwrap().into(), path: uri.path().into(), query: uri.query().unwrap_or("").into(), ssl: true, ..Default::default()
        };
        match rt.block_on(run(edge.clone(), store.snapshot(), script.clone(), info, Bytes::new())) {
            Ok(resp) => {
                let (parts, body) = resp.into_parts();
                let bytes = rt.block_on(http_body_util::BodyExt::collect(body)).unwrap().to_bytes();
                (parts.status.as_u16(), parts.headers, String::from_utf8_lossy(&bytes).into_owned())
            }
            Err(e) => (e.status, hyper::HeaderMap::new(), String::new()),
        }
    }

    /// The Worker of the user's report: what `caches.default` keeps is given
    /// again until it expires, its body every time.
    #[test]
    fn caches_default_keeps_an_answer_for_as_long_as_it_says() {
        let (dir, store, edge) = test_edge("cacheapi");
        let rt = tokio::runtime::Runtime::new().unwrap();
        let src = r#"
            let n = 0;
            export default {
              async fetch(request, env, ctx) {
                const cache = caches.default;
                const key = new Request(request.url, { method: "GET" });
                const hit = await cache.match(key);
                if (hit) return hit;
                const resp = new Response(`generated ${Math.random()} ${n++}`, {
                  headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=2" },
                });
                ctx.waitUntil(cache.put(key, resp.clone()));
                return resp;
              },
            };"#;
        let script = script_named("cached", src);
        // (what `waitUntil` was given goes on after the answer: a moment for it)
        let ask = |script: &Arc<WorkerScript>, url: &str| {
            let r = get(&rt, &edge, &store, script, url);
            std::thread::sleep(Duration::from_millis(100));
            r
        };
        let first = ask(&script, "https://t.example/test");
        assert_eq!(first.0, 200);
        assert!(!first.1.contains_key("cf-cache-status"));
        let again = ask(&script, "https://t.example/test");
        assert_eq!((again.0, &again.2), (200, &first.2));
        assert_eq!(again.1["cf-cache-status"], "HIT");
        assert!(!again.1.contains_key("fcf-cache-status"));
        assert_eq!(ask(&script, "https://t.example/test").2, first.2, "a body is read as often as it is asked for");
        assert_ne!(ask(&script, "https://t.example/other").2, first.2);
        // another script, another owner, the same script made anew: none of them sees it
        let mut other = (*script).clone();
        other.name = "cached-too".into();
        assert_ne!(ask(&Arc::new(other), "https://t.example/test").2, first.2);
        let mut other = (*script).clone();
        other.owner = Some("u1".into());
        assert_ne!(ask(&Arc::new(other), "https://t.example/test").2, first.2);
        let mut other = (*script).clone();
        other.created_on = "later".into();
        assert_ne!(ask(&Arc::new(other), "https://t.example/test").2, first.2);
        // a purge of its URL takes it, as it takes the zone's own copies
        let other = ask(&script, "https://t.example/other").2;
        assert_eq!(edge.cache.purge_urls("", &["t.example/other".to_string()], false), 1);
        assert_ne!(ask(&script, "https://t.example/other").2, other);
        std::thread::sleep(Duration::from_millis(2100));
        assert_ne!(ask(&script, "https://t.example/test").2, first.2, "it expired");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The corners of the Cache API, each as Cloudflare has it.
    #[test]
    fn the_cache_api_refuses_drops_and_cuts_what_cloudflare_does() {
        let (dir, store, edge) = test_edge("cacheapi2");
        let rt = tokio::runtime::Runtime::new().unwrap();
        let src = r#"
            const oops = async (f) => { try { await f(); return "no error"; } catch (e) { return e.name + ": " + e.message; } };
            export default { async fetch(request) {
              const out = {};
              const c = await caches.open("mine"), d = caches.default;
              const url = "https://keys.example/a?b=1#frag";
              const ok = (h, body = "0123456789", status = 200) => new Response(body, { status, headers: { "cache-control": "max-age=60", ...h } });
              out.before = (await c.match(url)) === undefined;
              out.put = await c.put(url, ok({ etag: '"v1"', "cache-tag": "t1", "x-a": "1" }));
              const hit = await c.match("https://keys.example/a?b=1");
              out.hit = [hit.status, await hit.text(), hit.headers.get("x-a"), hit.headers.get("cache-tag"), hit.headers.get("cf-cache-status")];
              out.default = (await d.match(url)) === undefined;
              out.named = (await (await caches.open("")).match(url)) === undefined;
              const part = await c.match(new Request(url, { headers: { range: "bytes=2-4" } }));
              out.range = [part.status, await part.text(), part.headers.get("content-range")];
              const same = await c.match(new Request(url, { headers: { "if-none-match": '"v1"' } }));
              out.conditional = [same.status, await same.text()];
              out.post = [(await c.match(new Request(url, { method: "POST" }))) === undefined,
                (await c.match(new Request(url, { method: "POST" }), { ignoreMethod: true })).status];
              out.errors = [
                await oops(() => c.put(new Request(url, { method: "POST" }), ok())),
                await oops(() => c.put(url, ok({}, "x", 206))),
                await oops(() => c.put(url, ok({ vary: "accept, *" }))),
                await oops(async () => { const r = ok(); await r.text(); await c.put(url, r); }),
                await oops(() => new Cache()),
              ];
              const kept = async (h, status) => { const u = "https://keys.example/" + Math.random(); await d.put(u, ok(h, "x", status)); return (await d.match(u)) !== undefined; };
              out.kept = [await kept({}), await kept({ "cache-control": "" }), await kept({ "cache-control": "no-store" }), await kept({ "cache-control": "private" }),
                await kept({ "set-cookie": "a=b" }), await kept({ "set-cookie": "a=b", "cache-control": "private=Set-Cookie, max-age=9" }), await kept({ vary: "accept" })];
              out.delete = [await c.delete(new Request(url, { method: "PUT" })), await c.delete(url), await c.delete(url), (await c.match(url)) === undefined];
              const bytes = new Uint8Array([0, 255, 128, 10]);
              await d.put("https://keys.example/bytes", new Response(bytes, { headers: { "cache-control": "max-age=60" } }));
              out.bytes = [...new Uint8Array(await (await d.match("https://keys.example/bytes")).arrayBuffer())];
              // a 304 is no answer to keep; a compressed one is kept without the compression
              await d.put("https://keys.example/304", new Response(null, { status: 304, headers: { "cache-control": "max-age=60" } }));
              out.notModified = (await d.match("https://keys.example/304")) === undefined;
              const gz = Uint8Array.fromBase64("H4sIAAAAAAAAA8tIzcnJBwCGphA2BQAAAA==");
              await d.put("https://keys.example/gz", new Response(gz, { headers: { "content-encoding": "gzip", etag: '"a"' } }));
              const plain = await d.match("https://keys.example/gz");
              out.gzip = [await plain.text(), plain.headers.get("content-encoding"), plain.headers.get("etag")];
              await d.put("https://keys.example/bad", new Response("not gzip", { headers: { "content-encoding": "gzip" } }));
              out.bad = (await d.match("https://keys.example/bad")) === undefined;
              return Response.json(out);
            } };"#;
        let (status, _, body) = get(&rt, &edge, &store, &script_named("corners", src), "https://t.example/");
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "before": true,
                "hit": [200, "0123456789", "1", null, "HIT"],
                "default": true,
                "named": true,
                "range": [206, "234", "bytes 2-4/10"],
                "conditional": [304, ""],
                "post": [true, 200],
                "errors": [
                    "TypeError: Cannot cache response to non-GET request.",
                    "TypeError: Cannot cache response to a range request (206 Partial Content).",
                    "TypeError: Cannot cache response with 'Vary: *' header.",
                    "TypeError: Body has already been used. It can only be used once. Use tee() first if you need to read it twice.",
                    "TypeError: Illegal constructor",
                ],
                "kept": [true, true, false, false, false, true, true],
                "delete": [false, true, false, true],
                "bytes": [0, 255, 128, 10],
                "notModified": true,
                "gzip": ["hello", null, "W/\"a\""],
                "bad": true,
            }),
            "{v:#}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failing_wait_until_costs_no_answer_and_pass_through_asks_the_origin() {
        let (dir, store, edge) = test_edge("waituntil");
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(store.set_worker_limits_async(|l| l.changed(&serde_json::json!({ "admin_cpu_ms": 200 })).map_err(crate::store::StoreError::Invalid))).unwrap();
        let src = r#"export default { async fetch(request, env, ctx) {
            ctx.passThroughOnException;
            ctx.waitUntil(Promise.reject(new Error("late")));
            ctx.waitUntil((async () => { ctx.waitUntil(caches.default.put("https://k.example/", new Response("kept"))); })());
            return new Response("fine");
        } };"#;
        let (status, _, body) = get(&rt, &edge, &store, &script_named("late", src), "https://t.example/");
        assert_eq!((status, body.as_str()), (200, "fine"));
        // work that never ends, or runs over the limit, after the answer is there: the answer stands
        for tail in ["new Promise(() => {})", "(async () => { await null; for (;;) await null; })()"] {
            let src = format!("let n = 0;\nexport default {{ fetch(request, env, ctx) {{ ctx.waitUntil({tail}); return new Response('fine ' + ++n); }} }};");
            let script = script_named("tail", &src);
            let started = std::time::Instant::now();
            for _ in 0..2 {
                let (status, _, body) = get(&rt, &edge, &store, &script, "https://t.example/");
                assert_eq!((status, body.as_str()), (200, "fine 1"), "{tail}: and its context is not kept");
            }
            assert!(started.elapsed() < Duration::from_secs(10), "the visitor does not wait for it");
        }
        let thrown = r#"export default { fetch(request, env, ctx) { throw new Error("no"); } };"#;
        assert_eq!(get(&rt, &edge, &store, &script_named("thrown", thrown), "https://t.example/").0, 500);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Run the scheduled handler of `src` as a script of `owner`: its error,
    /// and how long the run took.
    fn scheduled_as(rt: &tokio::runtime::Runtime, edge: &Arc<Edge>, store: &Arc<crate::store::Store>, owner: Option<&str>, src: &str) -> (Result<(), String>, Duration) {
        let mut script = (*script_named("cpu", src)).clone();
        script.owner = owner.map(str::to_string);
        let started = std::time::Instant::now();
        let out = rt.block_on(run_scheduled(edge.clone(), store.snapshot(), Arc::new(script), "* * * * *", 0));
        (out, started.elapsed())
    }

    #[test]
    fn runaway_scripts_are_stopped_at_their_cpu_limit_and_the_thread_comes_back() {
        let (dir, store, edge) = test_edge("w-cpu");
        let rt = one_thread_runtime();
        let user = Some("user-1");
        // (well under the default, so that the clock stops these before the loop counter does, and
        // small: the instruction budget that stops the rest is slow to spend in a debug build)
        rt.block_on(store.set_worker_limits_async(|l| l.changed(&serde_json::json!({ "cpu_ms": 20 })).map_err(crate::store::StoreError::Invalid))).unwrap();
        let runaway = [
            // an endless loop in the handler's first, synchronous part: the clock
            "export default { async scheduled() { while (true) {} } };",
            // the same after an await, inside a promise job: the instruction budget
            "export default { async scheduled() { await null; while (true) {} } };",
            // at the top level of the script
            "while (true) {}\nexport default { async scheduled() {} };",
            // a recursive function that is never too deep but never ends either, before and after an await
            "function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }\nexport default { async scheduled() { fib(60); } };",
            "function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }\nexport default { async scheduled() { await null; fib(60); } };",
            // callbacks a built-in calls, which never hand control back
            "const a = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];\nexport default { async scheduled() { await null; a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => 0)))))))); } };",
            // an expression that goes back and tries again for longer than anyone waits
            "export default { async scheduled() { await null; try { /(a+)+$/.test(\"a\".repeat(60) + \"b\"); } catch {} } };",
            // where the engine expects its own calls to go well: promises, async functions, generators
            "export default { async scheduled() { for (;;) new Promise(() => {}); } };",
            "export default { async scheduled() { async function f() {} for (;;) f(); } };",
            "export default { async scheduled() { for (;;) (async function* () { yield 1; })().next(); } };",
            "export default { async scheduled() { for (;;) import(\"cloudflare:workers\"); } };",
            // one long thing done by the engine alone
            "export default { async scheduled() { return 1n == \"9\".repeat(2000000); } };",
            // one promise job after another, each short
            "export default { async scheduled() { for (;;) { await null; for (let i = 0; i < 100; i++) {} } } };",
        ];
        for src in runaway {
            let (out, took) = scheduled_as(&rt, &edge, &store, user, src);
            assert_eq!(out, Err(cpu::EXCEEDED.to_string()), "{src}");
            assert!(took < Duration::from_secs(10), "stopped soon, not at the wall-clock limit: {took:?} for {src}");
        }
        // no try catches it
        let (out, _) = scheduled_as(&rt, &edge, &store, user, "export default { async scheduled() { try { while (true) {} } catch (e) {} for (;;) {} } };");
        assert_eq!(out, Err(cpu::EXCEEDED.to_string()));
        // the same (only) thread runs the next script, which ends normally
        let (out, _) = scheduled_as(&rt, &edge, &store, user, "export default { async scheduled() { await null; let n = 0; for (let i = 0; i < 1000; i++) n += i; } };");
        assert_eq!(out, Ok(()));

        // the limit is the account setting: one millisecond for users stops what the administrators' scripts still run
        rt.block_on(store.set_worker_limits_async(|l| l.changed(&serde_json::json!({ "cpu_ms": 1 })).map_err(crate::store::StoreError::Invalid))).unwrap();
        let busy = "export default { async scheduled() { await null; let n = 0; for (let i = 0; i < 2000000; i++) n += i; } };";
        assert_eq!(scheduled_as(&rt, &edge, &store, user, busy).0, Err(cpu::EXCEEDED.to_string()));
        assert_eq!(scheduled_as(&rt, &edge, &store, None, busy).0, Ok(()));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Worker limits with `warm_isolates` at `mode`.
    fn warm_isolates(rt: &tokio::runtime::Runtime, store: &Arc<crate::store::Store>, mode: u64) {
        rt.block_on(store.set_worker_limits_async(move |l| l.changed(&serde_json::json!({ "warm_isolates": mode })).map_err(crate::store::StoreError::Invalid))).unwrap();
    }

    #[test]
    fn nothing_one_request_leaves_behind_reaches_the_next_request_to_the_same_script() {
        let (dir, store, edge) = test_edge("w-iso1");
        warm_isolates(&one_thread_runtime(), &store, 0);
        let script = script_named(
            "iso-state",
            r#"
            let calls = 0;
            export default {
                async fetch(request) {
                    calls++;
                    let leftover = "none";
                    try { __bodyText(1); leftover = "leaked"; } catch (e) {}
                    const seen = {
                        calls,
                        global: typeof globalThis.leaked,
                        objectProto: ({}).polluted === undefined,
                        arrayProto: typeof [].evil,
                        stringProto: " a ".trim(),
                        responseProto: typeof Response.prototype.extra,
                        late: typeof globalThis.late,
                        handler: typeof globalThis.__default.extra,
                        leftover,
                        own: __bodyText(0),
                    };
                    const text = await request.text();
                    globalThis.leaked = text;
                    Object.prototype.polluted = text;
                    Array.prototype.evil = () => text;
                    String.prototype.trim = () => text;
                    Response.prototype.extra = text;
                    globalThis.__default.extra = text;
                    void new Response(new TextEncoder().encode(text));
                    new Promise(() => {});
                    Promise.resolve().then(() => { globalThis.late = text; });
                    if (new URL(request.url).pathname === "/throw") throw new Error("after polluting");
                    return Response.json(seen);
                }
            }
            "#,
        );
        let clean = |v: &serde_json::Value, own: &str| {
            assert_eq!(v["calls"], 1, "{v}");
            assert_eq!(v["global"], "undefined", "{v}");
            assert_eq!(v["objectProto"], true, "{v}");
            assert_eq!(v["arrayProto"], "undefined", "{v}");
            assert_eq!(v["stringProto"], "a", "{v}");
            assert_eq!(v["responseProto"], "undefined", "{v}");
            assert_eq!(v["late"], "undefined", "{v}");
            assert_eq!(v["handler"], "undefined", "{v}");
            assert_eq!(v["leftover"], "none", "{v}");
            assert_eq!(v["own"], own, "{v}");
        };
        let rt = one_thread_runtime();
        let (status, _, first) = post(&rt, &edge, &store, &script, "/a", b"visitor-a-secret");
        assert_eq!(status, 200);
        clean(&serde_json::from_slice(&first).unwrap(), "visitor-a-secret");
        let (status, _, _) = post(&rt, &edge, &store, &script, "/throw", b"visitor-b-secret");
        assert_eq!(status, 500, "a script that throws gets the error page");
        let (status, _, third) = post(&rt, &edge, &store, &script, "/c", b"visitor-c");
        assert_eq!(status, 200);
        assert!(!String::from_utf8_lossy(&third).contains("secret"), "{third:?}");
        clean(&serde_json::from_slice(&third).unwrap(), "visitor-c");
        let (tx, rx) = std::sync::mpsc::channel();
        isolate::run(None, Box::new(move || tx.send(STATE.with_borrow(|s| s.is_some())).unwrap()));
        assert!(!rx.recv_timeout(Duration::from_secs(5)).unwrap(), "the worker thread keeps no state once an invocation is over");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_kept_context_keeps_the_scripts_state_but_no_earlier_body_and_nothing_after_a_failure() {
        let (dir, store, edge) = test_edge("w-warm1");
        let script = script_named(
            "warm-state",
            r#"
            let calls = 0;
            let kept = null;
            let lastEnv = null;
            export default {
                async fetch(request, env) {
                    calls++;
                    let stale = "none";
                    if (kept) {
                        try { await kept.text(); stale = "read"; } catch (e) { stale = "gone"; }
                    }
                    const text = await request.text();
                    kept = new Response(new TextEncoder().encode(text));
                    const sameEnv = lastEnv === env;
                    lastEnv = env;
                    if (new URL(request.url).pathname === "/throw") {
                        globalThis.poisoned = true;
                        throw new Error("after poisoning");
                    }
                    return Response.json({ calls, stale, sameEnv, poisoned: !!globalThis.poisoned, own: text });
                }
            }
            "#,
        );
        let rt = one_thread_runtime();
        // Other tests run Workers on the same threads at the same time, so a request may land
        // on a thread that does not keep this script warm: what must hold holds for every
        // request, and being kept shows within a few.
        let get = |s: &Arc<WorkerScript>, path: &str, body: &str| {
            let (status, _, out) = post(&rt, &edge, &store, s, path, body.as_bytes());
            assert_eq!(status, 200, "{out:?}");
            let v = serde_json::from_slice::<serde_json::Value>(&out).unwrap();
            assert_eq!(v["own"], body, "every request reads its own body: {v}");
            assert_ne!(v["stale"], "read", "a body an earlier request made is gone: {v}");
            assert_eq!(v["poisoned"], false, "a request that failed left nothing behind: {v}");
            v
        };
        let kept = |s: &Arc<WorkerScript>| (0..20).any(|i| get(s, "/", &format!("visitor-{i}"))["calls"].as_u64() > Some(1));
        let fresh = |s: &Arc<WorkerScript>| (0..4).all(|i| get(s, "/", &format!("visitor-{i}"))["calls"] == 1);

        let first = get(&script, "/a", "visitor-a");
        assert_eq!(first["stale"], "none");
        // the administrators' scripts are kept warm by default: the module state lives on,
        // the same env, but not a body an earlier request made
        assert!(kept(&script));
        let again = (0..20).map(|_| get(&script, "/b", "b")).find(|v| v["calls"].as_u64() > Some(1)).unwrap();
        assert_eq!((again["sameEnv"].as_bool(), again["stale"].as_str()), (Some(true), Some("gone")), "{again}");
        // a request that fails drops the context and what it did to it
        assert_eq!(post(&rt, &edge, &store, &script, "/throw", b"visitor-c").0, 500);
        for i in 0..8 {
            get(&script, "/d", &format!("d{i}"));
        }

        // a user's script is not kept unless every account's are
        let mut theirs = (*script).clone();
        theirs.owner = Some("u-1".into());
        let theirs = Arc::new(theirs);
        assert!(fresh(&theirs));
        warm_isolates(&rt, &store, 2);
        assert!(kept(&theirs));
        // and none is when none are
        warm_isolates(&rt, &store, 0);
        assert!(fresh(&script));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn two_scripts_run_one_after_the_other_do_not_see_each_other() {
        let (dir, store, edge) = test_edge("w-iso2");
        let a = script_named(
            "iso-a",
            r#"
            globalThis.fromA = "a-was-here";
            addEventListener("fetch", (e) => e.respondWith(new Response("a-listener")));
            "#,
        );
        let b = script_named(
            "iso-b",
            r#"export default { fetch() { return new Response(typeof globalThis.fromA + "/" + typeof globalThis.fromB); } }; globalThis.fromB = 1;"#,
        );
        let handlerless = script_named("iso-c", "globalThis.nothing = true;");
        let rt = one_thread_runtime();
        assert_eq!(post(&rt, &edge, &store, &a, "/", b"").2, "a-listener");
        assert_eq!(post(&rt, &edge, &store, &b, "/", b"").2, "undefined/number");
        // the listener that a registered does not answer for a script without a handler
        assert_eq!(post(&rt, &edge, &store, &handlerless, "/", b"").0, 500);
        assert_eq!(post(&rt, &edge, &store, &a, "/", b"").2, "a-listener");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every byte value, then sequences that are not UTF-8: a bad
    /// continuation, two bytes UTF-8 never uses, an encoded surrogate and a
    /// sequence cut off at the end.
    fn awkward_bytes() -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..=255u8).collect();
        bytes.extend_from_slice(&[0xc3, 0x28, 0xff, 0xfe, 0xed, 0xa0, 0x80, 0xe2, 0x82]);
        bytes
    }

    #[test]
    fn a_byte_body_goes_through_a_worker_byte_for_byte() {
        let (dir, store, edge) = test_edge("w-bytes");
        let script = script_named(
            "bytes",
            r#"
            export default {
                async fetch(request) {
                    const path = new URL(request.url).pathname;
                    if (path === "/echo") return new Response(await request.arrayBuffer());
                    if (path === "/reverse") {
                        const b = await request.bytes();
                        const r = new Uint8Array(b.length);
                        for (let i = 0; i < b.length; i++) r[i] = b[b.length - 1 - i];
                        return new Response(r, { headers: { "content-type": "application/octet-stream" } });
                    }
                    if (path === "/view") return new Response(new Uint8Array(await request.arrayBuffer()).subarray(1, 4));
                    if (path === "/dataview") return new Response(new DataView(await request.arrayBuffer(), 2, 2));
                    if (path === "/sum") {
                        const b = await request.bytes();
                        let s = 0;
                        for (const x of b) s += x;
                        return Response.json({ s, len: b.length, isView: ArrayBuffer.isView(b) });
                    }
                    if (path === "/twice") {
                        await request.arrayBuffer();
                        try { await request.text(); return new Response("read twice"); }
                        catch (e) { return new Response("used:" + e.name); }
                    }
                    if (path === "/text") {
                        const t = await request.text();
                        const len = (await new Response(t).arrayBuffer()).byteLength;
                        return Response.json({ t, len });
                    }
                    if (path === "/json") return Response.json((await request.json()).n + 1);
                    if (path === "/clone") {
                        const r = new Response(new Uint8Array([9, 8, 7]));
                        const c = r.clone();
                        const both = [...new Uint8Array(await r.arrayBuffer()), ...new Uint8Array(await c.arrayBuffer())];
                        return new Response(new Uint8Array(both));
                    }
                    if (path === "/snapshot") {
                        const src = new Uint8Array([1, 2, 3]);
                        const r = new Response(src);
                        src[0] = 99;
                        return r;
                    }
                    if (path === "/empty") return new Response(await new Response(null).arrayBuffer());
                    if (path === "/request-body") {
                        const req = new Request("https://example.com/x", { method: "POST", body: new Uint8Array([5, 6]) });
                        return new Response(await req.arrayBuffer());
                    }
                }
            }
            "#,
        );
        let rt = one_thread_runtime();
        let input = awkward_bytes();
        let (status, headers, echoed) = post(&rt, &edge, &store, &script, "/echo", &input);
        assert_eq!((status, echoed.as_ref()), (200, input.as_slice()));
        assert!(headers.get("content-type").is_none(), "a byte body gets no text content type");
        let reversed: Vec<u8> = input.iter().rev().copied().collect();
        let (_, headers, back) = post(&rt, &edge, &store, &script, "/reverse", &input);
        assert_eq!(back.as_ref(), reversed.as_slice());
        assert_eq!(headers.get("content-type").unwrap(), "application/octet-stream");
        assert_eq!(post(&rt, &edge, &store, &script, "/view", &input).2.as_ref(), &input[1..4]);
        assert_eq!(post(&rt, &edge, &store, &script, "/dataview", &input).2.as_ref(), &input[2..4]);
        let sum: u64 = input.iter().map(|&b| b as u64).sum();
        let v: serde_json::Value = serde_json::from_slice(&post(&rt, &edge, &store, &script, "/sum", &input).2).unwrap();
        assert_eq!(v, serde_json::json!({ "s": sum, "len": input.len(), "isView": true }));
        assert_eq!(post(&rt, &edge, &store, &script, "/twice", &input).2, "used:TypeError");
        assert_eq!(post(&rt, &edge, &store, &script, "/clone", b"").2.as_ref(), &[9, 8, 7, 9, 8, 7]);
        assert_eq!(post(&rt, &edge, &store, &script, "/snapshot", b"").2.as_ref(), &[1, 2, 3]);
        assert_eq!(post(&rt, &edge, &store, &script, "/empty", b"").2.as_ref(), b"");
        assert_eq!(post(&rt, &edge, &store, &script, "/request-body", b"").2.as_ref(), &[5, 6]);

        // text() and json() read as before
        let text = "h\u{e9}llo \u{2603}";
        let v: serde_json::Value = serde_json::from_slice(&post(&rt, &edge, &store, &script, "/text", text.as_bytes()).2).unwrap();
        assert_eq!(v, serde_json::json!({ "t": text, "len": text.len() }));
        assert_eq!(post(&rt, &edge, &store, &script, "/json", br#"{"n":41}"#).2, "42");
        let v: serde_json::Value = serde_json::from_slice(&post(&rt, &edge, &store, &script, "/text", &input).2).unwrap();
        assert_eq!(v["t"], String::from_utf8_lossy(&input).as_ref(), "text() of bytes that are not UTF-8 is lossy, as before");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn byte_bodies_keep_to_the_size_limits() {
        let (dir, store, edge) = test_edge("w-limit");
        let script = script_named(
            "limits",
            &format!(
                r#"
                export default {{
                    async fetch(request) {{
                        const path = new URL(request.url).pathname;
                        if (path === "/over") return new Response(new Uint8Array({over}));
                        if (path === "/at") return new Response(new Uint8Array({at}));
                        if (path === "/budget") {{
                            const buf = new Uint8Array({chunk});
                            let made = 0;
                            try {{ for (let i = 0; i < 10; i++) {{ void new Response(buf); made++; }} }}
                            catch (e) {{ return new Response("stopped after " + made + ": " + e.message); }}
                            return new Response("not stopped");
                        }}
                        if (path === "/not-a-buffer") {{
                            try {{ __bodyPut(42); }} catch (e) {{ return new Response(e.message); }}
                        }}
                    }}
                }}
                "#,
                over = WORKER_BODY_LIMIT + 1,
                at = WORKER_BODY_LIMIT,
                chunk = WORKER_BODY_LIMIT / 2,
            ),
        );
        let rt = one_thread_runtime();
        assert_eq!(post(&rt, &edge, &store, &script, "/over", b"").0, 500);
        let (status, _, body) = post(&rt, &edge, &store, &script, "/at", b"");
        assert_eq!((status, body.len()), (200, WORKER_BODY_LIMIT));
        let budget = post(&rt, &edge, &store, &script, "/budget", b"").2;
        let expect = format!("stopped after {}: too many body bytes in one invocation", BODY_PUT_BUDGET / (WORKER_BODY_LIMIT / 2));
        assert_eq!(String::from_utf8_lossy(&budget), expect);
        assert_eq!(post(&rt, &edge, &store, &script, "/not-a-buffer", b"").2, "expected an ArrayBuffer");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn esbuild_style_default_exports_become_the_handler() {
        assert_eq!(transform("export { worker_default as default };"), "globalThis.__default = worker_default;");
        let bundled = "var src_default = {\n  fetch() {}\n};\nexport {\n  src_default as default\n};\n//# sourceMappingURL=worker.js.map\n";
        let out = transform(bundled);
        assert!(out.contains("globalThis.__default = src_default;"), "{out}");
        assert!(check_syntax(bundled).is_ok());
        // an export list that does not start its line runs as a module; another file is not there to import
        assert_eq!(check_syntax("const a = 1, b = 2; export { a, b as default };"), Ok(()));
        let missing = check_syntax("import x from './x.js'; export default x;").unwrap_err();
        assert!(missing.contains("No such module \"./x.js\""), "{missing}");
        let (dir, store, edge) = test_edge("w-esb");
        let script = script_named("esb", "var worker_default = { async fetch() { return new Response('bundled'); } };\nexport { worker_default as default };\n");
        let rt = one_thread_runtime();
        assert_eq!(post(&rt, &edge, &store, &script, "/", b"").2, "bundled");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn workflow_imports_and_named_exports_are_rewritten_and_other_imports_still_refused() {
        let src = "import { WorkflowEntrypoint } from \"cloudflare:workers\";\nimport { NonRetryableError as Stop } from 'cloudflare:workflows';\nexport class Orders extends WorkflowEntrypoint {}\nexport async function helper() {}\nconst a = 1;\nexport { a as answer };\nexport default { fetch() {} };\n";
        let out = transform(src);
        assert!(out.contains("const { WorkflowEntrypoint } = globalThis.__cloudflare[\"cloudflare:workers\"];"), "{out}");
        assert!(out.contains("const { NonRetryableError: Stop } = globalThis.__cloudflare[\"cloudflare:workflows\"];"), "{out}");
        assert!(out.contains("\nclass Orders extends WorkflowEntrypoint {}"), "{out}");
        assert!(out.ends_with(";globalThis.__exports = Object.assign(globalThis.__exports || {}, { answer: a, Orders: Orders, helper: helper });"), "{out}");
        assert!(check_syntax(src).is_ok());
        // what is not rewritten runs as a module, with what the runtime's modules have; no other name is known
        assert_eq!(check_syntax("import { DurableObject } from \"cloudflare:workers\";\nexport default {};"), Ok(()));
        assert!(check_syntax("import { Nonsense } from \"cloudflare:workers\";\nexport default {};").is_err());
        assert!(check_syntax("import { WorkflowEntrypoint } from \"cloudflare:sockets\";\nexport default {};").is_err());
        assert!(check_syntax("export { a b };").is_err());
    }

    /// The tests that count the threads of `HTMLRewriter`s, one at a time.
    static REWRITERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn no_rewriter_left() {
        let began = std::time::Instant::now();
        while html::threads() > 0 {
            assert!(began.elapsed() < Duration::from_secs(5), "{} threads of HTMLRewriters are left", html::threads());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn html_rewriter_awaits_its_handlers_and_a_throwing_one_fails_the_body() {
        let _one = REWRITERS.lock().unwrap_or_else(|e| e.into_inner());
        let (dir, store, edge) = test_edge("w-html");
        let script = script_named(
            "html",
            r#"
            const page = (s) => new Response(s, { status: 203, headers: { "content-type": "text/html", "content-length": "999", "x-kept": "1" } });
            const wait = (ms) => new Promise((r) => setTimeout(r, ms));
            export default { async fetch(request) {
                const path = new URL(request.url).pathname;
                if (path === "/async") {
                    const seen = [];
                    return new HTMLRewriter()
                        .on("p", {
                            async element(e) {
                                seen.push("p" + e.getAttribute("id"));
                                await wait(5);
                                e.setAttribute("id", e.getAttribute("id") + "!");
                                e.onEndTag(async (end) => { await wait(1); end.before("</end>"); });
                                seen.push("done");
                            },
                            async text(t) { if (t.text) { await null; t.replace(t.text.toUpperCase()); } },
                        })
                        .on("b", { async element(b) { b.append(new Response("<i>stream</i>"), { html: true }); } })
                        .onDocument({ async end(e) { await wait(1); e.append(seen.join()); } })
                        .transform(page("<!doctype html><p id=a>one<br>two</p><p id=b>x<b>y</b></p>"));
                }
                const fail = new HTMLRewriter().on("p", { async element() { await wait(1); throw new RangeError("no p here"); } }).transform(page("<b>before</b><p>x</p>"));
                if (path === "/caught") {
                    let late;
                    await new HTMLRewriter().on("p", { element(e) { late = e; } }).transform(page("<p>x</p>")).text();
                    const why = await fail.text().catch((e) => e.name + ": " + e.message);
                    try { late.getAttribute("id"); } catch (e) { return new Response(why + " / " + e.message.slice(0, 40)); }
                }
                return fail;
            } };
            "#,
        );
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (status, headers, body) = post(&rt, &edge, &store, &script, "/async", b"");
        assert_eq!((status, headers.get("x-kept").map(|v| v.as_bytes()), headers.get("content-length")), (203, Some(&b"1"[..]), None));
        let expect = "<!doctype html><p id=\"a!\">ONE<br>TWO&lt;/end&gt;</p><p id=\"b!\">X<b>Y<i>stream</i></b>&lt;/end&gt;</p>pa,done,pb,done";
        assert_eq!(String::from_utf8_lossy(&body), expect);
        let (_, _, body) = post(&rt, &edge, &store, &script, "/caught", b"");
        assert_eq!(body, "RangeError: no p here / This content token is no longer valid. C");
        // a visitor's answer breaks off there: what came before it is out, and no end is
        let info = ReqInfo { method: "GET".into(), host: "t.example".into(), path: "/fail".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge.clone(), store.snapshot(), script, info, Bytes::new())).unwrap_or_else(|e| panic!("{}", e.detail));
        let mut body = resp.into_body();
        let first = rt.block_on(http_body_util::BodyExt::frame(&mut body)).unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, "<b>before</b>");
        assert!(rt.block_on(http_body_util::BodyExt::collect(body)).is_err());
        no_rewriter_left();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn html_rewriter_passes_a_page_larger_than_a_worker_may_hold() {
        let _one = REWRITERS.lock().unwrap_or_else(|e| e.into_inner());
        let (dir, store, edge) = test_edge("w-html-big");
        let script = script_named(
            "html-big",
            r#"
            export default { fetch() {
                const part = new TextEncoder().encode("<p>x</p>" + "y".repeat(1 << 18));
                let n = 0;
                const page = new ReadableStream({ pull(c) { if (n++ < 80) c.enqueue(part); else c.close(); } });
                let p = 0;
                return new HTMLRewriter().on("p", { element(e) { p++; e.setInnerContent(String(n)); } }).onDocument({ end(e) { e.append("<" + p + ">", { html: true }); } }).transform(new Response(page));
            } };
            "#,
        );
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (status, _, body) = post(&rt, &edge, &store, &script, "/", b"");
        assert_eq!(status, 200);
        assert!(body.len() > 80 * (1 << 18) && body.len() > WORKER_BODY_LIMIT, "{}", body.len());
        assert!(body.ends_with(b"y<80>"));
        no_rewriter_left();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_html_rewriter_ends_with_its_script_wherever_that_stops() {
        let _one = REWRITERS.lock().unwrap_or_else(|e| e.into_inner());
        let (dir, store, edge) = test_edge("w-html-stop");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let stopped = [
            // in the middle of a handler, by the CPU limit
            ("async element() { await null; for (;;) {} }", "await out.text();", Err(cpu::EXCEEDED.to_string())),
            // at a handler that never ends, with nothing else to wait for
            ("element() { return new Promise(() => {}); }", "await out.text();", Err("the scheduled handler never settled".to_string())),
            // at a handler that waits longer than the script
            ("element() { return new Promise((r) => setTimeout(r, 60000)); }", "await new Promise((r) => setTimeout(r, 20));", Ok(())),
            // with nobody reading what comes out, and one page inside another's handler
            ("element(e) { e.append('1'); keep.push(new HTMLRewriter().transform(new Response('<b>' + 'x'.repeat(200000)))); }", "await new Promise((r) => setTimeout(r, 20));", Ok(())),
        ];
        for (handler, then, expect) in stopped {
            // (little for the one that is to run out of it: a busy machine spends much on the others)
            let cpu_ms = if expect == Err(cpu::EXCEEDED.to_string()) { 300 } else { 10_000 };
            rt.block_on(store.set_worker_limits_async(move |l| l.changed(&serde_json::json!({ "cpu_ms": cpu_ms })).map_err(crate::store::StoreError::Invalid))).unwrap();
            let src = format!("const keep = []; export default {{ async scheduled() {{ const out = new HTMLRewriter().on('p', {{ {handler} }}).transform(new Response('<p>a</p><p>b</p>')); {then} }} }};");
            assert_eq!(scheduled_as(&rt, &edge, &store, Some("user-1"), &src).0, expect, "{handler}");
            no_rewriter_left();
        }
        // the visitor leaves an answer that has no end
        let script = script_named(
            "html-leave",
            "export default { fetch() { let n = 0; const page = new ReadableStream({ async pull(c) { await new Promise((r) => setTimeout(r, 1)); c.enqueue(new TextEncoder().encode('<p>' + n++ + '</p>')); } });
             return new HTMLRewriter().on('p', { async element(e) { await null; e.append('!'); } }).transform(new Response(page)); } };",
        );
        let info = ReqInfo { method: "GET".into(), host: "t.example".into(), path: "/".into(), ssl: true, ..Default::default() };
        let resp = rt.block_on(run(edge.clone(), store.snapshot(), script, info, Bytes::new())).unwrap_or_else(|e| panic!("{}", e.detail));
        let mut body = resp.into_body();
        let first = rt.block_on(http_body_util::BodyExt::frame(&mut body)).unwrap().unwrap().into_data().unwrap();
        assert!(first.starts_with(b"<p>0!</p>"), "{first:?}");
        assert!(html::threads() > 0);
        drop(body);
        no_rewriter_left();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every script of `cases/` answers what Cloudflare's own runtime answered
    /// to it, but for the places its `.differs` file lists. See the README
    /// there.
    #[test]
    fn workers_answer_what_cloudflares_runtime_answers() {
        fn flat(v: &serde_json::Value, at: String, out: &mut std::collections::BTreeMap<String, String>) {
            match v {
                serde_json::Value::Object(o) if !o.is_empty() => o.iter().for_each(|(k, v)| flat(v, format!("{at}.{k}"), out)),
                serde_json::Value::Array(a) if !a.is_empty() => a.iter().enumerate().for_each(|(i, v)| flat(v, format!("{at}.{i}"), out)),
                v => {
                    out.insert(at, v.to_string());
                }
            }
        }
        let cases = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/workers/cases");
        let mut names: Vec<String> = std::fs::read_dir(&cases)
            .unwrap()
            .filter_map(|f| f.unwrap().file_name().to_str().and_then(|n| n.strip_suffix(".js")).map(str::to_string))
            .collect();
        names.sort();
        assert!(names.len() > 20);
        let one = |name: &str| -> Result<(), String> {
            let (dir, store, edge) = test_edge(&format!("cases-{name}"));
            // (what is asked is what they answer: a build without optimisation on a machine with
            // other things to do needs more CPU time than any limit an administrator can set)
            let _: Result<(), _> = one_thread_runtime().block_on(store.auth_service_async(|d, _, _| {
                d.worker_limits = Some(quota::WorkerLimits { admin_cpu_ms: 10 * quota::MAX_CPU_MS, ..Default::default() });
                Ok(())
            }));
            assert_eq!(store.snapshot().worker_limits.cpu_ms_for(None), 10 * quota::MAX_CPU_MS);
            let kv_store = kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap();
            let d1_store = db::D1Store::open(dir.join("d1"), store.clock(), "au".into()).unwrap();
            let (ns, d1) = (kv_store.create_namespace("ns").unwrap(), d1_store.create_database("db").unwrap());
            let _ = (edge.kv.set(kv_store), edge.d1.set(d1_store));
            let src = std::fs::read_to_string(cases.join(format!("{name}.js"))).unwrap();
            let mut script = (*script_named(&format!("case-{name}"), &src)).clone();
            script.kv_bindings.insert("KV".into(), ns.id);
            script.d1_bindings.insert("DB".into(), d1.id);
            script.vars.insert("ORIGIN".into(), "http://127.0.0.1:9".into());
            let info = ReqInfo { method: "GET".into(), host: "case.example".into(), path: "/a/b".into(), query: "q=1".into(), ssl: true, headers: vec![("x-one".into(), "1".into())], ..Default::default() };
            let answer = one_thread_runtime().block_on(async {
                let resp = run(edge.clone(), store.snapshot(), Arc::new(script), info, Bytes::new()).await.map_err(|e| format!("{name}: {} {}", e.status, e.detail))?;
                http_body_util::BodyExt::collect(resp.into_body()).await.map(|b| b.to_bytes()).map_err(|e| format!("{name}: {e}"))
            });
            let _ = std::fs::remove_dir_all(dir);
            let (mut ours, mut theirs) = (Default::default(), Default::default());
            // (half a surrogate pair is nothing serde reads: such escapes stay as they are written)
            let halves = regex::Regex::new(r"(?i)\\\\|\\u(d[89a-f][0-9a-f]{2})").unwrap();
            let read = |text: &str| serde_json::from_str(&halves.replace_all(text, |c: &regex::Captures| c.get(1).map_or(c[0].to_string(), |unit| format!(r"\\u{}", unit.as_str())))).map_err(|e| format!("{name}: {e}"));
            flat(&read(&String::from_utf8_lossy(&answer?))?, String::new(), &mut ours);
            flat(&read(&std::fs::read_to_string(cases.join(format!("{name}.json"))).unwrap())?, String::new(), &mut theirs);
            let keys: std::collections::BTreeSet<&String> = ours.keys().chain(theirs.keys()).collect();
            let differs: String = keys
                .into_iter()
                .filter(|k| ours.get(*k) != theirs.get(*k))
                .map(|k| format!("{k} {}\n", ours.get(k).map_or("(nothing)", |v| v)))
                .collect();
            let known = cases.join(format!("{name}.differs"));
            if std::env::var_os("FUCF_CASES_WRITE").is_some() {
                let _ = std::fs::remove_file(&known);
                if !differs.is_empty() {
                    std::fs::write(&known, differs).unwrap();
                }
                return Ok(());
            }
            let known = std::fs::read_to_string(&known).unwrap_or_default();
            if differs == known {
                return Ok(());
            }
            let (now, then): (Vec<&str>, Vec<&str>) = (differs.lines().collect(), known.lines().collect());
            let new: Vec<_> = now.iter().filter(|l| !then.contains(l)).map(|l| format!("+ {l}")).collect();
            let gone: Vec<_> = then.iter().filter(|l| !now.contains(l)).map(|l| format!("- {l}")).collect();
            Err(format!("{name}:\n{}\n{}", new.join("\n"), gone.join("\n")))
        };
        let wrong: Vec<String> = std::thread::scope(|s| {
            let (names, one) = (&names, &one);
            let threads: Vec<_> = (0..4).map(|n| s.spawn(move || names.iter().skip(n).step_by(4).filter_map(|name| one(name).err()).collect::<Vec<_>>())).collect();
            threads.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    }

    /// What a script sends with `fetch()` goes out as it is written, however
    /// much; what breaks off or takes too long says so where it is read.
    #[test]
    fn bodies_go_out_and_come_in_piece_by_piece_and_end_as_they_ended() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn serve(mut s: tokio::net::TcpStream) {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 1 << 16];
            let head = loop {
                match s.read(&mut buf).await {
                    Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                    _ => return,
                }
                if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    break String::from_utf8_lossy(&got.drain(..at + 4).collect::<Vec<_>>()).to_lowercase();
                }
            };
            let answer = |body: String| format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            if head.starts_with("put /count") {
                // (only how much of it was the letter sent)
                let (mut n, mut last) = (0, got.clone());
                loop {
                    n += last.iter().filter(|b| **b == b'z').count();
                    if last.ends_with(b"0\r\n\r\n") {
                        break;
                    }
                    match s.read(&mut buf).await {
                        Ok(k) if k > 0 => last = buf[..k].to_vec(),
                        _ => {
                            let _ = s.write_all(b"HTTP/1.1 400 Bad\r\ncontent-length: 0\r\n\r\n").await;
                            return;
                        }
                    }
                }
                let _ = s.write_all(answer(format!("{n} {}", head.contains("transfer-encoding: chunked"))).as_bytes()).await;
            } else if head.starts_with("get /part") {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npart").await;
            } else if head.starts_with("get /slow") {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nslow").await;
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
        }
        let (dir, store, edge) = test_edge("w-pieces");
        edge.allow_subrequest_loopback.store(true, std::sync::atomic::Ordering::Relaxed);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        rt.spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(serve(s));
            }
        });
        let src = r#"const O = "http://127.0.0.1:PORT";
const name = async (f) => { try { return await f(); } catch (e) { return e.name + ": " + e.message.slice(0, 25).trim(); } };
export default { async fetch() {
  const r = {};
  const part = new Uint8Array(1 << 20).fill(122);
  // 40 MB, more than a script may hold at once
  let n = 0;
  r.up = await name(async () => (await fetch(O + "/count", { method: "PUT", body: new ReadableStream({ pull(c) { if (n++ < 40) c.enqueue(part); else c.close(); } }) })).text());
  r.mine = await name(async () => (await fetch(O + "/count", { method: "PUT", body: new ReadableStream({ pull(c) { c.error(new RangeError("mine")); } }) })).status);
  const broken = await fetch(O + "/part"), got = [];
  r.broken = await name(async () => { for await (const c of broken.body) got.push(new TextDecoder().decode(c)); });
  r.got = got.join("");
  for (const how of ["text", "arrayBuffer"]) { const at = Date.now(); r[how] = await name(async () => (await fetch(O + "/slow", { signal: AbortSignal.timeout(100) }))[how]()); r[how + "Soon"] = Date.now() - at < 5000; }
  const c = new CompressionStream("gzip"), w = c.writable.getWriter();
  await w.write(new TextEncoder().encode("no reader yet")); await w.close();
  r.zip = await new Response(c.readable.pipeThrough(new DecompressionStream("gzip"))).text();
  return Response.json(r);
} };"#
            .replace("PORT", &port.to_string());
        let (status, _, body) = get(&rt, &edge, &store, &script_named("pieces", &src), "https://p.example/");
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "up": format!("{} true", 40 << 20), "mine": "RangeError: mine", "broken": "Error: Network connection lost.", "got": "part",
                "text": "TimeoutError: The operation was aborted", "textSoon": true, "arrayBuffer": "TimeoutError: The operation was aborted", "arrayBufferSoon": true,
                "zip": "no reader yet",
            })
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// One script does not take the memory of the node (crate::workers::mem),
    /// and one that only uses much, one thing after the other, is let go on.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_script_that_holds_too_much_is_stopped_and_one_that_lets_go_is_not() {
        let (dir, store, edge) = test_edge("w-memory");
        let rt = one_thread_runtime();
        for (what, src) in [
            ("buffers", "const a = []; for (;;) { try { for (;;) a.push(new Uint8Array(5e6)); } catch {} }"),
            ("texts", "const a = [], s = 'x'.repeat(1e6); for (let i = 0; ; i++) a.push(s + i);"),
            ("texts in jobs", "const a = []; for (;;) { a.push('y'.repeat(1e6) + a.length); await 1; }"),
            ("names", "let p = () => 1; for (;;) p = p.bind();"),
        ] {
            let out = scheduled_as(&rt, &edge, &store, Some("user-1"), &format!("export default {{ async scheduled() {{ {src} }} }};")).0;
            assert_eq!(out, Err(cpu::OUT_OF_MEMORY.to_string()), "{what}");
        }
        for (what, src) in [
            ("texts", "const s = 'x'.repeat(1e7); let n = 0; for (let i = 0; i < 200; i++) { const t = s + i; n += t.length; } return new Response('' + n);"),
            ("an answer", "let i = 0; return new Response(new ReadableStream({ pull(c) { if (i++ < 700) c.enqueue(new Uint8Array(1e6)); else c.close(); } }));"),
        ] {
            // (twice: a kept context is asked for what it holds itself)
            let script = script_named("lets-go", &format!("export default {{ async fetch() {{ {src} }} }};"));
            for _ in 0..2 {
                assert_eq!(get(&rt, &edge, &store, &script, "https://m.example/").0, 200, "{what}");
            }
        }
        // one that is kept does not add up what every request gave to other threads
        let script = script_named("kept", r#"export default { async fetch() {
            const page = await new HTMLRewriter().on("b", { element(e) { e.remove(); } }).transform(new Response("<b>" + "x".repeat(4e6) + "</b>ok")).text();
            return new Response(new Uint8Array(12e6), { headers: { page } });
        } };"#);
        warm_isolates(&rt, &store, 2);
        for _ in 0..45 {
            let (status, headers, _) = get(&rt, &edge, &store, &script, "https://m.example/");
            assert_eq!((status, headers.get("page").map(|v| v.as_bytes())), (200, Some(&b"ok"[..])));
        }
        // numbers have an end too
        let numbers = "const r = []; for (const f of [() => { let x = 3n; for (;;) x *= x; }, () => 2n ** (2n ** 33n), () => 1n << 100000000n, () => BigInt.asIntN(2 ** 40, -5n)]) try { r.push(String(f())); } catch (e) { r.push(e.name + ': ' + e.message); } return Response.json(r);";
        let (_, _, body) = get(&rt, &edge, &store, &script_named("numbers", &format!("export default {{ fetch() {{ {numbers} }} }};")), "https://m.example/");
        let end = "RangeError: Maximum BigInt size exceeded";
        assert_eq!(serde_json::from_str::<Vec<String>>(&body).unwrap(), [end, end, end, "-5"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `connect()` of `cloudflare:sockets`: plain, with TLS from the start or
    /// from the middle on, both ways of ending, and where it may not go.
    #[test]
    fn a_worker_opens_tcp_connections() {
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
        async fn talk(mut s: impl AsyncRead + AsyncWrite + Unpin) {
            let mut buf = [0u8; 1000];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    let _ = s.write_all(b"(half)").await;
                    break;
                }
                if &buf[..n] == b"bye" {
                    let _ = s.write_all(b"see you").await;
                    break;
                }
                let _ = s.write_all(&[b"echo ", &buf[..n]].concat()).await;
            }
            let _ = s.shutdown().await;
        }
        let (dir, store, edge) = test_edge("tcp");
        let rt = one_thread_runtime();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "db.test".to_string()]).unwrap();
        let _ = crate::edge::upstream::TEST_ROOT.set(cert.cert.der().clone());
        let config = tokio_rustls::rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![cert.cert.der().clone()], cert.signing_key.serialize_der().try_into().unwrap()).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let ports: Vec<u16> = (0..3)
            .map(|kind| {
                let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
                let port = listener.local_addr().unwrap().port();
                let tls = tls.clone();
                rt.spawn(async move {
                    while let Ok((mut s, _)) = listener.accept().await {
                        let tls = tls.clone();
                        tokio::spawn(async move {
                            match kind {
                                0 => talk(s).await,
                                1 => if let Ok(s) = tls.accept(s).await { talk(s).await },
                                _ => {
                                    let mut asked = [0u8; 3];
                                    let _ = s.read_exact(&mut asked).await;
                                    let _ = s.write_all(b"S").await;
                                    if let Ok(s) = tls.accept(s).await { talk(s).await }
                                }
                            }
                        });
                    }
                });
                port
            })
            .collect();
        let src = r#"
import { connect } from "cloudflare:sockets";
import net from "node:net";
import tls_ from "node:tls";
import http from "node:http";
const say = async (s, t) => { const w = s.writable.getWriter(); await w.write(new TextEncoder().encode(t)); w.releaseLock(); };
const next = async (r) => { const { value, done } = await r.read(); return done ? null : new TextDecoder().decode(value); };
const all = (s) => new Response(s.readable).text();
const why = async (f) => { try { return await f(); } catch (e) { return e.message; } };
export default { async fetch(request) {
  const [plain, tls, start] = new URL(request.url).searchParams.get("ports").split(",").map((p) => "127.0.0.1:" + p), out = {};
  { const s = connect(plain); await say(s, "hi"); const r = s.readable.getReader(); out.echo = await next(r); r.releaseLock(); await s.close(); out.closed = await why(() => s.closed.then(() => "closed")); }
  { const s = connect(plain); await say(s, "bye"); out.bye = await all(s); await s.closed; out.after = await why(() => say(s, "x")); }
  { const s = connect(plain, { allowHalfOpen: true }); await s.writable.close(); out.half = await all(s); }
  { const s = connect(tls, { secureTransport: "on" }); await say(s, "bye"); out.tls = await all(s); }
  { const s = connect(start, { secureTransport: "starttls" }); await say(s, "SSL"); const r = s.readable.getReader(); const yes = await next(r); r.releaseLock(); const t = s.startTls(); await say(t, "bye"); out.starttls = [yes, await all(t)]; }
  { const s = connect(start, { secureTransport: "starttls" }); await say(s, "SSL"); const r = s.readable.getReader(); await next(r); r.releaseLock(); const t = s.startTls({ expectedServerHostname: "other.test" }); out.wrongName = (await why(() => say(t, "bye"))).slice(0, 40); t.closed.catch(() => {}); }
  // a WebSocket's messages go to a connection, and what it answers comes back
  { const [a, b] = Object.values(new WebSocketPair()); a.accept(); b.accept(); const s = connect(plain); b.addEventListener("message", (e) => say(s, e.data)); s.readable.pipeTo(new WritableStream({ write(c) { b.send(c); } })).then(() => b.close()); const got = new Promise((ok) => a.addEventListener("message", (e) => ok(new TextDecoder().decode(e.data)))); a.send("ws"); out.ws = await got; await s.close(); a.close(); }
  out.mail = await why(() => connect("127.0.0.1:25").opened);
  // Node's own names for the same
  const heard = (s, then) => new Promise((ok, no) => { let t = ""; s.on("data", (d) => { t += d; if (then) { then(s, String(d)); then = null; } }); s.on("close", () => ok(t)); s.on("error", no); });
  { const s = net.connect(plain.split(":")[1], "127.0.0.1", () => s.write("hi")); out.net = await heard(s, (s) => s.end("bye")); }
  { const s = tls_.connect({ host: "127.0.0.1", port: tls.split(":")[1] }, () => s.write("bye")); out.nodeTls = await heard(s); }
  { const s = net.connect(start.split(":")[1], "127.0.0.1"); s.write("SSL"); out.nodeStart = await new Promise((ok, no) => s.once("data", (d) => { const t = tls_.connect({ socket: s }, () => t.write("bye")); heard(t).then((x) => ok([String(d), x]), no); })); }
  out.nodeRefused = await why(() => heard(net.connect(25, "127.0.0.1")));
  out.nodeHttp = await new Promise((ok, no) => http.get("http://127.0.0.1:" + plain.split(":")[1] + "/", ok).on("error", (e) => ok(e.code)));
  return Response.json(out);
} };"#;
        let script = script_named("tcp", src);
        let url = format!("https://tcp.example/?ports={},{},{}", ports[0], ports[1], ports[2]);
        edge.allow_subrequest_loopback.store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, _, body) = get(&rt, &edge, &store, &script, &url);
        let refused = "proxy request failed, cannot connect to the specified address";
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "echo": "echo hi", "closed": "closed", "bye": "see you", "after": "This WritableStream has been closed.", "half": "(half)", "tls": "see you",
                "starttls": ["S", "see you"], "wrongName": "TLS peer's certificate is not trusted, o", "ws": "echo ws", "mail": refused,
                "net": "echo hisee you", "nodeTls": "see you", "nodeStart": ["S", "see you"], "nodeRefused": format!("connect ECONNREFUSED 127.0.0.1:25 ({refused})"), "nodeHttp": "ECONNREFUSED",
            })
        );
        // a script on a node of the fleet reaches nothing private
        edge.allow_subrequest_loopback.store(false, std::sync::atomic::Ordering::Relaxed);
        let script = script_named("tcp2", r#"import { connect } from "cloudflare:sockets";
            export default { async fetch(r) { const s = connect("127.0.0.1:" + new URL(r.url).searchParams.get("ports").split(",")[0]); return new Response(await s.opened.then(() => "open", (e) => e.message)); } };"#);
        assert_eq!(get(&rt, &edge, &store, &script, &url).2, refused);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Four times as much takes about four times as long, not sixteen: a text
    /// that grows bit by bit, one searched or cut in pieces, a list used as a
    /// queue, a map whose oldest entry goes each time.
    #[test]
    fn what_a_script_repeats_takes_time_in_proportion() {
        let (dir, store, edge) = test_edge("proportion");
        let rt = one_thread_runtime();
        let src = r#"
const work = {
  grow: [8000, (n) => { let s = ""; for (let i = 0; i < n; i++) s += String.fromCharCode(65 + i % 26); return s.length; }],
  growWide: [4000, (n) => { const o = { s: "é" }; for (let i = 0; i < n; i++) o.s = `${o.s}<li>中${i}</li>`; return o.s.length; }],
  replace: [2000, (n) => "ab<c>".repeat(n).replace(/</g, "&lt;").length],
  sticky: [2000, (n) => { const r = /\s*(\w+)/y, s = "ab ".repeat(n); let k = 0; while (r.exec(s)) k++; return k; }],
  split: [2000, (n) => "ab\ncde\n".repeat(n).split(/\n/).length],
  indexOf: [4000, (n) => { const s = "ab<c>".repeat(n); let k = 0, i = -1; while ((i = s.indexOf("<", i + 1)) >= 0) k++; return k; }],
  splice: [2000, (n) => { const a = []; for (let i = 0; i < n; i++) a.unshift({}); while (a.length) a.splice(0, 1); return a.length; }],
  oldest: [4000, (n) => { const m = new Map(); for (let i = 0; i < 2 * n; i++) { m.set(i, i); if (i >= n) m.delete(m.keys().next().value); } return m.size; }],
};
export default { fetch(request) {
  const name = new URL(request.url).pathname.slice(1);
  if (!name) return Response.json(Object.keys(work));
  const [n, f] = work[name];
  // (the best of a few: something else may run on this machine)
  const time = (n) => { let best = Infinity; for (let i = 0; i < 4; i++) { const at = performance.now(); f(n); best = Math.min(best, performance.now() - at); } return best; };
  const [one, four] = [time(n), time(4 * n)];
  return new Response(four > 10 * one + 5 ? `${one} ms, then ${four} ms` : "in proportion");
} };"#;
        // each in a run of its own: all in one could use up a run's CPU time on a slow, busy machine
        let script = script_named("proportion", src);
        let names: Vec<String> = serde_json::from_str(&get(&rt, &edge, &store, &script, "https://p.example/").2).unwrap();
        assert_eq!(names.len(), 8);
        for name in names {
            // (measured anew when it was not: other tests start and end on this machine between the
            // two, and what grows with the square never comes out in proportion)
            let mut said = Vec::new();
            while said.len() < 5 && said.last().is_none_or(|s: &(u16, String)| *s != (200, "in proportion".into())) {
                let (status, _, body) = get(&rt, &edge, &store, &script, &format!("https://p.example/{name}"));
                said.push((status, body));
            }
            assert_eq!(said.last(), Some(&(200, "in proportion".to_string())), "{name}: {said:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What is nested too deeply is an error the script can catch; the
    /// published engine overflows the thread's stack, which ends the process.
    #[test]
    fn nothing_a_script_nests_ends_the_process() {
        let (dir, store, edge) = test_edge("deep");
        let rt = one_thread_runtime();
        let src = r##"export default { async fetch() { const r = []; const t = (n, f) => { try { r.push([n, typeof f()]); } catch (e) { r.push([n, e.name + ": " + e.message.slice(0, 80)]); } };
 t("json", () => JSON.parse("[".repeat(5000) + "]".repeat(5000)));
 t("strfy", () => { let a = []; for (let i = 0; i < 5000; i++) a = [a]; return JSON.stringify(a); });
 t("rec", () => { const f = () => f() + 1; return f(); });
 t("tostr", () => { let a = []; for (let i = 0; i < 5000; i++) a = [a]; return String(a); });
 t("re", () => new RegExp("(".repeat(3000) + ")".repeat(3000)));
 t("clone", () => { let a = []; for (let i = 0; i < 3000; i++) a = [a]; return structuredClone(a); });
 t("flat", () => { let a = []; for (let i = 0; i < 3000; i++) a = [a]; return a.flat(Infinity); });
 t("proxy", () => { let p = {}; for (let i = 0; i < 20000; i++) p = new Proxy(p, {}); return p.x; });
 t("bind", () => { let p = () => 1; for (let i = 0; i < 20000; i++) { p = p.bind(); Object.defineProperty(p, "name", { value: "" }); } return p(); });
 t("getter", () => { const o = { get x() { return this.x; } }; return o.x; });
 t("toprim", () => { const o = { toString() { return "" + o; } }; return String(o); });
 t("sort", () => { const f = () => [1, 2].sort(f); return f(); });
 t("proto", () => { let p = {}; for (let i = 0; i < 100000; i++) p = Object.create(p); return p.x; });
 t("rope", () => { let s = ""; for (let i = 0; i < 100000; i++) s += "ab"; return s.length; });
 t("eval", () => (0, eval)("[".repeat(3000) + "]".repeat(3000)));
 t("evalbin", () => (0, eval)("1" + "+1".repeat(20000)));
 t("evalif", () => (0, eval)("if(1){}" + "else if(1){}".repeat(5000)));
 return Response.json(r.filter(([n, v]) => !/^(string|object|undefined|number|function|boolean|RangeError|SyntaxError|TypeError)/.test(v))); } };"##;
        let script = script_named("deep", src);
        let (status, _, body) = get(&rt, &edge, &store, &script, "https://deep.example/");
        assert_eq!((status, body.as_str()), (200, "[]"));
        // and in the source itself
        for (open, close) in [("[", "]"), ("(", ")"), ("{", "}"), ("if (1) ", ";"), ("a => ", "1")] {
            let src = format!("export default {{ fetch() {{ {}{} }} }}", open.repeat(100_000), close.repeat(if close == ";" || close == "1" { 1 } else { 100_000 }));
            assert!(check_syntax(&src).is_err(), "{open}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Runs the script in the file `FUCF_CASE` names (several, with commas
    /// between them) for one request, with a KV and a D1 binding, and prints
    /// the answer: for comparing with what Cloudflare's own runtime answers
    /// (`FUCF_CASE=a.js cargo test one_case -- --ignored --nocapture`).
    #[test]
    #[ignore]
    fn one_case() {
        let (dir, store, edge) = test_edge("case");
        edge.allow_subrequest_loopback.store(true, std::sync::atomic::Ordering::Relaxed);
        let kv_store = kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap();
        let d1_store = db::D1Store::open(dir.join("d1"), store.clock(), "au".into()).unwrap();
        let (ns, d1) = (kv_store.create_namespace("ns").unwrap(), d1_store.create_database("db").unwrap());
        let _ = (edge.kv.set(kv_store), edge.d1.set(d1_store));
        let rt = tokio::runtime::Runtime::new().unwrap();
        for file in std::env::var("FUCF_CASE").expect("FUCF_CASE").split(',') {
            let src = std::fs::read_to_string(file).unwrap();
            println!("== {file}");
            if let Err(why) = check_syntax(&src) {
                println!("refused: {why}");
                continue;
            }
            let info = ReqInfo { method: "GET".into(), host: "case.example".into(), path: "/a/b".into(), query: "q=1".into(), ssl: true, headers: vec![("x-one".into(), "1".into())], ..Default::default() };
            let mut script = (*script_named(file, &src)).clone();
            script.kv_bindings.insert("KV".into(), ns.id.clone());
            script.d1_bindings.insert("DB".into(), d1.id.clone());
            script.vars.insert("ORIGIN".into(), std::env::var("FUCF_CASE_ORIGIN").unwrap_or_default());
            match rt.block_on(run(edge.clone(), store.snapshot(), Arc::new(script), info, Bytes::new())) {
                Ok(resp) => {
                    let (parts, body) = resp.into_parts();
                    let body = rt.block_on(http_body_util::BodyExt::collect(body)).map(|b| b.to_bytes());
                    println!("{} {:?}", parts.status, parts.headers);
                    println!("{}", body.map_or_else(|e| format!("broke off: {e}"), |b| String::from_utf8_lossy(&b).into_owned()));
                }
                Err(e) => println!("failed: {} {}", e.status, e.detail),
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// What one invocation of a large Worker costs, step by step, and end to end
/// for the auth and mail Workers in this repository. Not run by default:
///
/// ```text
/// cargo test --release perf_worker -- --ignored --nocapture --test-threads=1
/// ```
#[cfg(test)]
mod perf {
    use super::*;
    use std::time::Instant;

    fn median(mut v: Vec<Duration>) -> Duration {
        v.sort();
        v[v.len() / 2]
    }

    fn script(name: &str, src: &str, kv: &str, d1: &str) -> WorkerScript {
        WorkerScript {
            secret_vars: None,
            owner: None,
            name: name.into(),
            script: src.into(),
            vars: std::collections::BTreeMap::from([("ISSUER".into(), "https://auth.example".into())]),
            kv_bindings: std::collections::BTreeMap::from([("AUTH_KV".into(), kv.into()), ("MAIL_KV".into(), kv.into())]),
            d1_bindings: std::collections::BTreeMap::from([("AUTH_DB".into(), d1.into()), ("MAIL_DB".into(), d1.into())]),
            hyperdrive_bindings: Default::default(),
            analytics_engine_bindings: Default::default(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: Default::default(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        }
    }

    /// The steps of [`invoke`] one by one, for a script of `src`.
    fn steps(src: &str) -> Vec<(&'static str, Duration)> {
        let mut out = Vec::new();
        let mut t = Instant::now();
        let mut lap = |name, out: &mut Vec<(&'static str, Duration)>| {
            out.push((name, t.elapsed()));
            t = Instant::now();
        };
        let meter = cpu::Meter::start(1_000_000);
        let mut ctx = cpu::context(1_000_000, 0, &meter).unwrap();
        lap("context", &mut out);
        register_natives(&mut ctx).unwrap();
        lap("natives", &mut out);
        let code = Script::parse(Source::from_bytes(prelude()), None, &mut ctx).unwrap();
        lap("prelude parse+compile", &mut out);
        code.evaluate(&mut ctx).unwrap();
        lap("prelude run", &mut out);
        let code = transform(src);
        lap("transform", &mut out);
        let parsed = Script::parse(Source::from_bytes(&code), None, &mut ctx).unwrap();
        lap("script parse+compile", &mut out);
        let _ = parsed.evaluate(&mut ctx);
        lap("script top level", &mut out);
        out
    }

    #[test]
    #[ignore]
    fn perf_worker_steps() {
        for (name, src) in [("auth", include_str!("../../workers/auth/worker.js")), ("mail", include_str!("../../workers/mail/worker.js"))] {
            let _ = steps(src);
            let mut rows: Vec<(&str, Vec<Duration>)> = Vec::new();
            for _ in 0..9 {
                for (i, (step, took)) in steps(src).into_iter().enumerate() {
                    if rows.len() <= i {
                        rows.push((step, Vec::new()));
                    }
                    rows[i].1.push(took);
                }
            }
            println!("\n== {name} Worker ({} KB), one invocation step by step (median of 9) ==", src.len() / 1024);
            let mut total = Duration::ZERO;
            for (step, took) in rows {
                let m = median(took);
                total += m;
                println!("{step:<24} {m:>9.2?}");
            }
            println!("{:<24} {total:>9.2?}", "total before the handler");
        }
    }

    #[test]
    #[ignore]
    fn perf_worker_requests() {
        let dir = std::env::temp_dir().join(format!("fucf-perf-w-{}", uuid::Uuid::new_v4().simple()));
        let store = Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let kv_store = kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap();
        let d1_store = db::D1Store::open(dir.join("d1"), store.clock(), "au".into()).unwrap();
        let ns = kv_store.create_namespace("ns").unwrap();
        let d1 = d1_store.create_database("db").unwrap();
        let edge = Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap();
        let _ = edge.kv.set(kv_store);
        let _ = edge.d1.set(d1_store);
        let edge = Arc::new(edge);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let auth = Arc::new(script("auth", include_str!("../../workers/auth/worker.js"), &ns.id, &d1.id));
        let mail = Arc::new(script("mail", include_str!("../../workers/mail/worker.js"), &ns.id, &d1.id));
        for mode in [0u64, 1] {
        rt.block_on(store.set_worker_limits_async(move |l| l.changed(&serde_json::json!({ "warm_isolates": mode })).map_err(crate::store::StoreError::Invalid))).unwrap();
        println!("\n== Worker requests end to end, wall and CPU time (median of 9), warm_isolates {mode} ==");
        for (w, path) in [(&auth, "/healthz"), (&auth, "/.well-known/openid-configuration"), (&auth, "/login"), (&auth, "/.well-known/jwks.json"), (&mail, "/"), (&mail, "/nope")] {
            let info = ReqInfo { method: "GET".into(), host: "auth.example".into(), path: path.into(), ssl: true, ..Default::default() };
            let once = || {
                let started = Instant::now();
                let cpu = process_cpu();
                let resp = rt.block_on(run(edge.clone(), store.snapshot(), w.clone(), info.clone(), Bytes::new()));
                (started.elapsed(), process_cpu() - cpu, resp.map(|r| r.status().as_u16()).unwrap_or(0))
            };
            let (_, _, status) = once();
            let mut walls = Vec::new();
            let mut cpus = Vec::new();
            for _ in 0..9 {
                let (wall, cpu, _) = once();
                walls.push(wall);
                cpus.push(cpu);
            }
            println!("{:<6} {path:<36} {status}  wall {:>9.2?}  cpu {:>9.2?}", w.name, median(walls), median(cpus));
        }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore]
    fn perf_worker_memory() {
        let rss = || {
            let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
            statm.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() * 4096
        };
        for (name, src) in [("auth", include_str!("../../workers/auth/worker.js")), ("mail", include_str!("../../workers/mail/worker.js"))] {
            let before = rss();
            let mut held = Vec::new();
            for _ in 0..8 {
                let meter = cpu::Meter::start(1_000_000);
                let mut ctx = cpu::context(1_000_000, 0, &meter).unwrap();
                register_natives(&mut ctx).unwrap();
                cpu::evaluate(&mut ctx, prelude(), &meter).unwrap();
                let _ = cpu::evaluate(&mut ctx, &transform(src), &meter);
                ctx.run_jobs().unwrap();
                held.push(ctx);
            }
            boa_engine::gc::force_collect();
            let after = rss();
            drop(held);
            println!("{name}: a context with the script loaded holds about {:.1} MB", (after - before) as f64 / 8.0 / 1e6);
        }
    }

    fn process_cpu() -> Duration {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: clock_gettime writes one timespec to a live local.
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }
}
