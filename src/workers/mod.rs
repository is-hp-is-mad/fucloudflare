//! Workers: user JavaScript executed at the edge (Boa engine).
//!
//! Every invocation (a request, an email, a cron tick) gets a fresh JS
//! context on a blocking thread; see [`invoke`] for why nothing is reused.
//! The Fetch API lives in `prelude.js`; this module provides the host
//! functions under it and converts between HTTP and the JSON the prelude
//! speaks. Bodies cross the boundary as host-side byte buffers, so binary
//! payloads pass through untouched.
//!
//! Scripts use the Cloudflare shapes:
//! `export default { async fetch(request, env, ctx) { ... } }` or
//! `addEventListener("fetch", event => event.respondWith(...))`, as one file
//! (`upload` takes wrangler's multipart form with a single module).

pub mod analytics_engine;
pub mod auth_service;
pub mod cpu;
pub mod cron;
pub mod crypto;
pub mod db;
pub mod domains;
pub mod hyperdrive;
mod isolate;
pub mod kv;
pub mod services;
pub mod snippets;
pub mod quota;
pub mod text;
pub mod upload;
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

const PRELUDE: &str = include_str!("prelude.js");
const WALL_LIMIT: Duration = Duration::from_secs(30);
/// How long what `waitUntil` was given may go on after the answer (as on
/// Cloudflare): no new wait for others starts after it, and one under way ends.
const AFTER_ANSWER: Duration = Duration::from_secs(30);
const LOOP_LIMIT: u64 = 20_000_000;
const MAX_SUBREQUESTS: u32 = 50;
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

static WORKER_SLOTS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(max_concurrent_workers()));

/// Per-invocation state reachable from the host functions. A worker runs
/// start-to-finish on one blocking thread, so a thread-local is enough.
struct State {
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    info: ReqInfo,
    name: String,
    runtime: tokio::runtime::Handle,
    /// Byte buffers referenced from JS by number: `body_base` plus their
    /// index, the request body first. A kept context (crate::workers::isolate)
    /// numbers on from its last invocation, so a body kept in a global
    /// from an earlier request names nothing of this one.
    bodies: Vec<Bytes>,
    body_base: usize,
    /// Bytes added to `bodies` from JS so far (see `BODY_PUT_BUDGET`).
    put_bytes: usize,
    subrequests: u32,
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
    /// Until when the invocation may wait for others (`fetch`, a database):
    /// set once the answer is out, see [`AFTER_ANSWER`].
    until: Option<std::time::Instant>,
}

type Deliver = Box<dyn FnOnce(Result<String, String>) + Send>;

/// Call the invocation's [`State::deliver`], the first time.
fn deliver(outcome: Result<String, String>) {
    let f = STATE.with_borrow_mut(|s| {
        let s = s.as_mut()?;
        s.until.get_or_insert_with(|| std::time::Instant::now() + AFTER_ANSWER);
        s.deliver.take()
    });
    if let Some(f) = f {
        f(outcome);
    }
}

impl State {
    /// The state for one invocation of `script`; must be called inside the
    /// tokio runtime, whose handle the host functions block on.
    fn new(edge: Arc<Edge>, snap: Arc<Snapshot>, script: &WorkerScript, info: ReqInfo, bodies: Vec<Bytes>) -> Self {
        let cpu_ms = snap.worker_limits.cpu_ms_for(script.owner.as_deref());
        let keeps_isolate = snap.worker_limits.keeps_isolate(script.owner.as_deref());
        // Bindings are checked when they are written (crate::api); here
        // again, so that a binding left over from before an object changed
        // hands reaches nothing of another account (crate::tenancy).
        let owner = script.owner.as_deref();
        let fits = |to: Option<&str>| crate::tenancy::may_reference(owner, to);
        let kv = edge.kv.get().cloned();
        let d1 = edge.d1.get().cloned();
        let allowed_kv = script
            .kv_bindings
            .values()
            .filter(|id| owner.is_none() || kv.as_ref().and_then(|k| k.get_namespace(id)).is_some_and(|ns| fits(ns.owner.as_deref())))
            .cloned()
            .collect();
        let allowed_d1 = script
            .d1_bindings
            .values()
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
            runtime: tokio::runtime::Handle::current(),
            bodies,
            body_base: 0,
            put_bytes: 0,
            subrequests: 0,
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
            until: None,
        }
    }
}

impl State {
    /// The body JS knows as `id`.
    fn body(&self, id: usize) -> Option<Bytes> {
        self.bodies.get(id.checked_sub(self.body_base)?).cloned()
    }

    /// Hand a body to JS: the number it knows it by.
    fn push_body(&mut self, body: Bytes) -> usize {
        self.bodies.push(body);
        self.body_base + self.bodies.len() - 1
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
struct FetchCall {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
    #[serde(rename = "bodyId")]
    body_id: Option<usize>,
}

fn host_fetch(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let call: FetchCall = serde_json::from_str(&arg_string(args, ctx)?).map_err(|e| throw(e.to_string()))?;
    let (edge, snap, info, runtime, body, name, depth) = STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        s.subrequests += 1;
        if s.subrequests > MAX_SUBREQUESTS {
            return Err(throw("too many subrequests"));
        }
        let body = match (call.body, call.body_id) {
            (Some(text), _) => Bytes::from(text),
            (None, Some(id)) => s.body(id).unwrap_or_default(),
            (None, None) => Bytes::new(),
        };
        Ok((s.edge.clone(), s.snap.clone(), s.info.clone(), s.runtime.clone(), body, s.name.clone(), s.depth))
    })?;
    let caller = crate::edge::Caller { script: &name, depth };
    let asked = edge.subrequest_from(&snap, &info, caller, &call.method, &call.url, call.headers, body);
    let result = match STATE.with_borrow(|s| s.as_ref().and_then(|s| s.until)) {
        None => runtime.block_on(asked),
        Some(until) => runtime
            .block_on(async { tokio::time::timeout_at(until.into(), asked).await })
            .unwrap_or_else(|_| Err("the time for waitUntil() after the answer is up".into())),
    };
    let (status, headers, data) = result.map_err(throw)?;
    let id = STATE.with_borrow_mut(|s| s.as_mut().expect("worker state").push_body(data));
    let out = serde_json::json!({ "status": status, "headers": headers, "bodyId": id });
    Ok(JsString::from(out.to_string()).into())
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
        (s.cache_match_bytes <= CACHE_BYTES).then(|| s.push_body(body))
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
    STATE.with_borrow(|s| s.as_ref().and_then(|s| s.body(id))).ok_or_else(|| throw("unknown body"))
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
        Ok(s.push_body(Bytes::from(bytes)))
    })?;
    Ok(JsValue::from(id as u32))
}

/// `__answer(json)`: the fetch handler's answer, which goes to the visitor
/// now; the invocation goes on with what `waitUntil` was given.
fn host_answer(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    deliver(Ok(arg_string(args, ctx)?));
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
        s.subrequests += 1;
        if s.subrequests > MAX_SUBREQUESTS {
            return Err(throw("too many subrequests"));
        }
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
        s.subrequests += 1;
        if s.subrequests > MAX_SUBREQUESTS {
            return Err(throw("too many subrequests"));
        }
        let raw = s.body(call.body_id).ok_or_else(|| throw("unknown body"))?;
        Ok((s.edge.clone(), s.snap.clone(), s.name.clone(), s.email.clone(), s.runtime.clone(), raw))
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
    let natives: [(JsString, usize, fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>); 37] = [
        (js_string!("__fetch"), 1, host_fetch),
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
        (js_string!("__cryptoDigest"), 2, crypto::host_crypto_digest),
        (js_string!("__cryptoSign"), 1, crypto::host_crypto_sign),
        (js_string!("__cryptoVerify"), 1, crypto::host_crypto_verify),
        (js_string!("__cryptoEncrypt"), 1, crypto::host_crypto_encrypt),
        (js_string!("__cryptoDecrypt"), 1, crypto::host_crypto_decrypt),
        (js_string!("__cryptoGenerateEc"), 1, crypto::host_crypto_generate_ec),
        (js_string!("__cryptoDeriveBits"), 1, crypto::host_crypto_derive_bits),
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
        (js_string!("__atob"), 1, text::host_atob),
        (js_string!("__encodingName"), 1, text::host_encoding_name),
        (js_string!("__textDecode"), 4, text::host_text_decode),
    ];
    for (name, len, f) in natives {
        ctx.register_global_callable(name, len, NativeFunction::from_fn_ptr(f))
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
/// left as it is, still fails to parse, and so is refused at upload.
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

/// Reject scripts that do not parse, at upload time.
pub fn check_syntax(src: &str) -> Result<(), String> {
    let mut ctx = Context::default();
    let code = transform(src);
    Script::parse(Source::from_bytes(&code), None, &mut ctx)
        .map(|_| ())
        .map_err(|e| format!("script does not parse: {}", describe(e, &mut ctx)))
}

#[derive(Deserialize)]
struct Output {
    status: u16,
    headers: Vec<(String, String)>,
    body: Option<String>,
    #[serde(rename = "bodyId")]
    body_id: Option<usize>,
    /// The script threw this after `ctx.passThroughOnException()`: the
    /// origin answers instead.
    #[serde(default, rename = "passThrough")]
    pass_through: Option<String>,
}

fn global_string(ctx: &mut Context, name: JsString) -> Option<String> {
    let v = ctx.global_object().get(name, ctx).ok()?;
    v.as_string().map(|s| s.to_std_string_lossy())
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
    static SETUP: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        cpu::cost_of(|ctx, meter| {
            register_natives(ctx)?;
            cpu::evaluate(ctx, PRELUDE, meter).map_err(|e| describe(e, ctx))
        })
    });
    let meter = cpu::Meter::start(cpu_ms);
    let mut ctx = if kept { cpu::kept_context(cpu_ms, *SETUP, &meter)? } else { cpu::context(cpu_ms, *SETUP, &meter)? };
    ctx.runtime_limits_mut().set_loop_iteration_limit(LOOP_LIMIT);
    ctx.runtime_limits_mut().set_recursion_limit(400);

    register_natives(&mut ctx)?;
    cpu::evaluate(&mut ctx, PRELUDE, &meter).map_err(|e| format!("prelude: {}", fail(e, &mut ctx)))?;
    meter.restart(&ctx);

    for (name, value) in [(js_string!("__input"), String::new()), (js_string!("__env"), env)] {
        ctx.register_global_property(name, JsString::from(value), Attribute::all()).map_err(|e| e.to_string())?;
    }
    let code = transform(&script.script);
    cpu::evaluate(&mut ctx, &code, &meter).map_err(|e| fail(e, &mut ctx))?;
    Ok(isolate::Isolate { ctx, meter, next_body: 0 })
}

/// The error an invocation ends with: the CPU limit's own message when that
/// is what stopped it.
fn fail(e: JsError, ctx: &mut Context) -> String {
    if cpu::is_exceeded(&e) {
        cpu::EXCEEDED.to_string()
    } else {
        describe(e, ctx)
    }
}

/// Run one handler of `script` and return the JSON the prelude left in
/// `__out`; blocking, with the invocation's `State` installed.
///
/// The context is the one this thread keeps for the script, when it keeps
/// one, else a new one (see [`load`]); after an invocation that ended well
/// it is kept for the next (crate::workers::isolate, which says what that
/// means for what a script sees). Workflows get a new context every time:
/// an execution leaves promises pending on purpose.
///
/// The invocation may spend `cpu_ms` of CPU (crate::workers::cpu), the
/// prelude not counted; the clock is read between the instructions of the
/// top-level code and before every promise job, and an instruction budget
/// stops what runs in between.
fn invoke(script: &WorkerScript, handler: Handler, input: String, env: String, cpu_ms: u64, key: Option<&isolate::Key>) -> Result<String, String> {
    let warm = key.and_then(isolate::take);
    let mut iso = match warm {
        Some(iso) => {
            iso.meter.restart(&iso.ctx);
            iso
        }
        None => load(script, env, cpu_ms, key.is_some())?,
    };
    let base = iso.next_body;
    STATE.with_borrow_mut(|s| s.as_mut().map(|s| s.body_base = base));
    let ctx = &mut iso.ctx;
    let global = ctx.global_object();
    for (name, value) in [
        (js_string!("__input"), JsValue::from(JsString::from(input))),
        (js_string!("__bodyBase"), JsValue::from(base as f64)),
        (js_string!("__out"), JsValue::undefined()),
        (js_string!("__err"), JsValue::undefined()),
        (js_string!("__settled"), JsValue::undefined()),
    ] {
        global.set(name, value, true, ctx).map_err(|e| e.to_string())?;
    }

    cpu::evaluate(ctx, handler.call(), &iso.meter).map_err(|e| fail(e, ctx))?;
    ctx.run_jobs().map_err(|e| fail(e, ctx))?;
    if cpu::ran_out(ctx) || iso.meter.over_instructions(ctx) {
        return Err(cpu::EXCEEDED.to_string());
    }
    if let Some(err) = global_string(ctx, js_string!("__err")) {
        return Err(err);
    }
    let out = global_string(ctx, js_string!("__out")).ok_or_else(|| format!("the {} handler never settled", handler.name()))?;
    // (one with work of `waitUntil` left that never ends is not kept: it would go on inside the next invocation)
    let settled = ctx.global_object().get(js_string!("__settled"), ctx).is_ok_and(|v| v.to_boolean());
    if let Some(key) = key.filter(|_| settled && cpu::reusable(&iso.ctx, cpu_ms)) {
        // what this invocation's bodies took of the numbers (crate::workers::isolate)
        let taken = STATE.with_borrow(|s| s.as_ref().map_or(0, |s| s.bodies.len()));
        iso.next_body = base + taken.max(1);
        isolate::keep(key.clone(), iso);
    }
    Ok(out)
}

/// Why an invocation produced no result.
enum RunError {
    /// No worker slot came free in time.
    Busy,
    /// The worker runtime is shutting down.
    Closed,
    TimedOut,
    Crashed(String),
    Failed(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Busy => f.write_str("too many concurrent worker executions"),
            RunError::Closed => f.write_str("worker runtime shutting down"),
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
            RunError::Busy | RunError::Closed => self.to_string(),
            RunError::TimedOut | RunError::Crashed(_) => format!("{kind} worker {self}"),
        }
    }
}

/// Run `handler` of `script` on a blocking thread, within the concurrency
/// and wall-clock limits. `finish` turns the prelude's `__out` JSON into the
/// result on that same thread, while the invocation's host-side bodies are
/// still installed.
async fn run_handler<T: Send + 'static>(
    state: State,
    script: Arc<WorkerScript>,
    handler: Handler,
    input: String,
    finish: fn(String) -> Result<T, String>,
) -> Result<T, RunError> {
    let slot = tokio::time::timeout(Duration::from_secs(5), WORKER_SLOTS.acquire())
        .await
        .map_err(|_| RunError::Busy)?
        .map_err(|_| RunError::Closed)?;
    let cpu_ms = state.cpu_ms;
    let env = env_json(&script, &state.hyperdrive_env);
    let key = (state.keeps_isolate && handler.keeps_context() && isolate::cap() > 0).then(|| isolate::Key::new(&script.name, script.owner.as_deref(), cpu_ms, &env, &script.script));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let thread_key = key.clone();
    isolate::run(
        thread_key.as_ref(),
        Box::new(move || {
            let _slot = slot;
            let mut state = state;
            state.deliver = Some(Box::new(move |out| {
                let _ = tx.send(out.and_then(finish));
            }));
            let _state = InstalledState::install(state);
            let out = invoke(&script, handler, input, env, cpu_ms, key.as_ref());
            if let Err(why) = &out {
                // (once the answer is out, only the log hears of it)
                if STATE.with_borrow(|s| s.as_ref().is_some_and(|s| s.deliver.is_none())) {
                    tracing::warn!(worker = %script.name, "waitUntil() was stopped: {why}");
                }
            }
            deliver(out);
        }),
    );
    match tokio::time::timeout(WALL_LIMIT, rx).await {
        Err(_) => Err(RunError::TimedOut),
        Ok(Err(_)) => Err(RunError::Crashed("the worker thread panicked".into())),
        Ok(Ok(res)) => res.map_err(RunError::Failed),
    }
}

/// A fetch handler's `Output` and the bytes it names: its text, or a
/// host-side body (the request body, a subrequest's response, or bytes the
/// script put). Runs on the worker thread, before the state is dropped.
fn finish_fetch(out: String) -> Result<(Output, Bytes), String> {
    let out: Output = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    let body = match (&out.body, out.body_id) {
        (Some(text), _) => Bytes::from(text.clone()),
        (None, Some(id)) => STATE.with_borrow(|s| s.as_ref().and_then(|s| s.body(id))).unwrap_or_default(),
        (None, None) => Bytes::new(),
    };
    Ok((out, body))
}

pub async fn run(
    edge: Arc<Edge>,
    snap: Arc<Snapshot>,
    script: Arc<WorkerScript>,
    info: ReqInfo,
    body: Bytes,
) -> Result<Response<Body>, EdgeError> {
    run_at(edge, snap, script, info, body, 0).await
}

/// Headers that say who the visitor is, which only the edge may write.
const CLIENT_CLAIMS: &[&str] = &["cf-connecting-ip", "fcf-connecting-ip", "cf-ipcountry", "fcf-ipcountry"];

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
    // Who the visitor is and where from is in `request.cf`, as the edge sees
    // it. The headers a Worker written for Cloudflare reads it from are the
    // edge's own (it sets them on the way to an origin): one that came with
    // the request is the client's word, and is not passed on as ours.
    let headers: Vec<&(String, String)> = info.headers.iter().filter(|(n, _)| !CLIENT_CLAIMS.contains(&n.as_str())).collect();
    let request = serde_json::json!({
        "url": format!("{}://{}{}", if info.ssl { "https" } else { "http" }, info.host, info.uri()),
        "method": info.method,
        "headers": headers,
        "hasBody": !body.is_empty(),
        "cf": { "clientIp": info.ip.map(|i| i.to_string()), "country": info.country },
    })
    .to_string();
    let name = script.name.clone();
    let origin = (edge.clone(), snap.clone(), info.clone(), body.clone());
    let mut state = State::new(edge, snap, &script, info, vec![body]);
    state.depth = depth;
    let failed = |why: String| {
        tracing::warn!(worker = %name, "worker failed: {why}");
        EdgeError::new(500, "Worker threw exception", "the worker script for this route failed")
    };
    let (out, body) = match run_handler(state, script, Handler::Fetch, request, finish_fetch).await {
        Err(RunError::Busy) => return Err(EdgeError::new(503, "Worker busy", "too many concurrent worker executions")),
        Err(RunError::Closed) => return Err(EdgeError::new(503, "Worker unavailable", "worker runtime shutting down")),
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
    if body.len() > WORKER_BODY_LIMIT {
        return Err(failed("response body too large".into()));
    }

    let mut resp = Response::new(full(body));
    *resp.status_mut() = StatusCode::from_u16(out.status).map_err(|_| failed("invalid status".into()))?;
    for (n, v) in &out.headers {
        // length and framing are recomputed for the body we actually send
        if matches!(n.to_ascii_lowercase().as_str(), "content-length" | "transfer-encoding" | "connection") {
            continue;
        }
        if let Some((n, v)) = crate::edge::worker_header(n, v) {
            resp.headers_mut().append(n, v);
        }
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
    let mut state = State::new(edge, snap, &script, ReqInfo::default(), vec![raw]);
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
        Err(RunError::Busy | RunError::Closed) => Err(workflows::ExecError::Busy),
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
            return Response.json({ cf: request.cf, claims: [h("cf-connecting-ip"), h("fcf-connecting-ip"), h("cf-ipcountry"), h("fcf-ipcountry")], other: h("x-other") });
        } }"#;
        let change = crate::store::WorkerChange { script: Some(code.into()), ..Default::default() };
        let script = Arc::new(rt.block_on(store.change_worker_async(None, "who", change)).unwrap());
        let claims = ["cf-connecting-ip", "fcf-connecting-ip", "cf-ipcountry", "fcf-ipcountry", "x-other"];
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
        assert_eq!((v["claims"].clone(), v["other"].as_str()), (serde_json::json!([null, null, null, null]), Some("claimed")), "{v}");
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
                    "TypeError: Body has already been used",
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
        // an export list that does not start its line, and other imports, are left alone, and so refused
        assert!(check_syntax("const a = 1, b = 2; export { a, b as default };").is_err());
        assert!(check_syntax("import x from './x.js'; export default x;").is_err());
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
        // a name these runtime modules do not have, or another module, is not rewritten
        assert!(check_syntax("import { DurableObject } from \"cloudflare:workers\";\nexport default {};").is_err());
        assert!(check_syntax("import { WorkflowEntrypoint } from \"cloudflare:sockets\";\nexport default {};").is_err());
        assert!(check_syntax("export { a b };").is_err());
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
        let prelude = Script::parse(Source::from_bytes(PRELUDE), None, &mut ctx).unwrap();
        lap("prelude parse+compile", &mut out);
        prelude.evaluate(&mut ctx).unwrap();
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
                cpu::evaluate(&mut ctx, PRELUDE, &meter).unwrap();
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
