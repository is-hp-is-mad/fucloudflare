//! Snippets: small scripts of a zone that change requests and responses on
//! their way through the edge, lighter than a Worker and far more limited.
//!
//! A snippet is a zone object (`/zones/{zone_id}/snippets`) with a rule
//! expression (crate::expr, as for every other rule kind) and a script:
//!
//! ```js
//! export default {
//!   request(request) { request.headers.set("x-from", "edge"); request.url = "/v2" + new URL(request.url).pathname; },
//!   response(response, request) { response.headers.delete("x-powered-by"); },
//! };
//! ```
//!
//! What it may do, and nothing else: change the request's headers, change
//! the request's path and query (the scheme and the host stay those of the
//! request, so a snippet never sends a request somewhere else), and change
//! the response's headers. The headers the edge frames requests with
//! (`items::PROTECTED_HEADERS`, the same ones transform rules leave alone)
//! cannot be touched. Everything else a Worker has is absent: there are no
//! host functions in a snippet's context at all (no `fetch`, no KV / D1, no
//! `env`, no timers, no bodies), so what the snippet leaves in its JSON
//! output is the whole of its effect, and the host checks all of it again.
//!
//! Where they run, in `Edge::process`: the request half after the transform
//! rules and before the route to a Worker (so a changed path also picks the
//! Worker route), matched against the request as the transform rules left
//! it; the response half on the answer of the Worker, the cache or the
//! origin, after the response header transforms (and the zone's own
//! additions such as HSTS) and before the challenge script goes into pages.
//! Answers the edge makes itself (blocks, redirects, waiting rooms, error
//! pages) get no snippet.
//!
//! When a snippet fails (it throws, breaks a limit or asks for something it
//! may not do), its changes are all dropped and `on_error` decides: `fail`
//! (the default) answers 500, `continue` goes on as if the snippet had not
//! matched. A failure of the whole run (no free slot, a run past the outer
//! deadline) fails the request if any matched snippet says `fail`.
//!
//! Limits, all smaller than a Worker's (crate::workers): 32 KiB of source,
//! 25 snippets per zone, and the CPU time of one snippet (`snippet_cpu_ms`
//! of `PATCH /workers/limits`, 100 ms unless an administrator changes it),
//! checked by the engine itself: the script runs through Boa's budgeted
//! evaluation, which hands control back to us every few thousand
//! instructions, and we stop it once its time is up, so a runaway loop ends
//! there and then instead of when its thread gives up. Code that Boa runs
//! inside one of its own built-ins (a callback of `Array.prototype.map`, a
//! getter called by `JSON.stringify`, ...) never hands control back; there
//! the instruction budget of crate::workers::cpu ends it, and the small
//! loop (10 000 iterations per call, which `String.prototype.repeat` counts
//! against too) and depth (64) limits still hold. Should a run still go on
//! past its time, the request stops waiting at the outer deadline, and the
//! thread holds its slot until it ends: 8 snippet slots on a node, at most
//! 4 for one owner's zones, so a runaway snippet takes at most part of the
//! node and none of the Workers' slots. Boa has no heap limit; memory is bounded only by these limits and
//! the size of what goes in and out (headers, URL).
//!
//! Why someone who is not an administrator may write snippets in their own
//! zones (crate::tenancy), when only administrators may route to Workers: a
//! Worker is the administrators' code with the account's bindings (KV, D1,
//! variables, subrequests from the edge); a snippet gets none of these. It
//! sees only the request that already comes to the owner's own zone and
//! changes only that request and its answer, which the owner can do with
//! transform rules anyway. The new thing is the CPU it costs, which the
//! limits above and the per-owner slots keep to that owner's share.

use super::{cpu, describe, transform};
use crate::edge::{header_pairs, worker_header, worker_pairs as pairs, Body, EdgeError};
use crate::expr::{Expr, ReqInfo};
use crate::items::{Item, Meta, PROTECTED_HEADERS};
use crate::store::{Data, StoreError, Zone, ZoneSnap};
use crate::sync::SyncMeta;
use boa_engine::builtins::promise::PromiseState;
use boa_engine::object::builtins::JsPromise;
use boa_engine::property::Attribute;
use boa_engine::{js_string, Context, JsError, JsString};
use hyper::header::{HeaderMap, HeaderName};
use hyper::Response;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PRELUDE: &str = include_str!("snippet.js");
/// Bytes of a snippet's source.
pub const MAX_SOURCE: usize = 32 * 1024;
/// Snippets per zone.
pub const MAX_PER_ZONE: usize = 25;
/// Bytes of a snippet's name, which is `[a-z0-9_]` as Cloudflare's are.
const MAX_NAME: usize = 50;
/// The time one snippet may run unless the account's limits say otherwise
/// (crate::workers::quota, `snippet_cpu_ms`).
#[cfg(test)]
const SNIPPET_TIME: Duration = Duration::from_millis(100);
/// How long a run waits for a free slot before it counts as failed.
const SLOT_WAIT: Duration = Duration::from_millis(50);
/// Past the time of all snippets of a run, how long the request still
/// waits for a run that cannot be stopped (see the module docs).
const GRACE: Duration = Duration::from_millis(250);
/// Loop iterations per call (Workers: 20 000 000).
const LOOP_LIMIT: u64 = 10_000;
/// Call depth (Workers: 400).
const RECURSION_LIMIT: usize = 64;
/// Values on the engine's stack.
const STACK_LIMIT: usize = 4096;
/// Snippet runs at once on a node, and for the zones of one owner.
const SLOTS: usize = 8;
const OWNER_SLOTS: usize = 4;
/// What a snippet may leave behind: headers in number and in bytes (names
/// and values together), and the bytes of the path and query.
const MAX_HEADERS: usize = 200;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_URL: usize = 8 * 1024;

static RUN_SLOTS: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(SLOTS));
/// Runs in progress per owner (an owner's user id, or `zone:{id}` for a
/// zone with no owner); entries go when their count drops to zero.
static OWNER_RUNS: std::sync::LazyLock<Mutex<HashMap<String, usize>>> = std::sync::LazyLock::new(Default::default);

// --------------------------------------------------------------- the item ----

/// What the edge does when a snippet fails.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnError {
    /// Answer 500: a snippet that, say, adds a security header is not
    /// silently left out.
    #[default]
    Fail,
    /// Go on as if the snippet had not matched.
    Continue,
}

fn enabled_by_default() -> bool {
    true
}

/// One snippet of a zone: its script and the rule that picks the requests
/// it runs on. All matching enabled snippets run, by `priority` (smaller
/// first), each on what the ones before it left.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snippet {
    #[serde(flatten)]
    pub meta: Meta,
    /// Unique in the zone; `[a-z0-9_]`, at most 50 bytes.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Empty: every request.
    #[serde(default)]
    pub expression: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    /// The JavaScript (see the module docs), at most [`MAX_SOURCE`] bytes.
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub on_error: OnError,
}

impl Item for Snippet {
    fn vec(d: &Data) -> &Vec<Self> {
        &d.snippets
    }
    fn vec_mut(d: &mut Data) -> &mut Vec<Self> {
        &mut d.snippets
    }
    fn tombstones(d: &Data) -> &BTreeMap<String, SyncMeta> {
        &d.tombstones.snippets
    }
    fn tombstones_mut(d: &mut Data) -> &mut BTreeMap<String, SyncMeta> {
        &mut d.tombstones.snippets
    }
    fn meta(&self) -> &Meta {
        &self.meta
    }
    fn meta_mut(&mut self) -> &mut Meta {
        &mut self.meta
    }
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        let invalid = |m: String| Err(StoreError::Invalid(m));
        if zone.kind == "cert" {
            return invalid("a certificate-only zone is not proxied: it runs no snippets".into());
        }
        let id = self.meta.id.clone();
        let others = || d.snippets.iter().filter(|s| s.meta.zone_id == zone.id && s.meta.id != id);
        if !d.snippets.iter().any(|s| s.meta.id == id) && others().count() >= MAX_PER_ZONE {
            return invalid(format!("a zone has at most {MAX_PER_ZONE} snippets"));
        }
        self.name = self.name.trim().to_string();
        let name_ok = (1..=MAX_NAME).contains(&self.name.len()) && self.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !name_ok {
            return invalid(format!("name: 1 to {MAX_NAME} of a-z, 0-9 and _"));
        }
        if let Some(o) = others().find(|o| o.name == self.name) {
            return Err(StoreError::Conflict(format!("snippet {} already is named {}", o.meta.id, o.name)));
        }
        Expr::parse(&self.expression)
            .and_then(|e| crate::lists::check_refs(&e, d))
            .map_err(|e| StoreError::Invalid(format!("invalid expression: {e}")))?;
        if self.script.trim().is_empty() {
            return invalid("script: a snippet needs a script".into());
        }
        if self.script.len() > MAX_SOURCE {
            return invalid(format!("script: at most {MAX_SOURCE} bytes"));
        }
        super::check_syntax(&self.script).map_err(|e| StoreError::Invalid(format!("script: {e}")))?;
        Ok(())
    }
}

// --------------------------------------------------------------- the views ----

/// The request as a snippet sees it, and as the request half leaves it.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestView {
    pub method: String,
    pub scheme: &'static str,
    pub host: String,
    pub path: String,
    /// Without the `?`.
    pub query: String,
    /// Names lowercase, in the order they came.
    pub headers: Vec<(String, String)>,
    /// `request.cf`: what the edge knows about the visitor.
    pub cf: Value,
}

impl RequestView {
    fn of(info: &ReqInfo, headers: &HeaderMap) -> Self {
        RequestView {
            method: info.method.clone(),
            scheme: if info.ssl { "https" } else { "http" },
            host: info.host.clone(),
            path: info.path.clone(),
            query: info.query.clone(),
            headers: pairs(headers),
            cf: json!({
                "clientIp": info.ip.map(|i| i.to_string()),
                "country": info.country,
                "continent": info.continent,
                "asn": info.asn,
            }),
        }
    }

    fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host)
    }

    fn url(&self) -> String {
        let q = if self.query.is_empty() { String::new() } else { format!("?{}", self.query) };
        format!("{}{}{q}", self.origin(), self.path)
    }

    fn json(&self) -> Value {
        json!({ "method": self.method, "url": self.url(), "headers": self.headers, "cf": self.cf })
    }
}

/// The response as a snippet sees it: its status, and its headers to change.
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseView {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// The values of each header name, in order.
fn by_name(list: &[(String, String)]) -> BTreeMap<&str, Vec<&str>> {
    let mut out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (n, v) in list {
        out.entry(n.as_str()).or_default().push(v.as_str());
    }
    out
}

/// The headers a snippet left (`out.headers`), checked: real names and
/// values, the protected ones exactly as they were, and no more of them than
/// the limits allow.
fn checked_headers(before: &[(String, String)], out: &Value) -> Result<Vec<(String, String)>, String> {
    let list = out.get("headers").and_then(Value::as_array).ok_or("the snippet left no headers")?;
    let mut after = Vec::with_capacity(list.len());
    for pair in list {
        let (Some(n), Some(v)) = (pair.get(0).and_then(Value::as_str), pair.get(1).and_then(Value::as_str)) else {
            return Err("a header is not a [name, value] pair of strings".into());
        };
        let n = n.to_ascii_lowercase();
        if HeaderName::from_bytes(n.as_bytes()).is_err() {
            return Err(format!("invalid header name '{}'", n.chars().take(64).collect::<String>()));
        }
        if worker_header(&n, v).is_none() {
            return Err(format!("invalid value for header '{n}'"));
        }
        after.push((n, v.to_string()));
    }
    let size = |l: &[(String, String)]| l.iter().map(|(n, v)| n.len() + v.len()).sum::<usize>();
    if after.len() > MAX_HEADERS && after.len() > before.len() {
        return Err(format!("at most {MAX_HEADERS} headers"));
    }
    if size(&after) > MAX_HEADER_BYTES && size(&after) > size(before) {
        return Err(format!("at most {MAX_HEADER_BYTES} bytes of headers"));
    }
    let (old, new) = (by_name(before), by_name(&after));
    for name in PROTECTED_HEADERS {
        if old.get(name) != new.get(name) {
            return Err(format!("snippets cannot change the header {name}"));
        }
    }
    Ok(after)
}

/// The path and query a snippet set `request.url` to: a path (`/a?b`), or a
/// whole URL with the request's own scheme and host. Anything else would
/// send the request somewhere else, which is a Worker's business.
fn checked_url(req: &RequestView, url: &str) -> Result<(String, String), String> {
    if url.len() > MAX_URL {
        return Err(format!("the URL is longer than {MAX_URL} bytes"));
    }
    let rest = if url.starts_with('/') {
        url
    } else {
        let origin = req.origin();
        match url.get(..origin.len()) {
            Some(head) if head.eq_ignore_ascii_case(&origin) && matches!(url.as_bytes().get(origin.len()), None | Some(b'/' | b'?')) => &url[origin.len()..],
            _ => return Err(format!("a snippet changes only the path and the query: the URL must stay on {origin}")),
        }
    };
    if rest.contains('#') {
        return Err("the URL may not have a fragment".into());
    }
    if !rest.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the URL must be visible ASCII (percent-encode the rest)".into());
    }
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let path = if path.is_empty() { "/" } else { path };
    if path.starts_with("//") {
        return Err("the path may not start with //".into());
    }
    Ok((path.to_string(), query.to_string()))
}

/// Change `map` so its headers are `after` where they differ from `before`;
/// what the snippet did not change keeps its original bytes, values that
/// are not UTF-8 included (see `crate::edge::worker_pairs`).
fn apply_headers(map: &mut HeaderMap, before: &[(String, String)], after: &[(String, String)]) {
    let (old, new) = (by_name(before), by_name(after));
    for name in old.keys().chain(new.keys()) {
        if old.get(name) == new.get(name) {
            continue;
        }
        map.remove(*name);
        for (n, v) in new.get(name).into_iter().flatten().filter_map(|v| worker_header(name, v)) {
            map.append(n, v);
        }
    }
}

// ------------------------------------------------------------- the engine ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Request,
    Response,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Request => "request",
            Phase::Response => "response",
        }
    }
}

const TIMED_OUT: &str = "exceeded the time limit";

/// Run `code` in `ctx` until it is done or its CPU time is spent
/// (crate::workers::cpu). A run stopped this way leaves the context
/// half-way through, so the context is never used again after an `Err`.
fn eval_until(ctx: &mut Context, code: &str, meter: &cpu::Meter) -> Result<(), String> {
    cpu::evaluate(ctx, code, meter).map_err(|e| if cpu::is_exceeded(&e) { cpu::exceeded().to_string() } else { describe(e, ctx) })
}

/// Run one phase of one snippet in a context of its own. `Ok(None)`: the
/// snippet has no handler for this phase. `Ok(Some(out))`: the JSON the
/// prelude left (`url` and / or `headers`, and `logs`), not yet checked.
fn run_one(source: &str, phase: Phase, input: &Value, cpu_ms: u64) -> Result<Option<Value>, String> {
    // The prelude is the runtime's work, not the snippet's: its
    // instructions are added to the budget and the clock starts after it.
    static SETUP: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| cpu::cost_of(|ctx, meter| eval_until(ctx, PRELUDE, meter)));
    let meter = cpu::Meter::start(cpu_ms);
    let mut ctx = cpu::context(cpu_ms, *SETUP, &meter)?;
    ctx.runtime_limits_mut().set_loop_iteration_limit(LOOP_LIMIT);
    ctx.runtime_limits_mut().set_recursion_limit(RECURSION_LIMIT);
    ctx.runtime_limits_mut().set_stack_size_limit(STACK_LIMIT);
    eval_until(&mut ctx, PRELUDE, &meter).map_err(|e| format!("prelude: {e}"))?;
    meter.restart(&mut ctx);
    ctx.set_watch(meter.watch());
    ctx.set_memory_watch(meter.memory_watch());
    ctx.register_global_property(js_string!("__input"), JsString::from(input.to_string()), Attribute::all()).map_err(|e| e.to_string())?;
    eval_until(&mut ctx, &transform(source), &meter)?;
    eval_until(&mut ctx, "__snippetRun()", &meter)?;

    let global = ctx.global_object();
    let promise = global.get(js_string!("__promise"), &mut ctx).map_err(|e| describe(e, &mut ctx))?;
    if let Some(obj) = promise.as_object() {
        let promise = JsPromise::from_object(obj.clone()).map_err(|_| format!("{} returned a thenable that is not a promise", phase.name()))?;
        match promise.state() {
            PromiseState::Fulfilled(_) => {}
            PromiseState::Rejected(why) => return Err(describe(JsError::from_opaque(why), &mut ctx)),
            PromiseState::Pending => {
                return Err(format!("{} is still waiting when it returns: snippets have nothing to await (no fetch, no timers)", phase.name()));
            }
        }
    }
    let out = global.get(js_string!("__out"), &mut ctx).map_err(|e| describe(e, &mut ctx))?;
    let out = out.as_string().map(|s| s.to_std_string_lossy()).ok_or_else(|| format!("the {} handler left no result", phase.name()))?;
    let out: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    Ok((out.get("skipped") != Some(&Value::Bool(true))).then_some(out))
}

/// The snippets one run goes through, with what the request half or the
/// response half starts from.
struct Run {
    zone: String,
    steps: Vec<Arc<Snippet>>,
    phase: Phase,
    request: RequestView,
    response: Option<ResponseView>,
    /// The CPU milliseconds of one snippet.
    cpu_ms: u64,
}

/// Why a run gave no result.
#[derive(Debug, PartialEq)]
enum Failed {
    /// A snippet with `on_error: fail` failed: its name and why.
    Snippet(String, String),
    /// No slot came free (or the runtime is going away).
    Busy,
    /// The run went on past every snippet's time (see the module docs).
    TimedOut,
    Crashed(String),
}

/// Go through `run.steps` in order on this thread. Each snippet's changes
/// count only once all of them pass the checks; a snippet that fails and
/// may be left out is, and its time is its own (it starts when the snippet
/// does), so one slow snippet does not eat into the next one's.
fn run_steps(mut run: Run) -> Result<(RequestView, Option<ResponseView>), Failed> {
    for step in &run.steps {
        let input = json!({
            "phase": run.phase.name(),
            "protect": PROTECTED_HEADERS,
            "request": run.request.json(),
            "response": run.response.as_ref().map(|r| json!({ "status": r.status, "headers": r.headers })),
        });
        let result = run_one(&step.script, run.phase, &input, run.cpu_ms).and_then(|out| {
            let Some(out) = out else { return Ok(None) };
            for line in out.get("logs").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
                tracing::info!(zone = %run.zone, snippet = %step.name, "{line}");
            }
            match run.phase {
                Phase::Request => {
                    let headers = checked_headers(&run.request.headers, &out)?;
                    let url = out.get("url").and_then(Value::as_str).ok_or("the snippet left no URL")?;
                    let (path, query) = checked_url(&run.request, url)?;
                    Ok(Some((Some((path, query)), headers)))
                }
                Phase::Response => {
                    let before = run.response.as_ref().map(|r| r.headers.as_slice()).unwrap_or_default();
                    Ok(Some((None, checked_headers(before, &out)?)))
                }
            }
        });
        match result {
            Ok(None) => {}
            Ok(Some((url, headers))) => match (&mut run.response, url) {
                (Some(resp), _) => resp.headers = headers,
                (None, Some((path, query))) => {
                    run.request.path = path;
                    run.request.query = query;
                    run.request.headers = headers;
                }
                (None, None) => {}
            },
            Err(why) => {
                tracing::warn!(zone = %run.zone, snippet = %step.name, phase = run.phase.name(), "snippet failed: {why}");
                if step.on_error == OnError::Fail {
                    return Err(Failed::Snippet(step.name.clone(), why));
                }
            }
        }
    }
    Ok((run.request, run.response))
}

/// A run slot of one owner, given back when dropped (on the blocking
/// thread, when the run really ends).
struct OwnerSlot(String);

impl OwnerSlot {
    fn take(key: &str) -> Option<Self> {
        let mut runs = OWNER_RUNS.lock().unwrap_or_else(|e| e.into_inner());
        let n = runs.entry(key.to_string()).or_default();
        if *n >= OWNER_SLOTS {
            return None;
        }
        *n += 1;
        Some(OwnerSlot(key.to_string()))
    }
}

impl Drop for OwnerSlot {
    fn drop(&mut self) {
        let mut runs = OWNER_RUNS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = runs.get_mut(&self.0) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                runs.remove(&self.0);
            }
        }
    }
}

/// Run on a blocking thread within the slots and the outer deadline.
async fn run_blocking(owner: &str, run: Run) -> Result<(RequestView, Option<ResponseView>), Failed> {
    let owner_slot = OwnerSlot::take(owner).ok_or(Failed::Busy)?;
    let slot = tokio::time::timeout(SLOT_WAIT, RUN_SLOTS.acquire()).await.map_err(|_| Failed::Busy)?.map_err(|_| Failed::Busy)?;
    let outer = Duration::from_millis(run.cpu_ms) * run.steps.len() as u32 + GRACE;
    let task = tokio::task::spawn_blocking(move || {
        let _held = (slot, owner_slot);
        super::isolate::on_a_deep_stack(|| run_steps(run)).unwrap_or_else(|why| Err(Failed::Crashed(why)))
    });
    match tokio::time::timeout(outer, task).await {
        Err(_) => Err(Failed::TimedOut),
        Ok(Err(join)) => Err(Failed::Crashed(join.to_string())),
        Ok(Ok(res)) => res,
    }
}

/// The result of a run as the edge needs it: what it left, or the answer
/// to give instead.
fn settle(zone: &str, steps: &[Arc<Snippet>], result: Result<(RequestView, Option<ResponseView>), Failed>) -> Result<Option<(RequestView, Option<ResponseView>)>, EdgeError> {
    let failed = |why: String| {
        tracing::warn!(zone = %zone, "snippets failed: {why}");
        EdgeError::new(500, "Snippet failed", why)
    };
    // a failure of the run as a whole fails the request if any of its snippets would have
    let strict = steps.iter().any(|s| s.on_error == OnError::Fail);
    match result {
        Ok(views) => Ok(Some(views)),
        Err(Failed::Snippet(name, why)) => Err(failed(format!("snippet {name}: {why}"))),
        Err(Failed::Busy) if strict => Err(EdgeError::new(503, "Snippet busy", "too many snippets running")),
        Err(Failed::TimedOut) if strict => Err(failed(TIMED_OUT.into())),
        Err(Failed::Crashed(why)) if strict => Err(failed(format!("crashed: {why}"))),
        Err(other) => {
            tracing::warn!(zone = %zone, "snippets left out: {other:?}");
            Ok(None)
        }
    }
}

// --------------------------------------------------------------- the edge ----

/// The snippets that matched a request, kept for its response.
pub struct Matched {
    zone: String,
    owner: String,
    steps: Vec<Arc<Snippet>>,
    /// The request as the request half left it.
    request: RequestView,
    cpu_ms: u64,
}

/// The request half (see the module docs): run the zone's snippets whose
/// expression matches on `info` and `headers` and apply what they left.
/// `None`: no snippet matched, and the response half has nothing to do.
/// `cpu_ms` is the CPU time of one snippet (crate::workers::quota).
pub async fn on_request(zone: &ZoneSnap, cpu_ms: u64, info: &mut ReqInfo, headers: &mut HeaderMap) -> Result<Option<Matched>, EdgeError> {
    let steps: Vec<Arc<Snippet>> = zone.snippets.iter().filter(|(_, e)| e.matches(info)).map(|(s, _)| s.clone()).collect();
    if steps.is_empty() {
        return Ok(None);
    }
    let zone_id = zone.zone.id.clone();
    let owner = zone.zone.owner.clone().unwrap_or_else(|| format!("zone:{zone_id}"));
    let before = RequestView::of(info, headers);
    let run = Run { zone: zone_id.clone(), steps: steps.clone(), phase: Phase::Request, request: before.clone(), response: None, cpu_ms };
    let result = run_blocking(&owner, run).await;
    let request = match settle(&zone_id, &steps, result)? {
        Some((after, _)) => {
            apply_headers(headers, &before.headers, &after.headers);
            info.path = after.path.clone();
            info.query = after.query.clone();
            info.headers = header_pairs(headers);
            after
        }
        None => before,
    };
    Ok(Some(Matched { zone: zone_id, owner, steps, request, cpu_ms }))
}

/// The response half: the same snippets on the answer's headers.
pub async fn on_response(m: &Matched, resp: &mut Response<Body>) -> Result<(), EdgeError> {
    let before = ResponseView { status: resp.status().as_u16(), headers: pairs(resp.headers()) };
    let run = Run { zone: m.zone.clone(), steps: m.steps.clone(), phase: Phase::Response, request: m.request.clone(), response: Some(before.clone()), cpu_ms: m.cpu_ms };
    let result = run_blocking(&m.owner, run).await;
    if let Some((_, Some(after))) = settle(&m.zone, &m.steps, result)? {
        apply_headers(resp.headers_mut(), &before.headers, &after.headers);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn snippet(name: &str, script: &str) -> Arc<Snippet> {
        Arc::new(Snippet {
            meta: Meta { id: format!("id-{name}"), zone_id: "zone-1".into(), created_on: String::new(), modified_on: String::new(), sync: Default::default() },
            name: name.into(),
            description: String::new(),
            expression: String::new(),
            enabled: true,
            priority: 0,
            script: script.into(),
            on_error: OnError::Fail,
        })
    }

    fn request() -> RequestView {
        RequestView {
            method: "GET".into(),
            scheme: "https",
            host: "example.com".into(),
            path: "/shop/item".into(),
            query: "id=7".into(),
            headers: vec![
                ("host".into(), "example.com".into()),
                ("accept".into(), "text/html".into()),
                ("x-drop".into(), "1".into()),
                ("content-length".into(), "0".into()),
            ],
            cf: json!({ "clientIp": "192.0.2.10", "country": "NL", "continent": "EU", "asn": 64496 }),
        }
    }

    fn response() -> ResponseView {
        ResponseView {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into()), ("x-powered-by".into(), "test".into()), ("content-length".into(), "5".into())],
        }
    }

    fn on_request_now(steps: Vec<Arc<Snippet>>) -> Result<RequestView, Failed> {
        run_steps(Run { zone: "zone-1".into(), steps, phase: Phase::Request, request: request(), response: None, cpu_ms: SNIPPET_TIME.as_millis() as u64 }).map(|(r, _)| r)
    }

    fn on_response_now(steps: Vec<Arc<Snippet>>) -> Result<ResponseView, Failed> {
        run_steps(Run { zone: "zone-1".into(), steps, phase: Phase::Response, request: request(), response: Some(response()), cpu_ms: SNIPPET_TIME.as_millis() as u64 }).map(|(_, r)| r.unwrap())
    }

    fn header<'a>(list: &'a [(String, String)], name: &str) -> Vec<&'a str> {
        list.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }

    fn failure(result: Result<impl std::fmt::Debug, Failed>) -> String {
        match result {
            Err(Failed::Snippet(_, why)) => why,
            other => panic!("expected a failed snippet, got {other:?}"),
        }
    }

    #[test]
    fn a_snippet_changes_request_headers_and_the_path_and_query() {
        let s = snippet(
            "rewrite",
            r#"export default {
                request(request) {
                    request.headers.set("X-From", "snippet");
                    request.headers.append("x-from", "again");
                    request.headers.delete("x-drop");
                    const u = new URL(request.url);
                    u.pathname = "/v2" + u.pathname;
                    u.searchParams.set("lang", request.cf.country.toLowerCase());
                    request.url = u.toString();
                },
            };"#,
        );
        let after = on_request_now(vec![s]).unwrap();
        assert_eq!((after.path.as_str(), after.query.as_str()), ("/v2/shop/item", "id=7&lang=nl"));
        assert_eq!(header(&after.headers, "x-from"), ["snippet", "again"]);
        assert!(header(&after.headers, "x-drop").is_empty());
        assert_eq!(header(&after.headers, "host"), ["example.com"], "the rest stays");
    }

    #[test]
    fn snippets_run_in_order_and_each_sees_what_the_one_before_left() {
        let first = snippet("first", r#"export default { request(r) { r.headers.set("x-step", "1"); r.url = "/one"; } };"#);
        let second = snippet("second", r#"export default { request(r) { r.headers.set("x-step", r.headers.get("x-step") + "2"); r.url = new URL(r.url).pathname + "/two"; } };"#);
        let after = on_request_now(vec![first, second]).unwrap();
        assert_eq!(header(&after.headers, "x-step"), ["12"]);
        assert_eq!((after.path.as_str(), after.query.as_str()), ("/one/two", ""));
    }

    #[test]
    fn a_snippet_changes_response_headers_and_reads_the_request() {
        let s = snippet(
            "headers",
            r#"export default {
                async response(response, request) {
                    const names = [];
                    response.headers.forEach((value, name) => names.push(name + "=" + value));
                    response.headers.set("x-before", names.join(" "));
                    response.headers.delete("X-Powered-By");
                    response.headers.set("x-path", new URL(request.url).pathname);
                    response.headers.append("set-cookie", "a=1");
                    response.headers.append("set-cookie", "b=2");
                    response.headers.set("x-status", String(response.status) + (response.ok ? " ok" : ""));
                },
            };"#,
        );
        let after = on_response_now(vec![s]).unwrap();
        assert!(header(&after.headers, "x-powered-by").is_empty());
        assert_eq!(header(&after.headers, "x-path"), ["/shop/item"]);
        assert_eq!(header(&after.headers, "set-cookie"), ["a=1", "b=2"]);
        assert_eq!(header(&after.headers, "x-status"), ["200 ok"]);
        assert_eq!(header(&after.headers, "x-before"), ["content-type=text/html x-powered-by=test content-length=5"]);
        assert_eq!(header(&after.headers, "content-length"), ["5"]);
    }

    #[test]
    fn a_phase_without_a_handler_changes_nothing() {
        let only_response = snippet("only_response", r#"export default { response(r) { r.headers.set("x-a", "1"); } };"#);
        assert_eq!(on_request_now(vec![only_response]).unwrap(), request());
        let only_request = snippet("only_request", r#"export default { request(r) { r.headers.set("x-a", "1"); } };"#);
        assert_eq!(on_response_now(vec![only_request]).unwrap(), response());
    }

    #[test]
    fn the_url_stays_on_the_requests_own_scheme_and_host() {
        let set = |url: &str| on_request_now(vec![snippet("url", &format!("export default {{ request(r) {{ r.url = {url:?}; }} }};"))]);
        assert_eq!(set("https://EXAMPLE.com/x?y=1").map(|r| (r.path, r.query)).unwrap(), ("/x".to_string(), "y=1".to_string()));
        assert_eq!(set("https://example.com").map(|r| r.path).unwrap(), "/");
        assert_eq!(set("https://example.com?a").map(|r| (r.path, r.query)).unwrap(), ("/".to_string(), "a".to_string()));
        assert_eq!(set("/only?").map(|r| (r.path, r.query)).unwrap(), ("/only".to_string(), String::new()));
        for bad in [
            "https://example.net/x",
            "http://example.com/x",
            "https://example.com.example.net/x",
            "https://example.com:8443/x",
            "https://user@example.com/x",
            "relative/path",
            "//example.net/x",
            "/a#frag",
            "/with space",
            "/caf\u{e9}",
            "",
        ] {
            let why = failure(set(bad));
            assert!(why.contains("URL") || why.contains("path"), "{bad}: {why}");
        }
        let long = format!("/{}", "a".repeat(MAX_URL));
        assert!(failure(set(&long)).contains("longer"));
    }

    #[test]
    fn protected_headers_and_bad_names_or_values_are_refused() {
        for (code, needle) in [
            (r#"r.headers.set("Host", "example.net")"#, "host"),
            (r#"r.headers.delete("content-length")"#, "content-length"),
            (r#"r.headers.append("transfer-encoding", "chunked")"#, "transfer-encoding"),
            (r#"r.headers.set("connection", "close")"#, "connection"),
            (r#"r.headers.set("upgrade", "websocket")"#, "upgrade"),
            (r#"r.headers.set("bad name", "x")"#, "invalid header name"),
            (r#"r.headers.set("x-a", "line\r\nbreak")"#, "invalid header value"),
            (r#"r.headers.set("x-a", "caf\x7f")"#, "invalid header value"),
            (r#"r.headers.set("x-a", "😀".slice(0, 1))"#, "invalid header value"),
        ] {
            let why = failure(on_request_now(vec![snippet("p", &format!("export default {{ request(r) {{ {code}; }} }};"))]));
            assert!(why.contains(needle), "{code}: {why}");
        }
        let why = failure(on_response_now(vec![snippet("p", r#"export default { response(r) { r.headers.set("content-length", "99"); } };"#)]));
        assert!(why.contains("content-length"), "{why}");
    }

    #[test]
    fn the_host_checks_what_comes_back_even_when_the_snippet_goes_around_the_prelude() {
        // a snippet can do what it likes in its own context; the JSON it leaves is checked again
        let forged = |out: &str| format!("function big() {{ let s = 'v'; for (let i = 0; i < 17; i++) s += s; return s; }}\nexport default {{ request(r) {{ }} }}; globalThis.__snippetRun = function () {{ globalThis.__out = JSON.stringify({out}); }};");
        for (out, needle) in [
            (r#"{ url: "https://example.com/", headers: [["host", "example.net"], ["content-length", "0"]] }"#, "host"),
            (r#"{ url: "https://example.net/", headers: [["host", "example.com"], ["content-length", "0"]] }"#, "URL"),
            (r#"{ url: "/", headers: [["bad name", "x"]] }"#, "invalid header name"),
            (r#"{ url: "/", headers: [["x-a", "a\nb"]] }"#, "invalid value"),
            (r#"{ url: "/", headers: [["x-a"]] }"#, "pair"),
            (r#"{ url: "/" }"#, "no headers"),
            (r#"{ headers: [] }"#, "host"),
        ] {
            let why = failure(on_request_now(vec![snippet("forged", &forged(out))]));
            assert!(why.contains(needle), "{out}: {why}");
        }
        let many = "{ url: \"/\", headers: [[\"host\", \"example.com\"], [\"content-length\", \"0\"]].concat(Array.from({ length: 300 }, (_, i) => [\"x-\" + i, \"v\"])) }";
        assert!(failure(on_request_now(vec![snippet("many", &forged(many))])).contains("at most 200 headers"));
        let big = "{ url: \"/\", headers: [[\"host\", \"example.com\"], [\"content-length\", \"0\"], [\"x-big\", big()]] }";
        assert!(failure(on_request_now(vec![snippet("big", &forged(big))])).contains("bytes of headers"));
    }

    #[test]
    fn calls_outside_the_bounds_throw() {
        for (code, needle) in [
            ("fetch(r.url)", "subrequests"),
            ("r.body = 'x'", "bodies"),
            ("const b = r.body", "bodies"),
            ("r.text()", "bodies"),
            ("r.method = 'POST'", "method"),
            ("r.headers = {}", "headers"),
            ("setTimeout(() => {}, 1)", "setTimeout"),
            ("new Response('blocked', { status: 403 })", "Response"),
            ("caches.default", "caches"),
            ("env.KV.get('k')", "env"),
            ("__kvGet(JSON.stringify({ ns_id: 'x', key: 'k' }))", "__kvGet"),
            ("__fetch('{}')", "__fetch"),
            ("__d1Query('{}')", "__d1Query"),
        ] {
            let why = failure(on_request_now(vec![snippet("oob", &format!("export default {{ request(r) {{ {code}; }} }};"))]));
            assert!(why.contains(needle), "{code}: {why}");
        }
        for (code, needle) in [("r.status = 500", "status"), ("r.body = 'x'", "bodies"), ("r.json()", "bodies")] {
            let why = failure(on_response_now(vec![snippet("oob", &format!("export default {{ response(r) {{ {code}; }} }};"))]));
            assert!(why.contains(needle), "{code}: {why}");
        }
        // the request is read-only in the response half
        let why = failure(on_response_now(vec![snippet("ro", r#"export default { response(res, req) { req.headers.set("x-a", "1"); } };"#)]));
        assert!(why.contains("only be changed in request()"), "{why}");
        let why = failure(on_response_now(vec![snippet("ro", r#"export default { response(res, req) { req.url = "/x"; } };"#)]));
        assert!(why.contains("only be changed in request()"), "{why}");
    }

    #[test]
    fn a_handler_that_waits_or_rejects_fails() {
        let why = failure(on_request_now(vec![snippet("wait", "export default { async request(r) { await null; r.headers.set('x-late', '1'); } };")]));
        assert!(why.contains("nothing to await"), "{why}");
        let why = failure(on_request_now(vec![snippet("reject", "export default { async request(r) { throw new Error('nope'); } };")]));
        assert!(why.contains("nope"), "{why}");
        let why = failure(on_request_now(vec![snippet("thenable", "export default { request(r) { return { then() {} }; } };")]));
        assert!(why.contains("not a promise"), "{why}");
        let why = failure(on_request_now(vec![snippet("throws", "export default { request(r) { r.headers.set('x-a', '1'); throw new Error('half-way'); } };")]));
        assert!(why.contains("half-way"), "{why}");
        for bad in ["const x = 1;", "export default 42;", "export default { request: 'no' };"] {
            assert!(matches!(on_request_now(vec![snippet("shape", bad)]), Err(Failed::Snippet(..))), "{bad}");
        }
    }

    #[test]
    fn a_failing_snippet_that_may_continue_is_left_out_whole() {
        let mut lenient = (*snippet("lenient", "export default { request(r) { r.headers.set('x-a', '1'); r.url = '/changed'; throw new Error('boom'); } };")).clone();
        lenient.on_error = OnError::Continue;
        let after = snippet("after", "export default { request(r) { r.headers.set('x-b', '2'); } };");
        let out = on_request_now(vec![Arc::new(lenient), after]).unwrap();
        assert!(header(&out.headers, "x-a").is_empty(), "none of its changes count");
        assert_eq!(out.path, "/shop/item");
        assert_eq!(header(&out.headers, "x-b"), ["2"], "the next one still runs");
    }

    #[test]
    fn runaway_snippets_are_stopped_by_the_loop_limit_and_their_cpu_time() {
        // one loop: the loop limit
        let why = failure(on_request_now(vec![snippet("spin", "export default { request(r) { while (true) {} } };")]));
        assert!(why.to_ascii_lowercase().contains("loop"), "{why}");
        // loops of calls of loops, each under the limit: the clock
        let nested = "function inner() { for (let i = 0; i < 9000; i++) {} }
            function outer() { for (let i = 0; i < 9000; i++) inner(); }
            export default { request(r) { for (let i = 0; i < 9000; i++) outer(); } };";
        let started = std::time::Instant::now();
        let why = failure(on_request_now(vec![snippet("nested", nested)]));
        assert_eq!(why, cpu::EXCEEDED);
        assert!(started.elapsed() < SNIPPET_TIME * 10, "stopped soon after its time: {:?}", started.elapsed());
        // the top level of the script counts too
        let why = failure(on_request_now(vec![snippet("top", &format!("{nested}\nfor (let i = 0; i < 9000; i++) outer();"))]));
        assert_eq!(why, cpu::EXCEEDED);
        // a recursive function that is never too deep but never ends either
        let why = failure(on_request_now(vec![snippet("fib", "function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }\nexport default { request(r) { fib(60); } };")]));
        assert_eq!(why, cpu::EXCEEDED);
        // callbacks that a built-in calls never hand control back: the instruction budget ends them
        let maps = "const a = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
            export default { request(r) { a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => a.map(() => 0)))))))); } };";
        let started = std::time::Instant::now();
        // (with a small CPU time: its instructions are slow to spend in a debug build)
        let small = Run { zone: "zone-1".into(), steps: vec![snippet("maps", maps)], phase: Phase::Request, request: request(), response: None, cpu_ms: 20 };
        let why = failure(run_steps(small).map(|(r, _)| r));
        assert_eq!(why, cpu::EXCEEDED);
        assert!(started.elapsed() < Duration::from_secs(10), "the thread came back: {:?}", started.elapsed());
        // deep recursion: the depth limit
        let why = failure(on_request_now(vec![snippet("deep", "function f(n) { return f(n + 1); }\nexport default { request(r) { f(0); } };")]));
        assert!(why.contains("Maximum call stack size exceeded"), "{why}");
        // text made in one call is no longer than what a snippet may leave behind, or than any text may be
        let why = failure(on_request_now(vec![snippet("repeat", "export default { request(r) { r.headers.set('x-a', 'v'.repeat(70000)); } };")]));
        assert!(why.contains("header"), "{why}");
        let why = failure(on_request_now(vec![snippet("repeat", "export default { request(r) { 'v'.repeat(2 ** 30); } };")]));
        assert!(why.contains("Invalid string length"), "{why}");
    }

    #[test]
    fn console_lines_are_kept_short_and_few_and_do_not_break_the_snippet() {
        let s = snippet("logs", "const long = 'x'.repeat(2000);\nexport default { request(r) { for (let i = 0; i < 50; i++) console.log('line', i, { a: 1 }, long); r.headers.set('x-ok', '1'); } };");
        let out = run_one(&s.script, Phase::Request, &json!({ "phase": "request", "protect": PROTECTED_HEADERS, "request": request().json() }), SNIPPET_TIME.as_millis() as u64).unwrap().unwrap();
        let logs = out["logs"].as_array().unwrap();
        assert_eq!(logs.len(), 20);
        assert!(logs.iter().all(|l| l.as_str().unwrap().len() <= 512 + "log: ".len()));
        assert!(logs[0].as_str().unwrap().starts_with("log: line 0 {\"a\":1} xxx"));
    }

    #[test]
    fn one_invocation_leaves_nothing_for_the_next() {
        let s = snippet("state", "globalThis.count = (globalThis.count || 0) + 1; Object.prototype.leak = 'yes';\nexport default { request(r) { r.headers.set('x-count', String(count) + ({}).leak); } };");
        for _ in 0..2 {
            let out = on_request_now(vec![s.clone()]).unwrap();
            assert_eq!(header(&out.headers, "x-count"), ["1yes"]);
        }
        let other = snippet("other", "export default { request(r) { r.headers.set('x-leak', String(({}).leak) + typeof count); } };");
        assert_eq!(header(&on_request_now(vec![s, other]).unwrap().headers, "x-leak"), ["undefinedundefined"]);
    }

    #[test]
    fn headers_are_applied_by_name_and_untouched_names_keep_their_bytes() {
        let mut map = HeaderMap::new();
        map.insert("x-raw", HeaderValue::from_bytes(b"caf\xe9").unwrap());
        map.append("x-multi", HeaderValue::from_static("a"));
        map.append("x-multi", HeaderValue::from_static("b"));
        map.insert("x-gone", HeaderValue::from_static("1"));
        let before = pairs(&map);
        let mut after: Vec<(String, String)> = before.iter().filter(|(n, _)| n != "x-gone" && n != "x-multi").cloned().collect();
        after.push(("x-multi".into(), "c".into()));
        after.push(("x-new".into(), "1".into()));
        apply_headers(&mut map, &before, &after);
        assert_eq!(map.get("x-raw").unwrap().as_bytes(), b"caf\xe9");
        assert_eq!(map.get_all("x-multi").iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>(), ["c"]);
        assert!(map.get("x-gone").is_none());
        assert_eq!(map.get("x-new").unwrap(), "1");
    }

    #[test]
    fn validation_takes_good_snippets_and_refuses_bad_ones() {
        let store = crate::store::testutil::temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        let good = json!({ "name": "add_header", "expression": "http.request.uri.path eq \"/\"", "script": "export default { request(r) { r.headers.set('x-a', '1'); } };" });
        let saved = store.save_item::<Snippet>(&zone, None, good.clone(), true).unwrap();
        assert_eq!((saved.enabled, saved.on_error, saved.priority), (true, OnError::Fail, 0));
        assert!(matches!(store.save_item::<Snippet>(&zone, None, good.clone(), true), Err(StoreError::Conflict(_))), "names are unique in a zone");
        let with = |k: &str, v: Value| {
            let mut s = good.clone();
            s["name"] = json!("other");
            s[k] = v;
            store.save_item::<Snippet>(&zone, None, s, true)
        };
        for (k, v) in [
            ("name", json!("")),
            ("name", json!("Has-Upper")),
            ("name", json!("dash-ed")),
            ("name", json!("a".repeat(MAX_NAME + 1))),
            ("expression", json!("http.nope eq 1")),
            ("expression", json!("ip.src in $no_such_list")),
            ("script", json!("")),
            ("script", json!("   ")),
            ("script", json!("export default {")),
            ("script", json!(format!("export default {{}}; // {}", "x".repeat(MAX_SOURCE)))),
            ("on_error", json!("ignore")),
        ] {
            assert!(with(k, v.clone()).is_err(), "{k} = {v}");
        }
        assert!(with("on_error", json!("continue")).is_ok());
        let cert = store.create_zone("example.net").unwrap();
        let mut d = Data::default();
        let mut z = cert.clone();
        z.kind = "cert".into();
        d.zones.push(z.clone());
        let mut s: Snippet = serde_json::from_value(json!({ "id": "x", "zone_id": z.id, "created_on": "", "modified_on": "", "name": "a", "script": "1" })).unwrap();
        assert!(s.validate(&z, &d).is_err(), "certificate-only zones run nothing");
    }

    #[test]
    fn a_zone_holds_a_limited_number_of_snippets() {
        let store = crate::store::testutil::temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        let one = |i: usize| json!({ "name": format!("s{i}"), "script": "export default {};" });
        for i in 0..MAX_PER_ZONE {
            store.save_item::<Snippet>(&zone, None, one(i), true).unwrap();
        }
        assert!(store.save_item::<Snippet>(&zone, None, one(MAX_PER_ZONE), true).is_err());
        // changing one that is there is still fine
        let first = store.items::<Snippet>(&zone).unwrap()[0].meta.id.clone();
        assert!(store.save_item::<Snippet>(&zone, Some(&first), json!({ "description": "changed" }), false).is_ok());
    }

    #[test]
    fn an_owner_has_a_limited_number_of_slots() {
        let held: Vec<_> = (0..OWNER_SLOTS).map(|_| OwnerSlot::take("owner-test-slots").unwrap()).collect();
        assert!(OwnerSlot::take("owner-test-slots").is_none());
        assert!(OwnerSlot::take("owner-test-other").is_some(), "another owner has their own");
        drop(held);
        assert!(OwnerSlot::take("owner-test-slots").is_some());
        assert!(!OWNER_RUNS.lock().unwrap().contains_key("owner-test-slots"), "an owner with nothing running is forgotten");
    }

    #[test]
    fn a_failed_run_fails_the_request_only_when_a_snippet_says_so() {
        let strict = snippet("strict", "export default {};");
        let mut lenient = (*strict).clone();
        lenient.on_error = OnError::Continue;
        let lenient = vec![Arc::new(lenient)];
        assert!(matches!(settle("z", &lenient, Err(Failed::Busy)), Ok(None)));
        assert!(matches!(settle("z", &lenient, Err(Failed::TimedOut)), Ok(None)));
        assert_eq!(settle("z", std::slice::from_ref(&strict), Err(Failed::Busy)).err().map(|e| e.status), Some(503));
        assert_eq!(settle("z", std::slice::from_ref(&strict), Err(Failed::TimedOut)).err().map(|e| e.status), Some(500));
        assert_eq!(settle("z", &lenient, Err(Failed::Snippet("strict".into(), "boom".into()))).err().map(|e| e.status), Some(500));
    }
}
