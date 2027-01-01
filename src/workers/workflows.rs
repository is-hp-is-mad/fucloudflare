//! Workflows: durable multi-step tasks on the Workers runtime, in the shape
//! of Cloudflare Workflows.
//!
//! A Worker script exports a class extending `WorkflowEntrypoint` (from
//! `cloudflare:workers`) with `async run(event, step)`. A workflow
//! (`PUT /workflows/{name}`, `{"script_name", "class_name"}`) names the script
//! and the class; its instances are made through the API or through a
//! binding (`env.MY_WORKFLOW.create({id, params})`, set as the script's
//! `workflow_bindings`). Inside `run`:
//!
//! - `step.do(name, [config], callback)` runs `callback` once and stores its
//!   JSON result; `config` is `{retries: {limit, delay, backoff}, timeout}`
//!   (defaults: 5 retries, 10 seconds, exponential, 10 minutes), and a
//!   `NonRetryableError` (from `cloudflare:workflows`) is never retried. Once
//!   the retries are spent, the step's error is stored and thrown into `run`,
//!   which may catch it.
//! - `step.sleep(name, duration)` and `step.sleepUntil(name, date)` store a
//!   wake time and stop the instance until then. A duration is milliseconds
//!   or a string such as `"10 seconds"` or `"2 days"`.
//!
//! # Replay, and what it asks of a script
//!
//! Boa cannot keep a JavaScript stack across executions (let alone across a
//! restart of the node), so an instance runs by replay: every execution
//! calls `run` from the top in a fresh context; `step.do` hands back the
//! stored result of a step already done (or rejects with its final error), a
//! sleep that is over resolves at once, and the first step that is not done
//! is the one thing the execution does. Its outcome (the step's result or
//! error, a sleep's wake time, or the end of `run`) is all an execution gives
//! back ([`Outcome`]); it is stored here, and the next execution starts at
//! once, or when the wake time or the retry delay comes.
//!
//! So **the code outside `step.do` runs again on every replay**, as on
//! Cloudflare: it has to be deterministic (the same steps under the same
//! names in the same order) and free of side effects. `Date.now()`,
//! `Math.random()`, `fetch` and writes to bindings belong inside a step,
//! whose result is then the value every later replay sees. A callback runs
//! at least once: when an execution fails or the node stops between the
//! callback and the stored result, it runs again, so callbacks should be
//! idempotent. Steps are told apart by name: a second step of the same name
//! gets the first one's result.
//!
//! # Which node runs an instance
//!
//! Every peer runs the scheduler ([`spawn`]), but only the node cron also
//! picks (the lowest name among the online peers,
//! `sync::acme_lease::preferred_leader`) starts executions, and an instance
//! carries a lease (`lease_node`, `lease_until_ms`) that the node running it
//! writes into the store before it starts and renews with every result. A
//! node never starts an instance another node holds an unexpired lease on, so
//! a change of leader waits for the old leader's executions to end (or their
//! lease to run out), and a result whose lease was lost meanwhile (the
//! instance was terminated, restarted or taken over) is thrown away. Two
//! nodes that cannot see each other may both believe they lead; then a step
//! may run on both, which the at-least-once rule above already allows for.
//! Instances live in the replicated configuration: a pause or terminate
//! written on one node while the running node writes a step result on
//! another can lose to it in the merge (the newest write of an instance
//! wins); the API answer shows what was written, so look again and repeat.
//!
//! # Limits
//!
//! Instances are kept in the configuration every node holds and every write
//! saves, so they are small and few: at most [`MAX_WORKFLOWS`] workflows an account,
//! [`MAX_INSTANCES_PER_WORKFLOW`] instances per workflow and
//! [`MAX_INSTANCES`] of all an account's (finished ones are dropped, oldest first, to make
//! room, and [`RETENTION_MS`] after they end anyway), [`MAX_STEPS`] steps an
//! instance, [`MAX_RESULT`] bytes for the params, each step's result and
//! `run`'s output, [`MAX_INSTANCE`] bytes for an instance's whole stored
//! state, up to [`MAX_RETRIES`] retries with delays of at most
//! [`MAX_DELAY_MS`], and sleeps of at most [`MAX_SLEEP_MS`]. An execution is
//! a Worker invocation with the usual limits (30 seconds, loop and recursion
//! limits, 50 subrequests); a step's own `timeout` is checked when its
//! callback settles, as Boa cannot stop a callback in the middle. At most
//! [`MAX_CONCURRENT`] instances run at once on a node, besides the Worker
//! slots they share with requests. An execution that fails as a whole (it
//! timed out, the script is gone, `run` waited on something that is not a
//! step) is tried again [`MAX_FAILURES`] times before the instance errors.
//! Not here: `step.waitForEvent` / `sendEvent`, versions, and an attempt by
//! attempt history (a step keeps its attempt count and last error).

use crate::edge::Edge;
use crate::items::WorkerScript;
use crate::store::{Data, Store, StoreError};
use crate::tenancy::Reach;
use crate::sync::clock::{unix_ms, HlcClock, SyncMeta};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// Workflows an account may have.
pub const MAX_WORKFLOWS: usize = 50;
/// Instances kept for one workflow, finished ones included.
pub const MAX_INSTANCES_PER_WORKFLOW: usize = 100;
/// Instances kept for all workflows of an account together.
pub const MAX_INSTANCES: usize = 200;
/// Instances made by one call (`createBatch`).
pub const MAX_BATCH: usize = 100;
/// Steps (`step.do` and sleeps) of one instance.
pub const MAX_STEPS: usize = 256;
/// Bytes of JSON for an instance's params, a step's result or `run`'s output.
pub const MAX_RESULT: usize = 32 << 10;
/// Bytes of an instance's whole stored state (params, steps, output).
pub const MAX_INSTANCE: usize = 128 << 10;
/// Characters of a step name.
pub const MAX_STEP_NAME: usize = 256;
/// Characters of a stored error message.
const MAX_ERROR: usize = 1024;
/// The largest `retries.limit`.
pub const MAX_RETRIES: u64 = 50;
/// The longest wait before a retry, configured or worked out by the backoff.
pub const MAX_DELAY_MS: u64 = 7 * DAY;
/// The longest sleep, and the longest step timeout.
pub const MAX_SLEEP_MS: u64 = 365 * DAY;
/// How long a finished instance is kept.
pub const RETENTION_MS: u64 = 7 * DAY;
/// How long a node's claim on an instance holds without being renewed; well
/// over an execution's wall-clock limit (30 seconds) and the writes around it.
pub const LEASE_MS: u64 = 120 * SECOND;
/// Executions in a row that may fail as a whole before the instance errors.
pub const MAX_FAILURES: u32 = 3;
/// The wait after the first failed execution; it doubles after each.
const FAILURE_DELAY_MS: u64 = 10 * SECOND;
/// Instances one node runs at a time.
pub const MAX_CONCURRENT: usize = 4;
/// Executions one claim runs back to back before the node lets go, so that
/// a long workflow does not hold a slot from the others.
const MAX_EXECUTIONS_PER_CLAIM: u32 = 64;
/// Workflow bindings of one script.
pub const MAX_BINDINGS: usize = 16;
/// How often the scheduler looks for instances that are due.
const TICK: Duration = Duration::from_secs(1);

/// A workflow: which class of which Worker script runs its instances.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workflow {
    pub name: String,
    pub script_name: String,
    pub class_name: String,
    /// Whose workflow it is (crate::tenancy::Reach), as for scripts: `None`,
    /// the administrators'. Left out while `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// Where an instance stands, with Cloudflare's names. `waiting` is both a
/// sleep and the delay before a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Running,
    Waiting,
    Paused,
    Complete,
    Errored,
    Terminated,
}

impl Status {
    const ALL: [Status; 7] = [Status::Queued, Status::Running, Status::Waiting, Status::Paused, Status::Complete, Status::Errored, Status::Terminated];

    pub fn name(self) -> &'static str {
        match self {
            Status::Queued => "queued",
            Status::Running => "running",
            Status::Waiting => "waiting",
            Status::Paused => "paused",
            Status::Complete => "complete",
            Status::Errored => "errored",
            Status::Terminated => "terminated",
        }
    }

    fn parse(s: &str) -> Option<Status> {
        Status::ALL.into_iter().find(|st| st.name() == s)
    }

    /// Finished for good: nothing runs again unless the instance is restarted.
    pub fn finished(self) -> bool {
        matches!(self, Status::Complete | Status::Errored | Status::Terminated)
    }
}

/// What kind of step a stored step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepKind {
    Do,
    Sleep,
}

/// Where a stored step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    /// Done: a `step.do` with its result, or a sleep that is over.
    Complete,
    /// A `step.do` whose retries are spent (or that may not be retried).
    Failed,
    /// A `step.do` that failed and waits for its next attempt.
    Retrying,
    /// A sleep until `wake_ms`.
    Sleeping,
}

/// An error as it is stored and shown: the JavaScript error's name and message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ErrorInfo {
    pub name: String,
    pub message: String,
}

impl ErrorInfo {
    fn new(name: &str, message: impl Into<String>) -> Self {
        ErrorInfo { name: name.to_string(), message: message.into() }.bounded()
    }

    /// The error with its name and message cut to [`MAX_ERROR`] characters.
    fn bounded(self) -> Self {
        let cut = |s: String| if s.chars().count() > MAX_ERROR { s.chars().take(MAX_ERROR).collect() } else { s };
        ErrorInfo { name: cut(self.name), message: cut(self.message) }
    }
}

/// One step of an instance, as stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: StepKind,
    pub state: StepState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
    /// Attempts made so far (a `step.do`).
    #[serde(default)]
    pub attempts: u32,
    /// When a sleep ends, or when a retry is due.
    #[serde(default)]
    pub wake_ms: u64,
    #[serde(default)]
    pub started_ms: u64,
    #[serde(default)]
    pub ended_ms: u64,
}

/// One run of a workflow, with everything replay needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Instance {
    pub workflow: String,
    pub id: String,
    pub status: Status,
    #[serde(default)]
    pub params: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Step>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
    /// What made it: `api` or `binding`.
    #[serde(default)]
    pub source: String,
    /// Executions that failed as a whole, in a row.
    #[serde(default)]
    pub failures: u32,
    /// Executions run so far.
    #[serde(default)]
    pub executions: u64,
    /// Not to be run before this (a sleep, a retry delay); 0 is now.
    #[serde(default)]
    pub wake_ms: u64,
    /// The node running it (its store's sync node id), if any, and until when.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lease_node: String,
    #[serde(default)]
    pub lease_until_ms: u64,
    pub created_ms: u64,
    #[serde(default)]
    pub started_ms: u64,
    #[serde(default)]
    pub ended_ms: u64,
    #[serde(default)]
    pub modified_ms: u64,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Instance {
    /// How the store tells instances apart: an id is unique within its
    /// workflow, and neither holds a `/`.
    pub fn key(&self) -> String {
        key_of(&self.workflow, &self.id)
    }

    /// Due to run now (whoever runs it).
    pub fn runnable(&self, now: u64) -> bool {
        matches!(self.status, Status::Queued | Status::Running | Status::Waiting) && self.wake_ms <= now
    }

    /// May `node` claim it: nobody holds it, `node` does, or the lease ran out.
    fn free_for(&self, node: &str, now: u64) -> bool {
        self.lease_node.is_empty() || self.lease_node == node || self.lease_until_ms <= now
    }

    fn step(&self, name: &str) -> Option<usize> {
        self.steps.iter().position(|s| s.name == name)
    }
}

fn key_of(workflow: &str, id: &str) -> String {
    format!("{workflow}/{id}")
}

/// Why an execution gave no outcome.
#[derive(Debug)]
pub enum ExecError {
    /// No worker slot came free: nothing ran, nothing is counted.
    Busy,
    /// The execution failed as a whole (see [`MAX_FAILURES`]).
    Failed(String),
}

/// What one execution did, as the prelude's `__runWorkflow` reports it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Outcome {
    /// A `step.do` callback settled (`ok`: it returned `result`).
    Step {
        name: String,
        ok: bool,
        #[serde(default)]
        result: Value,
        #[serde(default)]
        error: Option<ErrorInfo>,
        #[serde(default, rename = "nonRetryable")]
        non_retryable: bool,
        #[serde(default)]
        config: Value,
        /// How long the callback took.
        #[serde(default)]
        ms: f64,
    },
    /// A sleep was reached: for `duration`, or until `until` (ms).
    Sleep {
        name: String,
        #[serde(default)]
        duration: Value,
        #[serde(default)]
        until: Option<f64>,
    },
    /// `run` returned.
    Complete {
        #[serde(default)]
        output: Value,
    },
    /// `run` threw.
    Error { error: ErrorInfo },
}

// ------------------------------------------------------------ checks ----

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_instance_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=100).contains(&b.len())
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// A JavaScript identifier made of ASCII (a class or binding name).
fn valid_ident(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_' || b[0] == b'$')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
}

fn valid_step_name(name: &str) -> bool {
    !name.is_empty() && name.chars().count() <= MAX_STEP_NAME
}

fn json_len(v: &Value) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

/// A duration as Cloudflare writes one: a number of milliseconds, or a
/// string of a number and a unit (`"10 seconds"`, `"1 hour"`, `"2 days"`).
pub fn duration_ms(v: &Value) -> Result<u64, String> {
    const HOW: &str = "a duration is a number of milliseconds or a string such as \"30 seconds\" or \"2 days\"";
    let (n, unit) = match v {
        Value::Number(n) => (n.as_f64().unwrap_or(-1.0), 1),
        Value::String(s) => {
            let words: Vec<&str> = s.split_whitespace().collect();
            let [n, unit] = words.as_slice() else { return Err(format!("'{s}': {HOW}")) };
            let unit = match unit.to_ascii_lowercase().as_str() {
                "ms" | "millisecond" | "milliseconds" => 1,
                "second" | "seconds" => SECOND,
                "minute" | "minutes" => MINUTE,
                "hour" | "hours" => HOUR,
                "day" | "days" => DAY,
                "week" | "weeks" => 7 * DAY,
                "month" | "months" => 30 * DAY,
                "year" | "years" => 365 * DAY,
                _ => return Err(format!("'{s}': {HOW}")),
            };
            (n.parse::<f64>().map_err(|_| format!("'{s}': {HOW}"))?, unit)
        }
        _ => return Err(HOW.into()),
    };
    if !n.is_finite() || n < 0.0 {
        return Err(format!("{HOW}, not negative"));
    }
    // `as` saturates: a huge duration becomes u64::MAX and fails the caller's bound
    Ok((n * unit as f64).round() as u64)
}

/// How the delay before a retry grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backoff {
    Constant,
    Linear,
    Exponential,
}

/// A `step.do` config, with Cloudflare's defaults filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepConfig {
    /// Retries after the first attempt.
    pub limit: u32,
    pub delay_ms: u64,
    pub backoff: Backoff,
    pub timeout_ms: u64,
}

impl Default for StepConfig {
    fn default() -> Self {
        StepConfig { limit: 5, delay_ms: 10 * SECOND, backoff: Backoff::Exponential, timeout_ms: 10 * MINUTE }
    }
}

impl StepConfig {
    pub fn parse(v: &Value) -> Result<Self, String> {
        let mut c = StepConfig::default();
        let o = match v {
            Value::Null => return Ok(c),
            Value::Object(o) => o,
            _ => return Err("a step's config must be an object".into()),
        };
        match o.get("retries") {
            None | Some(Value::Null) => {}
            Some(Value::Object(r)) => {
                if let Some(l) = r.get("limit") {
                    let l = l.as_u64().filter(|l| *l <= MAX_RETRIES).ok_or(format!("retries.limit must be a whole number from 0 to {MAX_RETRIES}"))?;
                    c.limit = l as u32;
                }
                if let Some(d) = r.get("delay") {
                    let d = duration_ms(d).map_err(|e| format!("retries.delay: {e}"))?;
                    if d > MAX_DELAY_MS {
                        return Err(format!("retries.delay may be at most {} days", MAX_DELAY_MS / DAY));
                    }
                    c.delay_ms = d;
                }
                if let Some(b) = r.get("backoff") {
                    c.backoff = match b.as_str() {
                        Some("constant") => Backoff::Constant,
                        Some("linear") => Backoff::Linear,
                        Some("exponential") => Backoff::Exponential,
                        _ => return Err("retries.backoff must be constant, linear or exponential".into()),
                    };
                }
            }
            Some(_) => return Err("retries must be an object".into()),
        }
        match o.get("timeout") {
            None | Some(Value::Null) => {}
            Some(t) => {
                let t = duration_ms(t).map_err(|e| format!("timeout: {e}"))?;
                if t == 0 || t > MAX_SLEEP_MS {
                    return Err(format!("timeout must be more than 0 and at most {} days", MAX_SLEEP_MS / DAY));
                }
                c.timeout_ms = t;
            }
        }
        Ok(c)
    }

    /// The wait before retry `n` (1 is the retry after the first failure).
    pub fn delay_for(&self, n: u32) -> u64 {
        let n = u64::from(n.max(1));
        let d = match self.backoff {
            Backoff::Constant => self.delay_ms,
            Backoff::Linear => self.delay_ms.saturating_mul(n),
            Backoff::Exponential => self.delay_ms.saturating_mul(1u64.checked_shl((n - 1).min(63) as u32).unwrap_or(u64::MAX)),
        };
        d.min(MAX_DELAY_MS)
    }
}

// ------------------------------------------------- the store, by hand ----

/// A fresh replication stamp, as the store's own writes take one.
fn stamp(d: &mut Data, clock: &HlcClock, node: &str, deleted: bool) -> SyncMeta {
    d.local_rev = d.local_rev.saturating_add(1);
    clock.stamp(node, deleted, d.local_rev)
}

fn find<'a>(d: &'a Data, key: &str) -> Option<&'a Instance> {
    d.workflow_instances.iter().find(|i| i.key() == key)
}

fn save(d: &mut Data, clock: &HlcClock, node: &str, mut inst: Instance) -> Instance {
    inst.sync = stamp(d, clock, node, false);
    let key = inst.key();
    d.tombstones.workflow_instances.remove(&key);
    match d.workflow_instances.iter().position(|i| i.key() == key) {
        Some(p) => d.workflow_instances[p] = inst.clone(),
        None => d.workflow_instances.push(inst.clone()),
    }
    inst
}

fn remove(d: &mut Data, clock: &HlcClock, node: &str, key: &str) {
    let before = d.workflow_instances.len();
    d.workflow_instances.retain(|i| i.key() != key);
    if d.workflow_instances.len() != before {
        let tomb = stamp(d, clock, node, true);
        d.tombstones.workflow_instances.insert(key.to_string(), tomb);
    }
}

/// Create or change a workflow (`PUT /workflows/{name}`) as `actor`: `None`
/// for an administrator, `Some(user id)` for a user, who changes only their
/// own, names only their own script and stays within the account's quota
/// (crate::workers::quota).
pub fn put_workflow(d: &mut Data, clock: &HlcClock, node: &str, actor: Option<&str>, name: &str, body: &Value) -> Result<Workflow, StoreError> {
    if !valid_name(name) {
        return invalid("workflow names are 1 to 64 characters of a-z, 0-9, '-' and '_'");
    }
    let Some(o) = body.as_object() else { return invalid("the body must be an object with script_name and class_name") };
    let text = |k: &str| o.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let script = text("script_name").ok_or(StoreError::Invalid("script_name is missing".into()))?.to_string();
    let class = text("class_name").ok_or(StoreError::Invalid("class_name is missing".into()))?.to_string();
    if !valid_ident(&class) {
        return invalid("class_name must be the name of the exported class (a JavaScript identifier)");
    }
    let existing = d.workflows.iter().find(|w| w.name == name);
    if actor.is_some() && existing.is_some_and(|w| w.owner.as_deref() != actor) {
        return Err(StoreError::Conflict(format!("the workflow name '{name}' is taken: choose another")));
    }
    // the workflow's own account: who runs the script's code through it
    let owner = existing.map_or(actor, |w| w.owner.as_deref()).map(str::to_string);
    if !d.workers.iter().any(|w| w.name == script && crate::tenancy::may_reference(owner.as_deref(), w.owner.as_deref())) {
        return invalid(format!("there is no Worker script named '{script}'"));
    }
    if let (None, Some(me)) = (existing, actor) {
        let l = crate::workers::quota::current(d);
        crate::workers::quota::Quota::Workflows.check(d.workflows.iter().filter(|w| w.owner.as_deref() == Some(me)).count() as u64 + 1, l.workflows)?;
    }
    // a name that a Worker of somebody else is bound to already would bring that Worker's params here
    if let (None, Some(_)) = (existing, actor) {
        if d.workers.iter().any(|w| w.owner.as_deref() != actor && w.workflow_bindings.values().any(|n| n == name)) {
            return Err(StoreError::Conflict(format!("the workflow name '{name}' is taken: choose another")));
        }
    }
    if existing.is_none() && d.workflows.iter().filter(|w| w.owner == owner).count() >= MAX_WORKFLOWS {
        return Err(StoreError::Conflict(format!("at most {MAX_WORKFLOWS} workflows")));
    }
    let ts = crate::store::now();
    let sync = stamp(d, clock, node, false);
    d.tombstones.workflows.remove(name);
    if let Some(w) = d.workflows.iter_mut().find(|w| w.name == name) {
        (w.script_name, w.class_name, w.modified_on, w.sync) = (script, class, ts, sync);
        return Ok(w.clone());
    }
    let w = Workflow { name: name.to_string(), script_name: script, class_name: class, owner, created_on: ts.clone(), modified_on: ts, sync };
    d.workflows.push(w.clone());
    Ok(w)
}

/// Delete a workflow and all its instances, as `actor` (a user deletes
/// only their own); how many instances went.
pub fn delete_workflow(d: &mut Data, clock: &HlcClock, node: &str, actor: Option<&str>, name: &str) -> Result<usize, StoreError> {
    if actor.is_some() && d.workflows.iter().any(|w| w.name == name && w.owner.as_deref() != actor) {
        return Err(StoreError::NotFound);
    }
    let before = d.workflows.len();
    d.workflows.retain(|w| w.name != name);
    if d.workflows.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp(d, clock, node, true);
    d.tombstones.workflows.insert(name.to_string(), tomb);
    let keys: Vec<String> = d.workflow_instances.iter().filter(|i| i.workflow == name).map(Instance::key).collect();
    for key in &keys {
        remove(d, clock, node, key);
    }
    Ok(keys.len())
}

/// Finished instances past [`RETENTION_MS`].
fn expired(d: &Data, now: u64) -> Vec<String> {
    d.workflow_instances.iter().filter(|i| i.status.finished() && i.ended_ms.saturating_add(RETENTION_MS) <= now).map(Instance::key).collect()
}

/// Drop the finished instances past [`RETENTION_MS`]; how many went.
pub fn prune_expired(d: &mut Data, clock: &HlcClock, node: &str, now: u64) -> usize {
    let keys = expired(d, now);
    for key in &keys {
        remove(d, clock, node, key);
    }
    keys.len()
}

/// Make room for `more` instances of `workflow` within both caps by
/// dropping finished instances, oldest first; refused when not enough of
/// them are finished. The second cap is each account's own: nobody's
/// instances go, or are refused, for somebody else's.
fn make_room(d: &mut Data, clock: &HlcClock, node: &str, workflow: &str, more: usize) -> Result<(), StoreError> {
    let owner = d.workflows.iter().find(|w| w.name == workflow).and_then(|w| w.owner.clone());
    let account: HashSet<String> = d.workflows.iter().filter(|w| w.owner == owner).map(|w| w.name.clone()).collect();
    for (cap, only_this) in [(MAX_INSTANCES_PER_WORKFLOW, true), (MAX_INSTANCES, false)] {
        let counts = |i: &Instance| if only_this { i.workflow == workflow } else { account.contains(&i.workflow) };
        let have = d.workflow_instances.iter().filter(|i| counts(i)).count();
        let over = (have + more).saturating_sub(cap);
        if over == 0 {
            continue;
        }
        let mut finished: Vec<(u64, String)> = d.workflow_instances.iter().filter(|i| counts(i) && i.status.finished()).map(|i| (i.ended_ms, i.key())).collect();
        if finished.len() < over {
            let whose = if only_this { format!("workflow '{workflow}'") } else { "all workflows together".to_string() };
            return Err(StoreError::Conflict(format!(
                "at most {cap} instances are kept for {whose}, and too few of them are finished to make room: terminate some or wait for them to end"
            )));
        }
        finished.sort();
        for (_, key) in finished.into_iter().take(over) {
            remove(d, clock, node, &key);
        }
    }
    Ok(())
}

/// One instance to make: its id (a new one if none) and params.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct NewInstance {
    pub id: Option<String>,
    pub params: Value,
}

/// Make instances of `workflow`, all or none; `source` says what asked.
pub fn create_instances(d: &mut Data, clock: &HlcClock, node: &str, workflow: &str, list: Vec<NewInstance>, source: &str, now: u64) -> Result<Vec<Instance>, StoreError> {
    if !d.workflows.iter().any(|w| w.name == workflow) {
        return Err(StoreError::NotFound);
    }
    if list.is_empty() || list.len() > MAX_BATCH {
        return invalid(format!("make 1 to {MAX_BATCH} instances at once"));
    }
    prune_expired(d, clock, node, now);
    let mut ids: HashSet<String> = HashSet::new();
    let mut made = Vec::with_capacity(list.len());
    for n in list {
        let id = match n.id {
            Some(id) if !valid_instance_id(&id) => {
                return invalid(format!("'{id}': an instance id is 1 to 100 characters of letters, digits, '_' and '-', and does not start with '-'"))
            }
            Some(id) => id,
            None => uuid::Uuid::new_v4().simple().to_string(),
        };
        if find(d, &key_of(workflow, &id)).is_some() {
            return Err(StoreError::Conflict(format!("an instance with the id '{id}' already exists")));
        }
        if !ids.insert(id.clone()) {
            return invalid(format!("the id '{id}' is given twice"));
        }
        let len = json_len(&n.params);
        if len > MAX_RESULT {
            return invalid(format!("the params are {len} bytes, over the limit of {MAX_RESULT}"));
        }
        made.push(Instance {
            workflow: workflow.to_string(),
            id,
            status: Status::Queued,
            params: n.params,
            steps: Vec::new(),
            output: None,
            error: None,
            source: source.to_string(),
            failures: 0,
            executions: 0,
            wake_ms: 0,
            lease_node: String::new(),
            lease_until_ms: 0,
            created_ms: now,
            started_ms: 0,
            ended_ms: 0,
            modified_ms: now,
            sync: SyncMeta::default(),
        });
    }
    make_room(d, clock, node, workflow, made.len())?;
    Ok(made.into_iter().map(|i| save(d, clock, node, i)).collect())
}

/// Pause, resume, terminate or restart an instance.
pub fn control(d: &mut Data, clock: &HlcClock, node: &str, workflow: &str, id: &str, action: &str, now: u64) -> Result<Instance, StoreError> {
    let mut inst = find(d, &key_of(workflow, id)).cloned().ok_or(StoreError::NotFound)?;
    let refuse = |what: &str, st: Status| invalid(format!("cannot {what} an instance that is {}", st.name()));
    match action {
        "pause" if matches!(inst.status, Status::Queued | Status::Running | Status::Waiting) => inst.status = Status::Paused,
        "resume" if inst.status == Status::Paused => {
            inst.status = if inst.started_ms == 0 {
                Status::Queued
            } else if inst.wake_ms > now {
                Status::Waiting
            } else {
                Status::Running
            }
        }
        "terminate" if !inst.status.finished() => {
            (inst.status, inst.ended_ms, inst.wake_ms) = (Status::Terminated, now, 0);
            (inst.lease_node, inst.lease_until_ms) = (String::new(), 0);
        }
        "restart" => {
            inst.status = Status::Queued;
            (inst.steps, inst.output, inst.error) = (Vec::new(), None, None);
            (inst.failures, inst.executions, inst.wake_ms) = (0, 0, 0);
            (inst.started_ms, inst.ended_ms) = (0, 0);
            (inst.lease_node, inst.lease_until_ms) = (String::new(), 0);
        }
        "pause" | "resume" | "terminate" => return refuse(action, inst.status),
        _ => return invalid("status must be pause, resume, terminate or restart"),
    }
    inst.modified_ms = now;
    Ok(save(d, clock, node, inst))
}

/// The instances `node` may start now, the longest waiting first.
pub fn due(d: &Data, node: &str, now: u64) -> Vec<String> {
    let mut v: Vec<&Instance> = d.workflow_instances.iter().filter(|i| i.runnable(now) && i.free_for(node, now)).collect();
    v.sort_by_key(|i| (i.wake_ms, i.created_ms));
    v.into_iter().map(Instance::key).collect()
}

/// Take the lease on an instance that is due, for `node`: None if it is not
/// due or another node holds it.
pub fn claim(d: &mut Data, clock: &HlcClock, node: &str, key: &str, now: u64) -> Option<Instance> {
    let mut inst = find(d, key)?.clone();
    if !inst.runnable(now) || !inst.free_for(node, now) {
        return None;
    }
    (inst.lease_node, inst.lease_until_ms) = (node.to_string(), now.saturating_add(LEASE_MS));
    if inst.started_ms == 0 {
        inst.started_ms = now;
    }
    (inst.status, inst.modified_ms) = (Status::Running, now);
    Some(save(d, clock, node, inst))
}

/// Store what an execution `node` ran gave: None (and nothing written) if
/// the instance is gone, finished, or no longer `node`'s. The lease is
/// renewed while the instance can go on at once and let go otherwise.
pub fn apply(d: &mut Data, clock: &HlcClock, node: &str, key: &str, result: Result<Outcome, String>, now: u64) -> Option<Instance> {
    let mut inst = find(d, key)?.clone();
    if inst.lease_node != node || inst.status.finished() {
        return None;
    }
    advance(&mut inst, result, now);
    if inst.runnable(now) {
        inst.lease_until_ms = now.saturating_add(LEASE_MS);
    } else {
        (inst.lease_node, inst.lease_until_ms) = (String::new(), 0);
    }
    Some(save(d, clock, node, inst))
}

/// Let go of `node`'s lease, if it still holds one.
pub fn release(d: &mut Data, clock: &HlcClock, node: &str, key: &str) {
    if let Some(mut inst) = find(d, key).filter(|i| i.lease_node == node).cloned() {
        (inst.lease_node, inst.lease_until_ms) = (String::new(), 0);
        save(d, clock, node, inst);
    }
}

// ------------------------------------------------------- transitions ----

fn go_on(inst: &mut Instance, until: u64, now: u64) {
    if until <= now {
        (inst.status, inst.wake_ms) = (Status::Running, 0);
    } else {
        (inst.status, inst.wake_ms) = (Status::Waiting, until);
    }
}

fn errored(inst: &mut Instance, error: ErrorInfo, now: u64) {
    (inst.status, inst.error, inst.ended_ms, inst.wake_ms) = (Status::Errored, Some(error.bounded()), now, 0);
}

fn stored_len(inst: &Instance) -> usize {
    serde_json::to_vec(inst).map_or(usize::MAX, |b| b.len())
}

/// Move an instance on by what one execution gave (`Err`: it failed as a
/// whole). A paused instance keeps what the execution did and stays paused,
/// unless the execution finished it.
pub fn advance(inst: &mut Instance, result: Result<Outcome, String>, now: u64) {
    let paused = inst.status == Status::Paused;
    for s in inst.steps.iter_mut().filter(|s| s.state == StepState::Sleeping && s.wake_ms <= now) {
        (s.state, s.ended_ms) = (StepState::Complete, s.wake_ms);
    }
    inst.executions = inst.executions.saturating_add(1);
    inst.modified_ms = now;
    match result {
        Err(why) => {
            inst.failures = inst.failures.saturating_add(1);
            if inst.failures >= MAX_FAILURES {
                errored(inst, ErrorInfo::new("Error", format!("{MAX_FAILURES} executions in a row failed, the last one: {why}")), now);
            } else {
                let wait = FAILURE_DELAY_MS.saturating_mul(1 << (inst.failures - 1).min(16));
                go_on(inst, now.saturating_add(wait), now);
            }
        }
        Ok(outcome) => {
            inst.failures = 0;
            match outcome {
                Outcome::Step { name, ok, result, error, non_retryable, config, ms } => step_outcome(inst, name, ok, result, error, non_retryable, &config, ms, now),
                Outcome::Sleep { name, duration, until } => sleep_outcome(inst, name, &duration, until, now),
                Outcome::Complete { output } => {
                    let len = json_len(&output);
                    if len > MAX_RESULT {
                        errored(inst, ErrorInfo::new("Error", format!("the output of run is {len} bytes, over the limit of {MAX_RESULT}")), now);
                    } else {
                        (inst.status, inst.output, inst.ended_ms, inst.wake_ms) = (Status::Complete, Some(output), now, 0);
                    }
                }
                Outcome::Error { error } => errored(inst, error, now),
            }
        }
    }
    if paused && !inst.status.finished() {
        inst.status = Status::Paused;
    }
}

#[allow(clippy::too_many_arguments)]
fn step_outcome(inst: &mut Instance, name: String, ok: bool, result: Value, error: Option<ErrorInfo>, non_retryable: bool, config: &Value, ms: f64, now: u64) {
    if !valid_step_name(&name) {
        return errored(inst, ErrorInfo::new("TypeError", format!("step names are 1 to {MAX_STEP_NAME} characters")), now);
    }
    let at = inst.step(&name);
    if let Some(p) = at {
        let s = &inst.steps[p];
        if s.kind == StepKind::Sleep || matches!(s.state, StepState::Complete | StepState::Failed) {
            // settled before: what this execution saw is out of date; replay again
            return go_on(inst, 0, now);
        }
    } else if inst.steps.len() >= MAX_STEPS {
        return errored(inst, ErrorInfo::new("Error", format!("the workflow has more than {MAX_STEPS} steps")), now);
    }
    let ms = if ms.is_finite() && ms > 0.0 { ms as u64 } else { 0 };
    let mut step = match at {
        Some(p) => inst.steps[p].clone(),
        None => Step {
            name,
            kind: StepKind::Do,
            state: StepState::Retrying,
            result: None,
            error: None,
            attempts: 0,
            wake_ms: 0,
            started_ms: now.saturating_sub(ms),
            ended_ms: 0,
        },
    };
    step.attempts = step.attempts.saturating_add(1);
    let cfg = StepConfig::parse(config);
    let failure = match (&cfg, ok) {
        (Err(e), _) => Some((ErrorInfo::new("TypeError", format!("invalid step config: {e}")), true)),
        (Ok(c), true) if ms > c.timeout_ms => Some((ErrorInfo::new("Error", format!("the step took {ms} ms, over its timeout of {} ms", c.timeout_ms)), false)),
        (Ok(_), true) if json_len(&result) > MAX_RESULT => {
            Some((ErrorInfo::new("Error", format!("the step's result is {} bytes, over the limit of {MAX_RESULT}", json_len(&result))), true))
        }
        (Ok(_), true) => None,
        (Ok(_), false) => Some((error.unwrap_or_default().bounded(), non_retryable)),
    };
    let fail = |step: &mut Step, err: ErrorInfo| {
        (step.state, step.result, step.error, step.wake_ms, step.ended_ms) = (StepState::Failed, None, Some(err), 0, now);
    };
    match failure {
        None => {
            (step.state, step.result, step.error, step.wake_ms, step.ended_ms) = (StepState::Complete, Some(result), None, 0, now);
            set_step(inst, step.clone());
            if stored_len(inst) > MAX_INSTANCE {
                fail(&mut step, ErrorInfo::new("Error", format!("with this step's result the instance's state would be over {MAX_INSTANCE} bytes")));
                set_step(inst, step);
            }
            go_on(inst, 0, now);
        }
        Some((err, fatal)) => {
            let limit = cfg.as_ref().map_or(0, |c| c.limit);
            if fatal || step.attempts > limit {
                fail(&mut step, err);
                set_step(inst, step);
                go_on(inst, 0, now);
            } else {
                let wake = now.saturating_add(cfg.as_ref().map_or(0, |c| c.delay_for(step.attempts)));
                (step.state, step.error, step.wake_ms) = (StepState::Retrying, Some(err), wake);
                set_step(inst, step);
                go_on(inst, wake, now);
            }
        }
    }
}

fn set_step(inst: &mut Instance, step: Step) {
    match inst.step(&step.name) {
        Some(p) => inst.steps[p] = step,
        None => inst.steps.push(step),
    }
}

fn sleep_outcome(inst: &mut Instance, name: String, duration: &Value, until: Option<f64>, now: u64) {
    if !valid_step_name(&name) {
        return errored(inst, ErrorInfo::new("TypeError", format!("step names are 1 to {MAX_STEP_NAME} characters")), now);
    }
    if let Some(p) = inst.step(&name) {
        let s = &inst.steps[p];
        return if s.kind == StepKind::Sleep && s.state == StepState::Sleeping { go_on(inst, s.wake_ms, now) } else { go_on(inst, 0, now) };
    }
    if inst.steps.len() >= MAX_STEPS {
        return errored(inst, ErrorInfo::new("Error", format!("the workflow has more than {MAX_STEPS} steps")), now);
    }
    let until = match until {
        Some(u) if u.is_finite() && u >= 0.0 => u as u64,
        Some(_) => return errored(inst, ErrorInfo::new("TypeError", "step.sleepUntil needs a valid date"), now),
        None if duration.is_null() => return errored(inst, ErrorInfo::new("TypeError", "step.sleep needs a duration, and step.sleepUntil a valid date"), now),
        None => match duration_ms(duration) {
            Ok(ms) => now.saturating_add(ms),
            Err(e) => return errored(inst, ErrorInfo::new("TypeError", format!("step.sleep: {e}")), now),
        },
    };
    if until > now.saturating_add(MAX_SLEEP_MS) {
        return errored(inst, ErrorInfo::new("Error", format!("a sleep may last at most {} days", MAX_SLEEP_MS / DAY)), now);
    }
    let done = until <= now;
    inst.steps.push(Step {
        name,
        kind: StepKind::Sleep,
        state: if done { StepState::Complete } else { StepState::Sleeping },
        result: None,
        error: None,
        attempts: 0,
        wake_ms: until,
        started_ms: now,
        ended_ms: if done { now } else { 0 },
    });
    go_on(inst, until, now);
}

// ------------------------------------------------------------ answers ----

fn rfc3339_ms(ms: u64) -> Value {
    if ms == 0 {
        return Value::Null;
    }
    chrono::DateTime::from_timestamp_millis(ms as i64).map_or(Value::Null, |t| Value::String(t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
}

/// A stable 32 hex digit id for a workflow, which Cloudflare's answers carry
/// besides its name: made from the name, so the same on every node.
pub fn workflow_id(name: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, format!("fucf workflow\0{name}").as_bytes());
    digest.as_ref()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn workflow_view(w: &Workflow, d: &Data) -> Value {
    let mut counts = serde_json::Map::new();
    for st in Status::ALL {
        counts.insert(st.name().into(), json!(0));
    }
    for i in d.workflow_instances.iter().filter(|i| i.workflow == w.name) {
        if let Some(Value::Number(n)) = counts.get_mut(i.status.name()) {
            *n = (n.as_u64().unwrap_or(0) + 1).into();
        }
    }
    json!({
        "id": workflow_id(&w.name),
        "name": w.name,
        "script_name": w.script_name,
        "class_name": w.class_name,
        "created_on": w.created_on,
        "modified_on": w.modified_on,
        "instances": counts,
    })
}

fn instance_summary(i: &Instance) -> Value {
    json!({
        "id": i.id,
        "workflow_id": workflow_id(&i.workflow),
        "workflow_name": i.workflow,
        "status": i.status.name(),
        "created_on": rfc3339_ms(i.created_ms),
        "started_on": rfc3339_ms(i.started_ms),
        "ended_on": rfc3339_ms(i.ended_ms),
        "modified_on": rfc3339_ms(i.modified_ms),
    })
}

/// An instance with its step history. `redact`: for a reader who may not
/// see what flows through it (params, results, output and error messages).
pub fn instance_view(i: &Instance, redact: bool) -> Value {
    let error = |e: &Option<ErrorInfo>| match e {
        None => Value::Null,
        Some(e) if redact => json!({ "name": e.name, "message": "***" }),
        Some(e) => json!({ "name": e.name, "message": e.message }),
    };
    let data = |v: Option<&Value>| if redact { Value::Null } else { v.cloned().unwrap_or(Value::Null) };
    let steps: Vec<Value> = i
        .steps
        .iter()
        .map(|s| match s.kind {
            StepKind::Do => json!({
                "name": s.name,
                "type": "step",
                "state": s.state,
                "start": rfc3339_ms(s.started_ms),
                "end": rfc3339_ms(s.ended_ms),
                "success": match s.state { StepState::Complete => json!(true), StepState::Failed => json!(false), _ => Value::Null },
                "attempts": s.attempts,
                "retry_at": if s.state == StepState::Retrying { rfc3339_ms(s.wake_ms) } else { Value::Null },
                "output": data(s.result.as_ref()),
                "error": error(&s.error),
            }),
            StepKind::Sleep => json!({
                "name": s.name,
                "type": "sleep",
                "state": s.state,
                "start": rfc3339_ms(s.started_ms),
                "end": rfc3339_ms(s.wake_ms),
                "finished": s.state == StepState::Complete,
            }),
        })
        .collect();
    json!({
        "id": i.id,
        "workflow_name": i.workflow,
        "status": i.status.name(),
        "params": data(Some(&i.params)),
        "trigger": { "source": i.source },
        "queued": rfc3339_ms(i.created_ms),
        "start": rfc3339_ms(i.started_ms),
        "end": rfc3339_ms(i.ended_ms),
        "success": match i.status { Status::Complete => json!(true), Status::Errored | Status::Terminated => json!(false), _ => Value::Null },
        "wake": rfc3339_ms(i.wake_ms),
        "executions": i.executions,
        "steps": steps,
        "output": data(i.output.as_ref()),
        "error": error(&i.error),
        "redacted": redact,
    })
}

/// The workflow `name` if `reach` sees it (crate::tenancy::Reach): another
/// account's is not there.
fn visible<'a>(d: &'a Data, reach: &Reach, name: &str) -> Result<&'a Workflow, StoreError> {
    d.workflows.iter().find(|w| w.name == name && reach.sees(w.owner.as_deref())).ok_or(StoreError::NotFound)
}

/// `GET /workflows`: every workflow `reach` sees, with its instances
/// counted by status.
pub fn list(store: &Store, reach: &Reach) -> Vec<Value> {
    store.with_data(|d| d.workflows.iter().filter(|w| reach.sees(w.owner.as_deref())).map(|w| workflow_view(w, d)).collect())
}

/// `GET /workflows/{name}`.
pub fn get(store: &Store, reach: &Reach, name: &str) -> Result<Value, StoreError> {
    store.with_data(|d| visible(d, reach, name).map(|w| workflow_view(w, d)))
}

/// `PUT /workflows/{name}` (what `wrangler deploy` sends for `[[workflows]]`).
pub async fn put(store: &Store, reach: &Reach, name: &str, body: Value) -> Result<Value, StoreError> {
    let name = name.to_string();
    let actor = reach.maker()?;
    store
        .workflows_async(move |d, clock, node| {
            let w = put_workflow(d, clock, node, actor.as_deref(), &name, &body)?;
            Ok(workflow_view(&w, d))
        })
        .await
}

/// `DELETE /workflows/{name}`: the workflow and all its instances.
pub async fn delete(store: &Store, reach: &Reach, name: &str) -> Result<Value, StoreError> {
    let name = name.to_string();
    let actor = reach.maker()?;
    store
        .workflows_async(move |d, clock, node| {
            let gone = delete_workflow(d, clock, node, actor.as_deref(), &name)?;
            Ok(json!({ "id": workflow_id(&name), "name": name, "instances_deleted": gone }))
        })
        .await
}

/// `GET /workflows/{name}/instances`, newest first, optionally only those
/// with one status.
pub fn list_instances(store: &Store, reach: &Reach, name: &str, status: Option<&str>) -> Result<Vec<Value>, StoreError> {
    let want = match status {
        None | Some("") => None,
        Some(s) => Some(Status::parse(s).ok_or_else(|| StoreError::Invalid(format!("'{s}' is not a status: queued, running, waiting, paused, complete, errored or terminated")))?),
    };
    store.with_data(|d| {
        visible(d, reach, name)?;
        let mut v: Vec<&Instance> = d.workflow_instances.iter().filter(|i| i.workflow == name && want.is_none_or(|w| i.status == w)).collect();
        v.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then_with(|| b.id.cmp(&a.id)));
        Ok(v.into_iter().map(instance_summary).collect())
    })
}

/// `POST /workflows/{name}/instances`: `{"instance_id"?, "params"?}`
/// (Cloudflare's body; `id` is taken too).
pub async fn create(store: &Store, reach: &Reach, name: &str, body: Value) -> Result<Value, StoreError> {
    let o = match body {
        Value::Null => serde_json::Map::new(),
        Value::Object(o) => o,
        _ => return invalid("the body must be an object with instance_id and params"),
    };
    let id = match o.get("instance_id").or_else(|| o.get("id")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return invalid("instance_id must be a string"),
    };
    let new = NewInstance { id, params: o.get("params").cloned().unwrap_or(Value::Null) };
    let (name, reach) = (name.to_string(), reach.clone());
    store
        .workflows_async(move |d, clock, node| {
            visible(d, &reach, &name)?;
            let made = create_instances(d, clock, node, &name, vec![new], "api", unix_ms())?;
            let i = &made[0];
            Ok(json!({ "id": i.id, "status": i.status.name(), "workflow_id": workflow_id(&i.workflow), "version_id": Value::Null }))
        })
        .await
}

/// `GET /workflows/{name}/instances/{id}`.
pub fn get_instance(store: &Store, reach: &Reach, name: &str, id: &str, redact: bool) -> Result<Value, StoreError> {
    store.with_data(|d| {
        visible(d, reach, name)?;
        find(d, &key_of(name, id)).map(|i| instance_view(i, redact)).ok_or(StoreError::NotFound)
    })
}

/// `PATCH /workflows/{name}/instances/{id}/status`: `{"status": "pause" |
/// "resume" | "terminate" | "restart"}`.
pub async fn set_status(store: &Store, reach: &Reach, name: &str, id: &str, body: Value) -> Result<Value, StoreError> {
    let Some(action) = body.get("status").and_then(Value::as_str).map(str::to_string) else {
        return invalid("the body must be {\"status\": \"pause\" | \"resume\" | \"terminate\" | \"restart\"}");
    };
    let (name, id, reach) = (name.to_string(), id.to_string(), reach.clone());
    store
        .workflows_async(move |d, clock, node| {
            visible(d, &reach, &name)?;
            let i = control(d, clock, node, &name, &id, &action, unix_ms())?;
            Ok(json!({ "id": i.id, "status": i.status.name(), "timestamp": rfc3339_ms(i.modified_ms) }))
        })
        .await
}

/// Replace a script's workflow bindings (binding name -> workflow name), as
/// `reach` (a user changes only their own script). A workflow need not
/// exist yet (wrangler uploads the script before it puts the workflow); a
/// binding that names none fails when it is used, and so does one that
/// names another account's (crate::tenancy::may_reference), which is
/// refused here when it is there already.
pub async fn set_bindings(store: &Store, reach: &Reach, script: &str, bindings: BTreeMap<String, String>) -> Result<WorkerScript, StoreError> {
    if bindings.len() > MAX_BINDINGS {
        return invalid(format!("at most {MAX_BINDINGS} workflow bindings"));
    }
    for (binding, workflow) in &bindings {
        if !valid_ident(binding) {
            return invalid(format!("'{binding}': a binding name is a JavaScript identifier"));
        }
        if !valid_name(workflow) {
            return invalid(format!("'{workflow}': workflow names are 1 to 64 characters of a-z, 0-9, '-' and '_'"));
        }
    }
    let (script, reach) = (script.to_string(), reach.clone());
    store
        .workflows_async(move |d, clock, node| {
            let pos = d.workers.iter().position(|w| w.name == script && reach.sees(w.owner.as_deref())).ok_or(StoreError::NotFound)?;
            let w = &d.workers[pos];
            if let Some(f) = bindings.values().find(|f| d.workflows.iter().any(|wf| &wf.name == *f && !crate::tenancy::may_reference(w.owner.as_deref(), wf.owner.as_deref()))) {
                return invalid(format!("there is no workflow named '{f}' this script may be bound to"));
            }
            if let Some(b) = bindings.keys().find(|b| w.vars.contains_key(*b) || w.kv_bindings.contains_key(*b) || w.d1_bindings.contains_key(*b) || w.hyperdrive_bindings.contains_key(*b) || w.analytics_engine_bindings.contains_key(*b)) {
                return invalid(format!("'{b}' is already a variable or binding of the script"));
            }
            let sync = stamp(d, clock, node, false);
            let w = &mut d.workers[pos];
            (w.workflow_bindings, w.modified_on, w.sync) = (bindings, crate::store::now(), sync);
            Ok(w.clone())
        })
        .await
}

// ------------------------------------------------- binding host calls ----

/// What a binding's host call says when the store refuses.
fn message(e: StoreError) -> String {
    match e {
        StoreError::Invalid(m) | StoreError::Conflict(m) => m,
        StoreError::NotFound | StoreError::ZoneNotFound | StoreError::RecordNotFound => "workflow or instance not found".into(),
        StoreError::ReadOnly => "this node only mirrors the configuration (accelerate mode): workflow instances are changed on peer nodes".into(),
        StoreError::Io(_) => "the instance could not be saved".into(),
    }
}

#[derive(Deserialize)]
struct HostCreate {
    workflow: String,
    instances: Vec<NewInstance>,
}

#[derive(Deserialize)]
struct HostRef {
    workflow: String,
    id: String,
    #[serde(default)]
    action: String,
}

/// `env.X.create(...)` / `createBatch(...)`: the ids made.
pub fn host_create(store: &Arc<Store>, rt: &tokio::runtime::Handle, arg: &str) -> Result<String, String> {
    let call: HostCreate = serde_json::from_str(arg).map_err(|e| e.to_string())?;
    let made = rt
        .block_on(store.workflows_async(move |d, clock, node| create_instances(d, clock, node, &call.workflow, call.instances, "binding", unix_ms())))
        .map_err(message)?;
    Ok(json!(made.iter().map(|i| i.id.as_str()).collect::<Vec<_>>()).to_string())
}

/// `instance.status()` (and `get(id)`, which only needs to know it is there).
pub fn host_status(store: &Arc<Store>, _rt: &tokio::runtime::Handle, arg: &str) -> Result<String, String> {
    let call: HostRef = serde_json::from_str(arg).map_err(|e| e.to_string())?;
    store.with_data(|d| {
        let i = find(d, &key_of(&call.workflow, &call.id)).ok_or_else(|| format!("no instance '{}' of the workflow '{}'", call.id, call.workflow))?;
        let mut out = json!({ "status": i.status.name() });
        if let Some(o) = &i.output {
            out["output"] = o.clone();
        }
        if let Some(e) = &i.error {
            out["error"] = json!({ "name": e.name, "message": e.message });
        }
        Ok(out.to_string())
    })
}

/// `instance.pause()`, `resume()`, `terminate()`, `restart()`.
pub fn host_control(store: &Arc<Store>, rt: &tokio::runtime::Handle, arg: &str) -> Result<String, String> {
    let call: HostRef = serde_json::from_str(arg).map_err(|e| e.to_string())?;
    rt.block_on(store.workflows_async(move |d, clock, node| control(d, clock, node, &call.workflow, &call.id, &call.action, unix_ms())))
        .map_err(message)?;
    Ok("{}".into())
}

// ------------------------------------------------------------- runner ----

/// The time in milliseconds: the real clock in production, a set one in tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// What `__runWorkflow` is given: the class, the event, the steps so far
/// (by name) and the time sleeps are judged by.
fn input(wf: &Workflow, inst: &Instance, now: u64) -> String {
    let mut steps = serde_json::Map::new();
    for s in &inst.steps {
        let v = match s.state {
            StepState::Complete => json!({ "state": "complete", "result": s.result }),
            StepState::Failed => json!({ "state": "failed", "error": s.error.clone().unwrap_or_default() }),
            StepState::Retrying => json!({ "state": "retrying", "attempts": s.attempts }),
            StepState::Sleeping => json!({ "state": "sleeping", "wake": s.wake_ms }),
        };
        steps.insert(s.name.clone(), v);
    }
    json!({
        "class": wf.class_name,
        "now": now,
        "event": { "payload": inst.params, "timestamp": inst.created_ms, "instanceId": inst.id },
        "steps": steps,
    })
    .to_string()
}

/// One execution of `inst`: its outcome, `Err` if it failed as a whole, or
/// None if no worker slot came free.
async fn execute(edge: &Arc<Edge>, inst: &Instance, now: u64) -> Option<Result<Outcome, String>> {
    let snap = edge.store.snapshot();
    let Some(wf) = edge.store.with_data(|d| d.workflows.iter().find(|w| w.name == inst.workflow).cloned()) else {
        return Some(Err("the workflow was deleted".into()));
    };
    // (a script of another account, should one have taken the name since, is not this workflow's)
    let Some(script) = snap.workers.get(&wf.script_name).filter(|w| crate::tenancy::may_reference(wf.owner.as_deref(), w.owner.as_deref())).cloned() else {
        return Some(Err(format!("there is no Worker script named '{}'", wf.script_name)));
    };
    match super::run_workflow(edge.clone(), snap, script, input(&wf, inst, now)).await {
        Ok(out) => Some(serde_json::from_str::<Outcome>(&out).map_err(|e| format!("the execution's outcome could not be read: {e}"))),
        Err(ExecError::Busy) => None,
        Err(ExecError::Failed(why)) => Some(Err(why)),
    }
}

/// Claim the instance `key` for this node and run executions until it has
/// to wait, ends, is taken away, or has had [`MAX_EXECUTIONS_PER_CLAIM`].
pub async fn run_instance(edge: Arc<Edge>, key: String, now: Clock) -> Result<(), StoreError> {
    let store = edge.store.clone();
    let (k, t) = (key.clone(), now());
    let Some(mut inst) = store.workflows_async(move |d, clock, node| Ok(claim(d, clock, node, &k, t))).await? else {
        return Ok(());
    };
    for _ in 0..MAX_EXECUTIONS_PER_CLAIM {
        let Some(result) = execute(&edge, &inst, now()).await else { break };
        let (k, t) = (key.clone(), now());
        match store.workflows_async(move |d, clock, node| Ok(apply(d, clock, node, &k, result, t))).await? {
            Some(next) if next.runnable(t) => inst = next,
            _ => return Ok(()),
        }
    }
    let node = store.sync_node_id();
    if store.with_data(|d| find(d, &key).is_some_and(|i| i.lease_node == node)) {
        store.workflows_async(move |d, clock, node| Ok(release(d, clock, node, &key))).await?;
    }
    Ok(())
}

/// The scheduler, on every peer: on the node cron picks, it starts the
/// instances that are due, at most [`MAX_CONCURRENT`] at a time, and now and
/// then drops finished instances past [`RETENTION_MS`].
pub fn spawn(edge: Arc<Edge>, fleet: Arc<crate::fleet::Fleet>, self_node: String) {
    tokio::spawn(async move {
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT));
        let running: Arc<Mutex<HashSet<String>>> = Arc::default();
        let clock: Clock = Arc::new(unix_ms);
        let mut ticks: u64 = 0;
        loop {
            tokio::time::sleep(TICK).await;
            ticks = ticks.wrapping_add(1);
            let store = edge.store.clone();
            if store.is_read_only() {
                continue;
            }
            if !fleet.leads(&self_node, &store) {
                continue;
            }
            let now = unix_ms();
            if ticks % 60 == 0 && store.with_data(|d| !expired(d, now).is_empty()) {
                if let Err(e) = store.workflows_async(move |d, clock, node| Ok(prune_expired(d, clock, node, now))).await {
                    tracing::warn!("finished workflow instances could not be dropped: {e:?}");
                }
            }
            let node = store.sync_node_id();
            for key in store.with_data(|d| due(d, &node, now)) {
                if running.lock().unwrap().contains(&key) {
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else { break };
                running.lock().unwrap().insert(key.clone());
                let (edge, running, clock) = (edge.clone(), running.clone(), clock.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = run_instance(edge, key.clone(), clock).await {
                        tracing::warn!(instance = %key, "workflow instance could not be saved: {e:?}");
                    }
                    running.lock().unwrap().remove(&key);
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const T0: u64 = 1_700_000_000_000;

    /// One script with a class for each test, the way a Worker exports them.
    const SCRIPT: &str = r#"
import { WorkflowEntrypoint } from "cloudflare:workers";
import { NonRetryableError } from "cloudflare:workflows";

export class Counter extends WorkflowEntrypoint {
  async run(event, step) {
    // outside a step on purpose: counts the replays
    const replays = Number((await this.env.KV.get("replays")) || "0") + 1;
    await this.env.KV.put("replays", String(replays));
    const first = await step.do("count", async () => {
      const n = Number((await this.env.KV.get("runs")) || "0") + 1;
      await this.env.KV.put("runs", String(n));
      return { n, x: event.payload ? event.payload.x : null };
    });
    const second = await step.do("double", async () => first.n * 2);
    return { first, second, id: event.instanceId };
  }
}

export class Flaky extends WorkflowEntrypoint {
  async run(event, step) {
    if (event.payload && event.payload.fatal) {
      await step.do("fatal", async () => { throw new NonRetryableError("stop now"); });
    }
    const got = await step.do("flaky", { retries: { limit: 2, delay: "10 seconds", backoff: "exponential" } }, async ({ attempt }) => {
      if (attempt < 3) throw new Error("try " + attempt);
      return attempt;
    });
    let caught = null;
    try {
      await step.do("hopeless", { retries: { limit: 1, delay: 1000, backoff: "constant" } }, async () => { throw new TypeError("never works"); });
    } catch (e) {
      caught = e.name + ": " + e.message;
    }
    return { got, caught };
  }
}

export class Sleeper extends WorkflowEntrypoint {
  async run(event, step) {
    await step.do("before", async () => 1);
    await step.sleep("nap", "1 hour");
    const after = await step.do("after", async () => { await this.env.KV.put("after", "1"); return "woke"; });
    await step.sleepUntil("until", new Date(event.payload.until));
    await step.sleep("zero", 0);
    return after;
  }
}

export class Stuck extends WorkflowEntrypoint {
  async run() { await new Promise(() => {}); }
}

export class Big extends WorkflowEntrypoint {
  async run(event, step) {
    await step.do("big", async () => "x".repeat(40000));
    return "unreachable";
  }
}

export default {
  async fetch(request, env) {
    const inst = await env.FLOW.create({ id: "from-fetch", params: { x: 5 } });
    const batch = await env.FLOW.createBatch([{ params: { x: 1 } }, { id: "second" }]);
    const again = await env.FLOW.get("from-fetch");
    const status = (await again.status()).status;
    let missing = "";
    try { await env.FLOW.get("nope"); } catch (e) { missing = String(e.message || e); }
    let unbound = "";
    try { __wfCreate(JSON.stringify({ workflow: "other", instances: [{}] })); } catch (e) { unbound = String(e.message || e); }
    let dup = "";
    try { await env.FLOW.create({ id: "from-fetch" }); } catch (e) { dup = String(e.message || e); }
    await again.pause();
    const paused = (await again.status()).status;
    await again.resume();
    return Response.json({ id: inst.id, ids: batch.map((b) => b.id), status, paused, missing, unbound, dup });
  }
};
"#;

    /// A store holding the script `wf` (with KV bound as `KV`) and the
    /// workflow `flow` running one of its classes, on a clock the test sets.
    struct Rig {
        dir: std::path::PathBuf,
        store: Arc<Store>,
        edge: Arc<Edge>,
        kv: Arc<crate::workers::kv::KvStore>,
        ns: String,
        rt: tokio::runtime::Runtime,
        time: Arc<AtomicU64>,
    }

    impl Rig {
        fn new(class: &str) -> Rig {
            let dir = std::env::temp_dir().join(format!("fucf-wf-{}", uuid::Uuid::new_v4().simple()));
            let store = Arc::new(Store::open(&dir.join("s.json"), vec![]).unwrap());
            store.set_sync_node_id("au".into());
            let kv = crate::workers::kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap();
            let ns = kv.create_namespace("ns").unwrap().id;
            let edge = Edge::new(store.clone(), Arc::new(crate::edge::cache::Cache::new(1 << 20)), Arc::new(crate::edge::waf::Waf::new()), vec![]).unwrap();
            let _ = edge.kv.set(kv.clone());
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                store.put_worker_async("wf", Some(SCRIPT.into()), None).await.unwrap();
                store.patch_worker_bindings_async("wf", None, Some(BTreeMap::from([("KV".into(), ns.clone())])), None, None, None, None).await.unwrap();
                put(&store, &Reach::All, "flow", json!({ "script_name": "wf", "class_name": class })).await.unwrap();
            });
            Rig { dir, store, edge: Arc::new(edge), kv, ns, rt, time: Arc::new(AtomicU64::new(T0)) }
        }

        fn now(&self) -> u64 {
            self.time.load(Ordering::SeqCst)
        }

        fn set_time(&self, t: u64) {
            self.time.store(t, Ordering::SeqCst);
        }

        fn clock(&self) -> Clock {
            let t = self.time.clone();
            Arc::new(move || t.load(Ordering::SeqCst))
        }

        fn write<T: Send + 'static>(&self, f: impl FnOnce(&mut Data, &HlcClock, &str) -> Result<T, StoreError> + Send + 'static) -> Result<T, StoreError> {
            self.rt.block_on(self.store.workflows_async(f))
        }

        fn create_in(&self, workflow: &str, id: &str, params: Value) -> Result<Instance, StoreError> {
            let (workflow, id, t) = (workflow.to_string(), id.to_string(), self.now());
            self.write(move |d, c, n| create_instances(d, c, n, &workflow, vec![NewInstance { id: Some(id), params }], "api", t)).map(|mut v| v.remove(0))
        }

        fn create(&self, id: &str, params: Value) -> Instance {
            self.create_in("flow", id, params).unwrap()
        }

        fn control(&self, id: &str, action: &str) -> Result<Instance, StoreError> {
            let (id, action, t) = (id.to_string(), action.to_string(), self.now());
            self.write(move |d, c, n| control(d, c, n, "flow", &id, &action, t))
        }

        /// Run what is due now, one instance after the other, as the
        /// scheduler would; how many were due.
        fn run_due(&self) -> usize {
            let (edge, now) = (self.edge.clone(), self.clock());
            self.rt.block_on(async move {
                let (node, t) = (edge.store.sync_node_id(), now());
                let keys = edge.store.with_data(|d| due(d, &node, t));
                for key in &keys {
                    run_instance(edge.clone(), key.clone(), now.clone()).await.unwrap();
                }
                keys.len()
            })
        }

        fn get(&self, id: &str) -> Instance {
            self.store.with_data(|d| find(d, &key_of("flow", id)).cloned()).expect("instance")
        }

        fn kv(&self, key: &str) -> Option<String> {
            self.kv.get_with_metadata(&self.ns, key).unwrap().map(|(b, _)| String::from_utf8_lossy(&b).into_owned())
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn step_named<'a>(inst: &'a Instance, name: &str) -> &'a Step {
        inst.steps.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no step {name} in {:?}", inst.steps))
    }

    /// An instance that is not in any store, for the pure transitions.
    fn loose(status: Status) -> Instance {
        Instance {
            workflow: "flow".into(),
            id: "i".into(),
            status,
            params: Value::Null,
            steps: Vec::new(),
            output: None,
            error: None,
            source: "api".into(),
            failures: 0,
            executions: 0,
            wake_ms: 0,
            lease_node: String::new(),
            lease_until_ms: 0,
            created_ms: T0,
            started_ms: T0,
            ended_ms: 0,
            modified_ms: T0,
            sync: SyncMeta::default(),
        }
    }

    fn done_step(name: &str, result: Value) -> Outcome {
        Outcome::Step { name: name.into(), ok: true, result, error: None, non_retryable: false, config: Value::Null, ms: 1.0 }
    }

    #[test]
    fn step_results_are_stored_and_a_completed_step_is_not_run_again_when_run_replays() {
        let rig = Rig::new("Counter");
        rig.create("c1", json!({ "x": 7 }));
        assert_eq!(rig.run_due(), 1);
        let i = rig.get("c1");
        assert_eq!(i.status, Status::Complete, "{i:?}");
        assert_eq!(i.output, Some(json!({ "first": { "n": 1, "x": 7 }, "second": 2, "id": "c1" })));
        assert_eq!(step_named(&i, "count").result, Some(json!({ "n": 1, "x": 7 })));
        assert_eq!((step_named(&i, "count").attempts, step_named(&i, "double").attempts), (1, 1));
        // three executions (two steps, then the end), each replaying run from
        // the top, while the step's own callback ran once
        assert_eq!(i.executions, 3);
        assert_eq!(rig.kv("replays").as_deref(), Some("3"));
        assert_eq!(rig.kv("runs").as_deref(), Some("1"));
        assert!(i.lease_node.is_empty() && i.ended_ms == T0);
        assert_eq!(rig.run_due(), 0);
        // the stored results survive the store being opened again
        let reopened = Store::open(&rig.dir.join("s.json"), vec![]).unwrap();
        assert_eq!(reopened.with_data(|d| find(d, "flow/c1").cloned()), Some(i.clone()));
        // shown with the steps, and without what flows through them to a viewer
        let shown = instance_view(&i, false);
        assert_eq!((shown["status"].clone(), shown["success"].clone()), (json!("complete"), json!(true)));
        assert_eq!(shown["steps"][0]["output"], json!({ "n": 1, "x": 7 }));
        let hidden = instance_view(&i, true);
        assert_eq!((hidden["params"].clone(), hidden["output"].clone(), hidden["steps"][0]["output"].clone()), (Value::Null, Value::Null, Value::Null));
    }

    #[test]
    fn restart_forgets_the_steps_and_runs_the_callbacks_again() {
        let rig = Rig::new("Counter");
        rig.create("c1", json!({ "x": 1 }));
        rig.run_due();
        let restarted = rig.control("c1", "restart").unwrap();
        assert_eq!((restarted.status, restarted.steps.len(), restarted.output.clone(), restarted.executions), (Status::Queued, 0, None, 0));
        assert_eq!(rig.run_due(), 1);
        let i = rig.get("c1");
        assert_eq!(i.status, Status::Complete);
        assert_eq!(i.output.unwrap()["first"]["n"], json!(2));
        assert_eq!(rig.kv("runs").as_deref(), Some("2"));
    }

    #[test]
    fn a_failing_step_is_retried_with_its_backoff_and_counts_its_attempts() {
        let rig = Rig::new("Flaky");
        rig.create("a", json!({}));
        rig.create("b", json!({ "fatal": true }));
        assert_eq!(rig.run_due(), 2);

        // a NonRetryableError is not retried, and run does not catch it
        let b = rig.get("b");
        assert_eq!(b.status, Status::Errored);
        assert_eq!(b.error, Some(ErrorInfo { name: "NonRetryableError".into(), message: "stop now".into() }));
        assert_eq!((step_named(&b, "fatal").attempts, step_named(&b, "fatal").state), (1, StepState::Failed));

        // the first attempt failed: the second waits 10 seconds
        let a = rig.get("a");
        let flaky = step_named(&a, "flaky");
        assert_eq!((a.status, a.wake_ms), (Status::Waiting, T0 + 10_000));
        assert_eq!((flaky.state, flaky.attempts, flaky.error.as_ref().unwrap().message.as_str()), (StepState::Retrying, 1, "try 1"));
        assert!(a.lease_node.is_empty());
        rig.set_time(T0 + 9_999);
        assert_eq!(rig.run_due(), 0);

        // then exponentially longer: 20 seconds before the third
        rig.set_time(T0 + 10_000);
        assert_eq!(rig.run_due(), 1);
        let a = rig.get("a");
        assert_eq!((step_named(&a, "flaky").attempts, a.wake_ms), (2, T0 + 30_000));
        assert_eq!(step_named(&a, "flaky").error.as_ref().unwrap().message, "try 2");

        // the third works; the next step fails and waits its constant second
        rig.set_time(T0 + 30_000);
        assert_eq!(rig.run_due(), 1);
        let a = rig.get("a");
        assert_eq!((step_named(&a, "flaky").state, step_named(&a, "flaky").result.clone()), (StepState::Complete, Some(json!(3))));
        assert_eq!((step_named(&a, "hopeless").attempts, a.wake_ms), (1, T0 + 31_000));

        // its one retry spent, the step's error is thrown into run, which catches it
        rig.set_time(T0 + 31_000);
        assert_eq!(rig.run_due(), 1);
        let a = rig.get("a");
        let hopeless = step_named(&a, "hopeless");
        assert_eq!((hopeless.state, hopeless.attempts), (StepState::Failed, 2));
        assert_eq!(a.status, Status::Complete);
        assert_eq!(a.output, Some(json!({ "got": 3, "caught": "TypeError: never works" })));
    }

    #[test]
    fn sleeps_suspend_the_instance_until_the_clock_reaches_the_wake_time() {
        let rig = Rig::new("Sleeper");
        rig.create("s", json!({ "until": T0 + 2 * HOUR }));
        rig.run_due();
        let i = rig.get("s");
        assert_eq!((i.status, i.wake_ms), (Status::Waiting, T0 + HOUR));
        assert_eq!((step_named(&i, "nap").state, step_named(&i, "nap").kind), (StepState::Sleeping, StepKind::Sleep));
        assert!(i.steps.iter().all(|s| s.name != "after") && rig.kv("after").is_none());

        rig.set_time(T0 + HOUR - 1);
        assert_eq!(rig.run_due(), 0);
        rig.set_time(T0 + HOUR);
        assert_eq!(rig.run_due(), 1);
        let i = rig.get("s");
        assert_eq!(step_named(&i, "nap").state, StepState::Complete);
        assert_eq!(rig.kv("after").as_deref(), Some("1"));
        // sleepUntil the date in the params
        assert_eq!((i.status, i.wake_ms), (Status::Waiting, T0 + 2 * HOUR));

        rig.set_time(T0 + 2 * HOUR);
        assert_eq!(rig.run_due(), 1);
        let i = rig.get("s");
        assert_eq!((i.status, i.output.clone()), (Status::Complete, Some(json!("woke"))));
        // a sleep of 0 is over at once
        assert_eq!(step_named(&i, "zero").state, StepState::Complete);
        assert_eq!(i.steps.len(), 5);
    }

    #[test]
    fn pause_resume_and_terminate_hold_stop_and_go_on_as_asked() {
        let rig = Rig::new("Sleeper");
        rig.create("p", json!({ "until": T0 + 2 * HOUR }));
        rig.run_due();
        assert_eq!(rig.control("p", "pause").unwrap().status, Status::Paused);
        assert!(matches!(rig.control("p", "pause"), Err(StoreError::Invalid(m)) if m.contains("paused")));
        rig.set_time(T0 + 3 * HOUR);
        assert_eq!(rig.run_due(), 0, "a paused instance does not run, though its sleep is over");
        assert_eq!(rig.control("p", "resume").unwrap().status, Status::Running);
        assert_eq!(rig.run_due(), 1);
        assert_eq!(rig.get("p").status, Status::Complete);
        for action in ["pause", "resume", "terminate"] {
            assert!(matches!(rig.control("p", action), Err(StoreError::Invalid(_))), "{action} on a complete instance");
        }

        // paused before it started: resumed to the queue
        rig.create("q", json!({ "until": T0 }));
        rig.control("q", "pause").unwrap();
        assert_eq!(rig.control("q", "resume").unwrap().status, Status::Queued);

        // paused while waiting for a later wake time: resumed to waiting
        rig.create("w", json!({ "until": T0 }));
        rig.control("q", "pause").unwrap();
        rig.run_due();
        rig.control("w", "pause").unwrap();
        assert_eq!(rig.control("w", "resume").unwrap().status, Status::Waiting);

        let t = rig.control("w", "terminate").unwrap();
        assert_eq!((t.status, t.ended_ms, t.wake_ms), (Status::Terminated, T0 + 3 * HOUR, 0));
        rig.set_time(T0 + 10 * HOUR);
        assert_eq!(rig.get("w").steps.len(), 2);
        rig.run_due();
        assert_eq!(rig.get("w").status, Status::Terminated);
        assert_eq!(rig.get("w").steps.len(), 2, "a terminated instance runs no more steps");
        assert!(matches!(rig.control("w", "terminate"), Err(StoreError::Invalid(_))));
        assert!(matches!(rig.control("w", "fly"), Err(StoreError::Invalid(_))));
        assert!(matches!(rig.control("nope", "pause"), Err(StoreError::NotFound)));
        assert_eq!(rig.control("w", "restart").unwrap().status, Status::Queued);
    }

    #[test]
    fn a_paused_instance_keeps_what_a_running_execution_did_and_stays_paused() {
        let mut i = loose(Status::Paused);
        advance(&mut i, Ok(done_step("s", json!(1))), T0);
        assert_eq!((i.status, i.steps[0].state), (Status::Paused, StepState::Complete));
        advance(&mut i, Ok(Outcome::Complete { output: json!("end") }), T0);
        assert_eq!(i.status, Status::Complete, "an execution that finished it still finishes it");
    }

    #[test]
    fn an_execution_that_fails_as_a_whole_is_tried_again_and_then_errors_the_instance() {
        let rig = Rig::new("Stuck");
        rig.create("x", Value::Null);
        rig.run_due();
        let i = rig.get("x");
        assert_eq!((i.status, i.failures, i.wake_ms), (Status::Waiting, 1, T0 + 10_000));
        rig.set_time(T0 + 10_000);
        rig.run_due();
        assert_eq!((rig.get("x").failures, rig.get("x").wake_ms), (2, T0 + 30_000));
        rig.set_time(T0 + 30_000);
        rig.run_due();
        let i = rig.get("x");
        assert_eq!(i.status, Status::Errored);
        assert!(i.error.unwrap().message.contains("3 executions in a row failed"));

        // a class the script does not export errors the instance at once
        rig.rt.block_on(put(&rig.store, &Reach::All, "other", json!({ "script_name": "wf", "class_name": "Missing" }))).unwrap();
        rig.create_in("other", "m", Value::Null).unwrap();
        rig.run_due();
        let m = rig.store.with_data(|d| find(d, "other/m").cloned()).unwrap();
        assert_eq!(m.status, Status::Errored);
        assert!(m.error.unwrap().message.contains("exports no class named Missing"));
    }

    #[test]
    fn a_step_result_over_the_size_limit_fails_the_step_without_retrying() {
        let rig = Rig::new("Big");
        rig.create("big", Value::Null);
        rig.run_due();
        let i = rig.get("big");
        assert_eq!(i.status, Status::Errored);
        assert!(i.error.as_ref().unwrap().message.contains(&format!("over the limit of {MAX_RESULT}")), "{:?}", i.error);
        assert_eq!((step_named(&i, "big").state, step_named(&i, "big").attempts), (StepState::Failed, 1));
        assert!(step_named(&i, "big").result.is_none());
    }

    #[test]
    fn instances_params_batches_and_ids_are_held_to_their_limits() {
        let rig = Rig::new("Counter");
        let t = rig.now();
        let batch = move |n: usize, id: fn(usize) -> Option<String>| {
            move |d: &mut Data, c: &HlcClock, node: &str| create_instances(d, c, node, "flow", (0..n).map(|k| NewInstance { id: id(k), params: Value::Null }).collect(), "api", t)
        };
        assert!(matches!(rig.write(batch(0, |_| None)), Err(StoreError::Invalid(_))));
        assert!(matches!(rig.write(batch(MAX_BATCH + 1, |_| None)), Err(StoreError::Invalid(_))));
        assert!(matches!(rig.create_in("flow", "p", json!("x".repeat(MAX_RESULT))), Err(StoreError::Invalid(m)) if m.contains("params")));
        let long = "a".repeat(101);
        for id in ["-starts-with-dash", "has space", "slash/inside", "", long.as_str()] {
            assert!(matches!(rig.create_in("flow", id, Value::Null), Err(StoreError::Invalid(_))), "{id:?}");
        }
        assert!(matches!(rig.create_in("nope", "x", Value::Null), Err(StoreError::NotFound)));
        // all or none: a batch naming an id twice makes nothing
        assert!(matches!(rig.write(batch(2, |_| Some("twice".into()))), Err(StoreError::Invalid(m)) if m.contains("twice")));
        assert_eq!(rig.store.with_data(|d| d.workflow_instances.len()), 0);

        // the per-workflow cap: finished instances make room, oldest first
        let made = rig.write(batch(MAX_INSTANCES_PER_WORKFLOW, |k| Some(format!("i{k}")))).unwrap();
        assert!(made.iter().all(|i| i.status == Status::Queued && i.source == "api"));
        assert!(matches!(rig.create_in("flow", "one-more", Value::Null), Err(StoreError::Conflict(_))));
        assert!(matches!(rig.create_in("flow", "i3", Value::Null), Err(StoreError::Conflict(m)) if m.contains("already exists")));
        rig.control("i3", "terminate").unwrap();
        rig.create("one-more", Value::Null);
        let ids: HashSet<String> = rig.store.with_data(|d| d.workflow_instances.iter().map(|i| i.id.clone()).collect());
        assert_eq!(ids.len(), MAX_INSTANCES_PER_WORKFLOW);
        assert!(ids.contains("one-more") && !ids.contains("i3"));
        assert!(rig.store.with_data(|d| d.tombstones.workflow_instances.contains_key("flow/i3")));

        // the cap on all workflows together
        rig.rt.block_on(put(&rig.store, &Reach::All, "flow2", json!({ "script_name": "wf", "class_name": "Counter" }))).unwrap();
        rig.rt.block_on(put(&rig.store, &Reach::All, "flow3", json!({ "script_name": "wf", "class_name": "Counter" }))).unwrap();
        let t = rig.now();
        rig.write(move |d, c, n| create_instances(d, c, n, "flow2", (0..MAX_INSTANCES_PER_WORKFLOW).map(|_| NewInstance::default()).collect(), "api", t)).unwrap();
        assert!(matches!(rig.create_in("flow3", "x", Value::Null), Err(StoreError::Conflict(m)) if m.contains("all workflows together")));

        // it is each account's own: another's instances neither stand in the way nor go for it
        let alice = Some("alice".to_string());
        let of_alice = alice.clone();
        rig.write(move |d, c, n| {
            let mut w = d.workers.iter().find(|w| w.name == "wf").cloned().unwrap();
            (w.name, w.owner) = ("alices".into(), of_alice);
            d.workers.push(w);
            put_workflow(d, c, n, Some("alice"), "hers", &json!({ "script_name": "alices", "class_name": "Counter" }))
        })
        .unwrap();
        rig.control("one-more", "terminate").unwrap();
        rig.create_in("hers", "x", Value::Null).unwrap();
        assert_eq!(rig.store.with_data(|d| d.workflow_instances.len()), MAX_INSTANCES + 1);
        assert!(rig.store.with_data(|d| find(d, "flow/one-more").is_some()), "a finished one of somebody else stays");
        // nor does a user take a name that the administrators' Worker calls already
        let taken = rig.write(move |d, c, n| {
            d.workers.iter_mut().find(|w| w.name == "wf").unwrap().workflow_bindings.insert("LATER".into(), "later".into());
            put_workflow(d, c, n, alice.as_deref(), "later", &json!({ "script_name": "alices", "class_name": "Counter" }))
        });
        assert!(matches!(taken, Err(StoreError::Conflict(m)) if m.contains("taken")));
    }

    #[test]
    fn workflow_definitions_are_checked_and_capped() {
        let rig = Rig::new("Counter");
        for (name, body) in [
            ("Bad Name", json!({ "script_name": "wf", "class_name": "Counter" })),
            ("ok", json!({ "script_name": "missing", "class_name": "Counter" })),
            ("ok", json!({ "script_name": "wf", "class_name": "not an identifier" })),
            ("ok", json!({ "script_name": "wf" })),
            ("ok", json!("not an object")),
        ] {
            assert!(matches!(rig.rt.block_on(put(&rig.store, &Reach::All, name, body.clone())), Err(StoreError::Invalid(_))), "{name} {body}");
        }
        for k in 1..MAX_WORKFLOWS {
            rig.rt.block_on(put(&rig.store, &Reach::All, &format!("w{k}"), json!({ "script_name": "wf", "class_name": "Counter" }))).unwrap();
        }
        assert!(matches!(rig.rt.block_on(put(&rig.store, &Reach::All, "too-many", json!({ "script_name": "wf", "class_name": "Counter" }))), Err(StoreError::Conflict(_))));
        // changing one is not making one
        rig.rt.block_on(put(&rig.store, &Reach::All, "flow", json!({ "script_name": "wf", "class_name": "Flaky" }))).unwrap();
        // the script cannot go while a workflow runs it
        assert!(matches!(rig.rt.block_on(rig.store.delete_worker_async("wf")), Err(StoreError::Conflict(_))));
        rig.create("c", Value::Null);
        assert_eq!(rig.rt.block_on(delete(&rig.store, &Reach::All, "flow")).unwrap()["instances_deleted"], json!(1));
        assert!(rig.store.with_data(|d| d.workflow_instances.is_empty() && d.tombstones.workflows.contains_key("flow")));
        assert!(matches!(get(&rig.store, &Reach::All, "flow"), Err(StoreError::NotFound)));
    }

    #[test]
    fn steps_the_instance_size_outputs_and_sleeps_are_held_to_their_limits() {
        let mut i = loose(Status::Running);
        for k in 0..MAX_STEPS {
            advance(&mut i, Ok(done_step(&format!("s{k}"), json!(k))), T0);
        }
        assert_eq!((i.status, i.steps.len()), (Status::Running, MAX_STEPS));
        // a step already done may be reported again by a stale execution, and changes nothing
        advance(&mut i, Ok(done_step("s0", json!("other"))), T0);
        assert_eq!((i.status, i.steps[0].result.clone()), (Status::Running, Some(json!(0))));
        let mut sleepy = i.clone();
        advance(&mut i, Ok(done_step("one-too-many", json!(1))), T0);
        assert_eq!(i.status, Status::Errored);
        assert!(i.error.unwrap().message.contains(&format!("more than {MAX_STEPS} steps")));
        advance(&mut sleepy, Ok(Outcome::Sleep { name: "nap".into(), duration: json!(1000), until: None }), T0);
        assert_eq!(sleepy.status, Status::Errored);

        // every result fits, but together they would not
        let mut i = loose(Status::Running);
        let chunk = "y".repeat(30_000);
        let mut failed_at = None;
        for k in 0..6 {
            advance(&mut i, Ok(done_step(&format!("c{k}"), json!(chunk))), T0);
            if i.steps[k].state == StepState::Failed {
                failed_at = Some(k);
                break;
            }
        }
        assert_eq!(failed_at, Some(4));
        assert!(i.steps[4].error.as_ref().unwrap().message.contains("state would be over"));
        assert!(stored_len(&i) <= MAX_INSTANCE);

        let mut i = loose(Status::Running);
        advance(&mut i, Ok(Outcome::Complete { output: json!("z".repeat(MAX_RESULT)) }), T0);
        assert_eq!((i.status, i.output.clone()), (Status::Errored, None));

        for (duration, until) in [(json!("2 years"), None), (json!("soon"), None), (Value::Null, None), (Value::Null, Some(f64::NAN)), (Value::Null, Some((T0 + MAX_SLEEP_MS + 1) as f64))] {
            let mut i = loose(Status::Running);
            advance(&mut i, Ok(Outcome::Sleep { name: "nap".into(), duration: duration.clone(), until }), T0);
            assert_eq!(i.status, Status::Errored, "{duration} {until:?}");
        }
        let mut i = loose(Status::Running);
        advance(&mut i, Ok(done_step(&"n".repeat(MAX_STEP_NAME + 1), json!(1))), T0);
        assert_eq!(i.status, Status::Errored);
    }

    #[test]
    fn a_step_over_its_timeout_or_with_a_bad_config_fails_as_its_config_says() {
        let slow = |config: Value| Outcome::Step { name: "s".into(), ok: true, result: json!(1), error: None, non_retryable: false, config, ms: 1500.0 };
        // over the timeout: a failure like any other, retried while retries are left
        let mut i = loose(Status::Running);
        advance(&mut i, Ok(slow(json!({ "timeout": "1 second", "retries": { "limit": 1, "delay": 500 } }))), T0);
        assert_eq!((i.steps[0].state, i.wake_ms), (StepState::Retrying, T0 + 500));
        assert!(i.steps[0].error.as_ref().unwrap().message.contains("timeout"));
        advance(&mut i, Ok(slow(json!({ "timeout": "1 second", "retries": { "limit": 1, "delay": 500 } }))), T0 + 500);
        assert_eq!((i.steps[0].state, i.steps[0].attempts), (StepState::Failed, 2));
        // a config that cannot be read is not retried
        let mut i = loose(Status::Running);
        advance(&mut i, Ok(slow(json!({ "retries": { "backoff": "random" } }))), T0);
        assert_eq!(i.steps[0].state, StepState::Failed);
        assert!(i.steps[0].error.as_ref().unwrap().message.contains("invalid step config"));
        // an error message is cut to size
        let mut i = loose(Status::Running);
        let long = Outcome::Step {
            name: "s".into(),
            ok: false,
            result: Value::Null,
            error: Some(ErrorInfo { name: "Error".into(), message: "e".repeat(5000) }),
            non_retryable: true,
            config: Value::Null,
            ms: 0.0,
        };
        advance(&mut i, Ok(long), T0);
        assert_eq!(i.steps[0].error.as_ref().unwrap().message.len(), MAX_ERROR);
    }

    #[test]
    fn durations_configs_and_backoff_delays_are_read_as_cloudflare_writes_them() {
        for (v, ms) in [(json!(1500), 1500), (json!("10 seconds"), 10_000), (json!("1 hour"), HOUR), (json!("2 days"), 2 * DAY), (json!("1.5 minutes"), 90_000), (json!("1 WEEK"), 7 * DAY), (json!("3 ms"), 3)] {
            assert_eq!(duration_ms(&v), Ok(ms), "{v}");
        }
        for v in [json!(-1), json!("-1 seconds"), json!("ten seconds"), json!("10 parsecs"), json!("10"), json!(true), json!("1 2 seconds")] {
            assert!(duration_ms(&v).is_err(), "{v}");
        }
        assert_eq!(StepConfig::parse(&Value::Null), Ok(StepConfig::default()));
        assert_eq!(StepConfig::default(), StepConfig { limit: 5, delay_ms: 10_000, backoff: Backoff::Exponential, timeout_ms: 10 * MINUTE });
        for bad in [
            json!({ "retries": { "limit": MAX_RETRIES + 1 } }),
            json!({ "retries": { "limit": -1 } }),
            json!({ "retries": { "delay": "8 days" } }),
            json!({ "retries": { "backoff": "random" } }),
            json!({ "retries": 3 }),
            json!({ "timeout": 0 }),
            json!({ "timeout": "2 years" }),
            json!("fast"),
        ] {
            assert!(StepConfig::parse(&bad).is_err(), "{bad}");
        }
        let with = |backoff: &str| StepConfig::parse(&json!({ "retries": { "limit": 3, "delay": "10 seconds", "backoff": backoff } })).unwrap();
        let delays = |c: StepConfig| (1..=4).map(|n| c.delay_for(n) / 1000).collect::<Vec<_>>();
        assert_eq!(delays(with("constant")), [10, 10, 10, 10]);
        assert_eq!(delays(with("linear")), [10, 20, 30, 40]);
        assert_eq!(delays(with("exponential")), [10, 20, 40, 80]);
        assert_eq!(with("exponential").delay_for(60), MAX_DELAY_MS);
        assert_eq!(with("exponential").delay_for(u32::MAX), MAX_DELAY_MS);
    }

    #[test]
    fn only_the_node_holding_the_lease_runs_an_instance_until_the_lease_runs_out() {
        let rig = Rig::new("Counter");
        rig.create("l", Value::Null);
        let claimed = rig.write(|d, c, _| Ok(claim(d, c, "eu", "flow/l", T0))).unwrap().expect("claimed");
        assert_eq!((claimed.lease_node.as_str(), claimed.lease_until_ms, claimed.status), ("eu", T0 + LEASE_MS, Status::Running));
        // this node ("au") neither sees it as due nor may claim it or write its results
        assert_eq!(rig.run_due(), 0);
        assert_eq!(rig.kv("runs"), None);
        assert!(rig.write(|d, c, n| Ok(claim(d, c, n, "flow/l", T0 + 1))).unwrap().is_none());
        assert!(rig.write(|d, c, n| Ok(apply(d, c, n, "flow/l", Ok(done_step("count", json!(1))), T0 + 1))).unwrap().is_none());
        assert!(rig.get("l").steps.is_empty());

        // the holder's results go in and renew its lease
        let renewed = rig.write(|d, c, _| Ok(apply(d, c, "eu", "flow/l", Ok(done_step("count", json!({ "n": 9, "x": null }))), T0 + 1_000))).unwrap().unwrap();
        assert_eq!((renewed.lease_node.as_str(), renewed.lease_until_ms), ("eu", T0 + 1_000 + LEASE_MS));

        // its lease run out, another node takes over from the stored steps
        rig.set_time(T0 + 1_000 + LEASE_MS);
        assert_eq!(rig.run_due(), 1);
        let i = rig.get("l");
        assert_eq!(i.status, Status::Complete);
        assert_eq!(i.output.unwrap()["first"]["n"], json!(9));
        assert_eq!(rig.kv("runs"), None, "the step the other node did is not done again");
        // and what the old holder still reports is thrown away
        let late = Outcome::Error { error: ErrorInfo::new("Error", "late") };
        assert!(rig.write(move |d, c, _| Ok(apply(d, c, "eu", "flow/l", Ok(late), T0 + 2 * LEASE_MS))).unwrap().is_none());
        assert_eq!(rig.get("l").status, Status::Complete);

        // terminate and restart take the lease away from a running node
        rig.create("t", Value::Null);
        let now = rig.now();
        rig.write(move |d, c, _| Ok(claim(d, c, "eu", "flow/t", now))).unwrap().unwrap();
        rig.control("t", "restart").unwrap();
        assert!(rig.write(move |d, c, _| Ok(apply(d, c, "eu", "flow/t", Ok(done_step("count", json!(1))), now))).unwrap().is_none());
        assert!(rig.get("t").steps.is_empty() && rig.get("t").lease_node.is_empty());
    }

    #[test]
    fn a_worker_makes_and_controls_instances_through_its_binding_and_no_other() {
        let rig = Rig::new("Counter");
        rig.rt.block_on(put(&rig.store, &Reach::All, "other", json!({ "script_name": "wf", "class_name": "Counter" }))).unwrap();
        let one = |b: &str, w: &str| BTreeMap::from([(b.to_string(), w.to_string())]);
        for bad in [one("KV", "flow"), one("not ok", "flow"), one("FLOW", "Not Ok")] {
            assert!(matches!(rig.rt.block_on(set_bindings(&rig.store, &Reach::All, "wf", bad.clone())), Err(StoreError::Invalid(_))), "{bad:?}");
        }
        let many: BTreeMap<String, String> = (0..=MAX_BINDINGS).map(|k| (format!("F{k}"), "flow".to_string())).collect();
        assert!(matches!(rig.rt.block_on(set_bindings(&rig.store, &Reach::All, "wf", many)), Err(StoreError::Invalid(_))));
        assert!(matches!(rig.rt.block_on(set_bindings(&rig.store, &Reach::All, "missing", BTreeMap::new())), Err(StoreError::NotFound)));
        let script = rig.rt.block_on(set_bindings(&rig.store, &Reach::All, "wf", one("FLOW", "flow"))).unwrap();
        assert_eq!(script.workflow_bindings.get("FLOW").map(String::as_str), Some("flow"));

        let info = crate::workers::ReqInfo { method: "GET".into(), host: "w.example.com".into(), path: "/".into(), ssl: true, ..Default::default() };
        let snap = rig.store.snapshot();
        let script = snap.workers.get("wf").cloned().unwrap();
        let resp = rig.rt.block_on(crate::workers::run(rig.edge.clone(), snap, script, info, bytes::Bytes::new())).unwrap();
        let body = rig.rt.block_on(http_body_util::BodyExt::collect(resp.into_body())).unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["id"], json!("from-fetch"));
        assert_eq!(v["ids"][1], json!("second"));
        assert_eq!(v["ids"][0].as_str().unwrap().len(), 32);
        assert_eq!((v["status"].clone(), v["paused"].clone()), (json!("queued"), json!("paused")));
        assert!(v["missing"].as_str().unwrap().contains("no instance 'nope'"), "{v}");
        assert!(v["unbound"].as_str().unwrap().contains("unauthorized workflow binding"), "{v}");
        assert!(v["dup"].as_str().unwrap().contains("already exists"), "{v}");
        assert!(rig.store.with_data(|d| d.workflow_instances.iter().all(|i| i.workflow == "flow")));

        rig.run_due();
        let i = rig.get("from-fetch");
        assert_eq!((i.status, i.source.as_str()), (Status::Complete, "binding"));
        assert_eq!(i.output.unwrap()["first"]["x"], json!(5));
        assert_eq!(rig.get("second").status, Status::Complete);
    }

    #[test]
    fn finished_instances_are_dropped_after_the_retention_time() {
        let rig = Rig::new("Counter");
        rig.create("old", Value::Null);
        rig.create("live", Value::Null);
        rig.control("old", "terminate").unwrap();
        assert_eq!(rig.write(|d, c, n| Ok(prune_expired(d, c, n, T0 + RETENTION_MS - 1))).unwrap(), 0);
        assert_eq!(rig.write(|d, c, n| Ok(prune_expired(d, c, n, T0 + RETENTION_MS))).unwrap(), 1);
        let left: Vec<String> = rig.store.with_data(|d| d.workflow_instances.iter().map(|i| i.id.clone()).collect());
        assert_eq!(left, ["live"]);
        assert_eq!(list_instances(&rig.store, &Reach::All, "flow", Some("queued")).unwrap().len(), 1);
        assert!(matches!(list_instances(&rig.store, &Reach::All, "flow", Some("sleeping")), Err(StoreError::Invalid(_))));
    }
}
