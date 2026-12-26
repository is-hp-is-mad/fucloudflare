//! Warm isolates: a Worker's context kept, with the prelude and the script
//! already loaded, for the next invocation of the same script, and the
//! threads that keep them.
//!
//! Setting a context up is most of what an invocation costs: for the auth
//! Worker (200 KB) parsing and compiling the prelude and the script and
//! running the script's top level take some 40 to 55 ms of CPU, its handler
//! a few. Cloudflare keeps an isolate for many requests, and scripts are
//! written for that (module-level caches, a schema migrated once); so does
//! this, within these bounds:
//!
//! - A context is only ever reused for the same script: the same name,
//!   owner, source, bindings and CPU limit ([`Key`]). Two scripts never
//!   share anything.
//! - Only after an invocation that ended well: one that threw, timed out on
//!   the CPU or left its budget short ([`super::cpu::reusable`]) drops its
//!   context, and so the half-done state it left. A successful one has run
//!   its job queue to the end, so no promise job of one request is left to
//!   run inside the next with that request's host state.
//! - Host-side bodies are numbered on from one invocation to the next
//!   (`next_body`), so a `Response` a script kept from an earlier request
//!   reads nothing of a later one (its body is gone: "unknown body").
//! - A context lives on the thread that made it (Boa's garbage collector is
//!   per thread), so invocations run on a few threads of their own, and one
//!   for a script goes to a thread that has it warm when one is idle.
//! - Few are kept: at most [`PER_THREAD`] on a thread and [`cap`] in all
//!   (each holds some 5 to 10 MB for a script the size of the auth
//!   Worker), the least recently used going first; a thread with nothing to
//!   do for [`IDLE_EXIT`] ends and frees what it held. `FUCF_WARM_WORKERS=0`
//!   turns keeping off.
//!
//! What a script leaves in its globals is seen by its next invocation, as on
//! Cloudflare; what it should not keep it must not put there.

use super::cpu::Meter;
use boa_engine::Context;
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Contexts one thread keeps.
const PER_THREAD: usize = 2;
/// How long a thread waits for work before it ends.
const IDLE_EXIT: Duration = Duration::from_secs(300);
/// A kept context unused for this long is dropped when its thread next runs.
const UNUSED_DROP: Duration = Duration::from_secs(600);

/// What makes two invocations the same script: a digest of the name, owner,
/// CPU limit, bindings (the `env` the prelude is handed) and source.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Key([u8; 32]);

impl Key {
    pub(super) fn new(name: &str, owner: Option<&str>, cpu_ms: u64, env: &str, source: &str) -> Key {
        let mut d = ring::digest::Context::new(&ring::digest::SHA256);
        for part in [name.as_bytes(), owner.unwrap_or("\0").as_bytes(), &cpu_ms.to_le_bytes(), env.as_bytes(), source.as_bytes()] {
            d.update(&(part.len() as u64).to_le_bytes());
            d.update(part);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(d.finish().as_ref());
        Key(out)
    }
}

/// A context with the prelude and a script loaded.
pub(super) struct Isolate {
    pub ctx: Context,
    pub meter: Meter,
    /// What the loop of `invoke` calls (crate::workers::ops).
    pub hooks: boa_engine::JsObject,
    /// The number the first host-side body of the next invocation gets.
    pub next_body: usize,
    /// What it held when it was put away (crate::workers::mem).
    pub holds: i64,
}

struct Kept {
    key: Key,
    isolate: Option<Isolate>,
    used: Instant,
}

/// How many contexts are kept, on all threads.
static KEPT: AtomicUsize = AtomicUsize::new(0);

impl Drop for Kept {
    fn drop(&mut self) {
        KEPT.fetch_sub(1, Ordering::Relaxed);
    }
}

thread_local! {
    static WARM: RefCell<Vec<Kept>> = const { RefCell::new(Vec::new()) };
}

/// How many contexts may be kept in all: `FUCF_WARM_WORKERS`, else one for
/// every 96 MB of the process's memory limit, 2 to 8.
pub(super) fn cap() -> usize {
    static CAP: LazyLock<usize> = LazyLock::new(|| {
        // the tests run many scripts side by side in one process
        if cfg!(test) {
            return 64;
        }
        if let Some(n) = std::env::var("FUCF_WARM_WORKERS").ok().and_then(|v| v.trim().parse::<usize>().ok()) {
            return n.min(64);
        }
        cap_for(crate::memlimit::own_limit())
    });
    *CAP
}

fn cap_for(limit: Option<u64>) -> usize {
    match limit {
        Some(bytes) => usize::try_from(bytes / (96 << 20)).unwrap_or(8).clamp(2, 8),
        None => 8,
    }
}

/// The kept context for `key` on this thread, taken out (it is put back
/// with [`keep`] once the invocation ended well).
pub(super) fn take(key: &Key) -> Option<Isolate> {
    WARM.with_borrow_mut(|warm| {
        let now = Instant::now();
        warm.retain(|k| now.duration_since(k.used) < UNUSED_DROP);
        let at = warm.iter().position(|k| &k.key == key)?;
        // the `Kept` is counted out as it drops; the isolate leaves it first
        warm.swap_remove(at).isolate.take()
    })
}

/// Keep `isolate` on this thread for the next invocation of `key`, if there
/// is room: on this thread the least recently used goes first, beyond the
/// cap in all the context is dropped.
pub(super) fn keep(key: Key, isolate: Isolate) {
    WARM.with_borrow_mut(|warm| {
        if warm.len() >= PER_THREAD {
            if let Some(oldest) = warm.iter().enumerate().min_by_key(|(_, k)| k.used).map(|(i, _)| i) {
                warm.swap_remove(oldest);
            }
        }
        if KEPT.fetch_add(1, Ordering::Relaxed) >= cap() {
            KEPT.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        warm.push(Kept { key, isolate: Some(isolate), used: Instant::now() });
    })
}

/// The scripts this thread keeps warm.
fn warm_keys() -> Vec<Key> {
    WARM.with_borrow(|warm| warm.iter().map(|k| k.key.clone()).collect())
}

type Job = Box<dyn FnOnce() + Send + 'static>;

struct Idle {
    id: u64,
    tx: mpsc::Sender<Job>,
    keys: Vec<Key>,
}

struct Pool {
    idle: Mutex<Vec<Idle>>,
    next_id: AtomicUsize,
}

static POOL: LazyLock<Pool> = LazyLock::new(|| Pool { idle: Mutex::new(Vec::new()), next_id: AtomicUsize::new(0) });

/// Run `job` on a worker thread: one idle that keeps `key` warm, else the
/// idle one that keeps the fewest, else a new one. The callers' own limit on
/// concurrent invocations bounds how many threads there are.
pub(super) fn run(key: Option<&Key>, job: Job) {
    let picked = {
        let mut idle = POOL.idle.lock().unwrap_or_else(|e| e.into_inner());
        let warm = key.and_then(|key| idle.iter().rposition(|t| t.keys.contains(key)));
        let at = warm.or_else(|| idle.iter().enumerate().rev().min_by_key(|(_, t)| t.keys.len()).map(|(i, _)| i));
        at.map(|i| idle.remove(i))
    };
    let job = match picked {
        Some(thread) => match thread.tx.send(job) {
            Ok(()) => return,
            // the thread is gone (it panicked outside a job): a new one
            Err(mpsc::SendError(job)) => job,
        },
        None => job,
    };
    let (tx, rx) = mpsc::channel::<Job>();
    let id = POOL.next_id.fetch_add(1, Ordering::Relaxed) as u64;
    let _ = tx.send(job);
    let spawned = std::thread::Builder::new().name("fucf-worker".into()).stack_size(STACK).spawn(move || thread_main(id, tx, rx));
    if let Err(e) = spawned {
        tracing::error!("cannot start a worker thread: {e}");
    }
}

/// The stack of a thread that parses and runs scripts. The parser needs up to
/// 60 KiB for each thing inside another, and a stack that overflows takes the
/// whole process with it. (It is only taken from memory as it is used.)
const STACK: usize = if cfg!(debug_assertions) { 512 << 20 } else { 32 << 20 };
/// What of it the engine may use before a script is refused as nested too
/// deeply; the rest is for what walks the parser's tree afterwards.
const STACK_ALLOWED: usize = STACK / 8 * 5;

/// Run `f`, which parses or runs a script, on a thread with such a stack.
pub(super) fn on_a_deep_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Result<T, String> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().name("fucf-script".into()).stack_size(STACK).spawn_scoped(scope, || {
            boa_engine::parser::nesting::allow(STACK_ALLOWED);
            f()
        });
        thread.map_err(|e| format!("cannot start a thread: {e}"))?.join().map_err(|panic| super::cpu::exceeded_in(&*panic).unwrap_or("the script could not be run").to_string())
    })
}

fn thread_main(id: u64, tx: mpsc::Sender<Job>, rx: mpsc::Receiver<Job>) {
    boa_engine::parser::nesting::allow(STACK_ALLOWED);
    loop {
        match rx.recv_timeout(IDLE_EXIT) {
            Ok(job) => {
                // a panic drops the job (and the context it had taken out); the thread goes on
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                let mut idle = POOL.idle.lock().unwrap_or_else(|e| e.into_inner());
                idle.push(Idle { id, tx: tx.clone(), keys: warm_keys() });
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let mut idle = POOL.idle.lock().unwrap_or_else(|e| e.into_inner());
                // still listed as idle: nobody is about to hand it work, so it ends
                // (else a job is on its way, sent after it was taken off the list)
                if let Some(at) = idle.iter().position(|t| t.id == id) {
                    idle.remove(at);
                    return;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cap_follows_the_memory_limit() {
        assert_eq!(cap_for(None), 8);
        assert_eq!(cap_for(Some(260 << 20)), 2);
        assert_eq!(cap_for(Some(450 << 20)), 4);
        assert_eq!(cap_for(Some(900 << 20)), 8);
        assert_eq!(cap_for(Some(64 << 20)), 2);
    }

    #[test]
    fn keys_tell_scripts_apart() {
        let k = |name, owner, ms, env, src| Key::new(name, owner, ms, env, src);
        let a = k("a", None, 50, "{}", "x");
        assert_eq!(a, k("a", None, 50, "{}", "x"));
        assert_ne!(a, k("b", None, 50, "{}", "x"));
        assert_ne!(a, k("a", Some("u1"), 50, "{}", "x"));
        assert_ne!(a, k("a", None, 60, "{}", "x"));
        assert_ne!(a, k("a", None, 50, "{\"k\":1}", "x"));
        assert_ne!(a, k("a", None, 50, "{}", "y"));
        // the parts are length-prefixed: moving a byte from one to the next is another key
        assert_ne!(k("ab", None, 50, "{}", "x"), k("a", Some("b"), 50, "{}", "x"));
    }

    #[test]
    fn jobs_run_and_threads_are_reused() {
        let (tx, rx) = mpsc::channel();
        for i in 0..4 {
            let tx = tx.clone();
            run(None, Box::new(move || tx.send((i, std::thread::current().name().map(str::to_string))).unwrap()));
            let (n, name) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(n, i);
            assert_eq!(name.as_deref(), Some("fucf-worker"));
        }
        // a job that panics does not take its thread's next job with it
        run(None, Box::new(|| panic!("boom")));
        let tx2 = tx.clone();
        run(None, Box::new(move || tx2.send((9, None)).unwrap()));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().0, 9);
    }
}
