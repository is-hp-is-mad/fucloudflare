//! The CPU limit of one invocation of a Worker or a snippet.
//!
//! Boa has no way to interrupt a script from the outside: a loop that never
//! ends keeps its thread for good, and the wall-clock timeout of an
//! invocation only stops waiting for it. Two things stop a script here
//! instead, both from inside the engine:
//!
//! - The CPU time of the thread, read where the runtime gets control back:
//!   every [`YIELD_EVERY`] cycles of the top-level code and of the handler's
//!   first, synchronous part (Boa's budgeted evaluation), and before every
//!   promise job (the code after each `await`). Time spent waiting for a
//!   subrequest, KV or D1 is not CPU time and does not count.
//! - An instruction budget (Boa's `fuzz` feature, the one place the engine
//!   counts every instruction it runs, the callbacks that built-ins such as
//!   `Array.prototype.map` call included): [`instructions`] for the CPU
//!   time, at [`instructions_per_ms`]. It stops code the clock never gets to
//!   look at, such as a loop inside one promise job.
//!
//! Either way the engine throws an error no `try` can catch and the
//! invocation ends with "exceeded the CPU time limit"; the thread is free
//! again at once. The prelude a context is set up with is the runtime's
//! work and counts against neither: [`cost_of`] measures its instructions
//! once for the budget, and [`Meter::restart`] starts the clock after it.
//! Instructions are a rough measure: a plain loop runs some
//! 300,000 of them in a millisecond of a release build, code that spends its
//! time in built-ins (`JSON.parse`, regular expressions) far fewer. So a
//! script of simple instructions may be stopped before it has spent all of
//! its CPU time, and one that lives in built-ins only inside one promise job
//! may spend more than it; time inside a single built-in call is not counted
//! at all, which the loop and size limits of the runtime bound.

use boa_engine::context::ContextBuilder;
use boa_engine::job::{Job, JobExecutor, PromiseJob, SimpleJobExecutor};
use boa_engine::{Context, EngineError, JsError, JsResult, Script, Source};
use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;
use std::sync::LazyLock;
use std::task::Poll;
use std::time::Duration;

/// What an invocation stopped by its CPU limit answers.
pub const EXCEEDED: &str = "exceeded the CPU time limit";

/// Cycles of budgeted evaluation between two looks at the clock.
const YIELD_EVERY: u32 = 4096;

/// Instructions that count as one millisecond of CPU unless the
/// environment variable `FUCF_INSTRUCTIONS_PER_MS` says otherwise (for
/// hardware much faster or slower than usual).
pub const INSTRUCTIONS_PER_MS: u64 = 50_000;

/// The instructions per millisecond in effect.
pub fn instructions_per_ms() -> u64 {
    static PER_MS: LazyLock<u64> = LazyLock::new(|| {
        std::env::var("FUCF_INSTRUCTIONS_PER_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|n| (1_000..=10_000_000).contains(n))
            .unwrap_or(INSTRUCTIONS_PER_MS)
    });
    *PER_MS
}

/// The instruction budget of an invocation that may spend `ms` of CPU.
pub fn instructions(ms: u64) -> usize {
    usize::try_from(ms.max(1).saturating_mul(instructions_per_ms())).unwrap_or(usize::MAX)
}

/// The CPU time the current thread has spent so far.
#[cfg(unix)]
fn thread_cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a pointer to a
    // live, properly aligned local and keeps no reference to it.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } != 0 {
        return Duration::ZERO;
    }
    Duration::new(u64::try_from(ts.tv_sec).unwrap_or(0), u32::try_from(ts.tv_nsec).unwrap_or(0))
}

/// Without a per-thread CPU clock, the time since the process started
/// stands in for it (an invocation runs start to end on one thread, so
/// only waiting is counted too).
#[cfg(not(unix))]
fn thread_cpu() -> Duration {
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    START.elapsed()
}

/// The CPU an invocation may still spend, on the thread it runs on. Clones
/// share one start, so the job queue sees a [`Meter::restart`] too.
#[derive(Debug, Clone)]
pub struct Meter {
    start: Rc<Cell<Duration>>,
    limit: Duration,
}

impl Meter {
    /// Start counting `ms` of CPU on the current thread.
    pub fn start(ms: u64) -> Meter {
        Meter { start: Rc::new(Cell::new(thread_cpu())), limit: Duration::from_millis(ms.max(1)) }
    }

    /// Count from now on: the prelude a context is set up with is the
    /// runtime's work, not the script's, and does not count.
    pub fn restart(&self) {
        self.start.set(thread_cpu());
    }

    /// Whether the limit is spent.
    pub fn over(&self) -> bool {
        thread_cpu().saturating_sub(self.start.get()) > self.limit
    }

    /// The error that ends the invocation once the limit is spent: the
    /// engine's own, which no `try` catches.
    fn check(&self) -> JsResult<()> {
        if self.over() {
            return Err(EngineError::NoInstructionsRemain.into());
        }
        Ok(())
    }
}

/// Whether `e` is the end of an invocation that spent its CPU limit.
pub fn is_exceeded(e: &JsError) -> bool {
    matches!(e.as_engine(), Some(EngineError::NoInstructionsRemain))
}

/// Whether `ctx` spent its whole instruction budget. Boa resumes an async
/// function after an `await` inside a callback that drops whatever the rest
/// of the function ended with, the engine's own error included: a function
/// that ran out of instructions there neither returns nor throws, and the
/// job queue ends as if nothing happened. The empty budget is what is left
/// to tell.
pub fn ran_out(ctx: &Context) -> bool {
    ctx.instructions_remaining() == 0
}

/// Boa's own job queue, with a look at the meter before every promise job.
struct MeteredJobs {
    inner: Rc<SimpleJobExecutor>,
    meter: Meter,
}

impl JobExecutor for MeteredJobs {
    fn enqueue_job(self: Rc<Self>, job: Job, context: &mut Context) {
        let job = match job {
            Job::PromiseJob(job) => {
                let meter = self.meter.clone();
                Job::PromiseJob(PromiseJob::new(move |ctx| {
                    meter.check()?;
                    job.call(ctx)
                }))
            }
            other => other,
        };
        self.inner.clone().enqueue_job(job, context);
    }

    fn run_jobs(self: Rc<Self>, context: &mut Context) -> JsResult<()> {
        self.inner.clone().run_jobs(context)
    }
}

/// A fresh context that may spend `meter` worth of CPU, `ms` milliseconds
/// of it as instructions, plus `setup` instructions for the prelude it is
/// set up with (see [`cost_of`]). Every context that runs code must come
/// from here: with the `fuzz` feature a context built any other way has a
/// budget of nothing and fails on its first instruction.
pub fn context(ms: u64, setup: usize, meter: &Meter) -> Result<Context, String> {
    build(instructions(ms).saturating_add(setup), meter)
}

fn build(budget: usize, meter: &Meter) -> Result<Context, String> {
    let jobs = Rc::new(MeteredJobs { inner: Rc::new(SimpleJobExecutor::new()), meter: meter.clone() });
    ContextBuilder::new()
        .instructions_remaining(budget)
        .job_executor(jobs)
        .build()
        .map_err(|e| format!("the script context did not build: {e}"))
}

/// The instructions `setup` spends on a fresh context: what setting up a
/// context with a prelude costs, measured once and added to the budget of
/// every invocation, so that a script's budget is its own. Nothing when
/// `setup` fails; the invocation that runs it for real reports why.
pub fn cost_of(setup: impl FnOnce(&mut Context, &Meter) -> Result<(), String>) -> usize {
    const PLENTY: usize = usize::MAX / 2;
    let meter = Meter::start(u64::MAX / 2);
    let Ok(mut ctx) = build(PLENTY, &meter) else { return 0 };
    match setup(&mut ctx, &meter) {
        Ok(()) => PLENTY.saturating_sub(ctx.instructions_remaining()),
        Err(_) => 0,
    }
}

/// Evaluate `code` in `ctx`, looking at the meter every [`YIELD_EVERY`]
/// cycles. A run stopped this way leaves the context half-way through, so
/// the caller drops it after an `Err`.
pub fn evaluate(ctx: &mut Context, code: &str, meter: &Meter) -> JsResult<()> {
    let script = Script::parse(Source::from_bytes(code), None, ctx)?;
    let mut run = std::pin::pin!(script.evaluate_async_with_budget(ctx, YIELD_EVERY));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        match run.as_mut().poll(&mut cx) {
            Poll::Ready(result) => return result.map(|_| ()),
            Poll::Pending => meter.check()?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_is_not_cpu_time_and_computing_is() {
        let meter = Meter::start(20);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!meter.over(), "a thread that sleeps spends no CPU");
        let started = std::time::Instant::now();
        let mut n = 0u64;
        while !meter.over() {
            n = std::hint::black_box(n.wrapping_add(1));
            assert!(started.elapsed() < Duration::from_secs(10), "the meter never ran out");
        }
    }

    #[test]
    fn a_restarted_meter_counts_from_the_restart() {
        let meter = Meter::start(5);
        let shared = meter.clone();
        let started = std::time::Instant::now();
        while !meter.over() {
            assert!(started.elapsed() < Duration::from_secs(10), "the meter never ran out");
        }
        shared.restart();
        assert!(!meter.over(), "a clone restarts the meter it was cloned from");
    }

    #[test]
    fn what_setting_up_costs_is_counted_once_and_given_back() {
        let cost = cost_of(|ctx, meter| evaluate(ctx, "let n = 0; for (let i = 0; i < 1000; i++) n += i;", meter).map_err(|e| e.to_string()));
        assert!(cost > 1000, "a loop of a thousand rounds costs more than a thousand instructions, not {cost}");
        assert_eq!(cost_of(|_, _| Err("no".into())), 0);
        let meter = Meter::start(1);
        let ctx = context(1, cost, &meter).unwrap();
        assert_eq!(ctx.instructions_remaining(), instructions(1) + cost);
    }

    #[test]
    fn a_budget_is_never_nothing() {
        assert_eq!(instructions(0), instructions(1));
        assert!(instructions(50) < instructions(30_000));
    }
}
