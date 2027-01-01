//! What the scripts of this thread hold of the process's memory.
//!
//! jemalloc counts for every thread what it allocates and what it gives
//! back; a script runs on one thread from start to end (crate::workers::
//! isolate), so the difference is what its context holds, whatever that is
//! made of: objects, texts, buffers. What is allocated on one thread and
//! given back on another would count wrong for ever: what a script hands to
//! the runtime's threads, and gets from them, is counted out here
//! ([`called`], [`apart`]).

use boa_engine::object::builtins::JsArrayBuffer;
use boa_engine::string::JsStrVariant;
use boa_engine::{Context, JsResult, JsValue};
use std::cell::Cell;
use std::sync::LazyLock;

thread_local! {
    /// Allocated or given back on this thread, but not the script's.
    static APART: Cell<i64> = const { Cell::new(0) };
    static STOPPED: Cell<bool> = const { Cell::new(false) };
}

/// What one Worker may hold: Cloudflare's 128 MB are for V8, which needs a
/// third or a quarter of what this engine needs for the same things. On a
/// node with little memory it is a third of what the process may have. What
/// all of them may hold together is [`super::room`]'s to say.
pub fn limit() -> i64 {
    static LIMIT: LazyLock<i64> = LazyLock::new(|| limit_for(crate::memlimit::own_limit()));
    *LIMIT
}

const MOST: i64 = 512 << 20;
const LEAST: i64 = 128 << 20;

fn limit_for(process: Option<u64>) -> i64 {
    process.map_or(MOST, |n| i64::try_from(n / 3).unwrap_or(MOST).clamp(LEAST, MOST))
}

/// Allocated on this thread and not given back on it.
#[cfg(target_os = "linux")]
fn net() -> i64 {
    use tikv_jemalloc_ctl::thread::{allocatedp, deallocatedp, ThreadLocal};
    thread_local! {
        static COUNTS: Option<(ThreadLocal<u64>, ThreadLocal<u64>)> = allocatedp::read().ok().zip(deallocatedp::read().ok());
    }
    COUNTS.with(|c| c.as_ref().map_or(0, |(a, d)| a.get().wrapping_sub(d.get()) as i64))
}

/// (without jemalloc nothing is counted, and nothing is limited)
#[cfg(not(target_os = "linux"))]
fn net() -> i64 {
    0
}

/// What the scripts of this thread hold.
pub fn held() -> i64 {
    net() - APART.get()
}

/// Run `f`; what it allocates and gives back is not the script's.
pub fn apart<T>(f: impl FnOnce() -> T) -> T {
    let before = net();
    let out = f();
    APART.set(APART.get() + net() - before);
    out
}

type Native = fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>;

/// Call a host function that hands what it is given to other threads, or
/// answers with what comes from them: only its answer is the script's.
pub fn called(f: Native, this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let before = net();
    let out = f(this, args, ctx);
    let answer = out.as_ref().map_or(0, size);
    APART.set(APART.get() + net() - before - answer);
    out
}

fn size(v: &JsValue) -> i64 {
    // (a text has a head before it)
    const HEAD: usize = 24;
    let n = if let Some(s) = v.as_string() {
        HEAD + match s.as_str().variant() {
            JsStrVariant::Latin1(s) => s.len(),
            JsStrVariant::Utf16(s) => 2 * s.len(),
        }
    } else {
        v.as_object().and_then(|o| JsArrayBuffer::from_object(o).ok()).and_then(|b| b.data().map(|d| d.len())).unwrap_or(0)
    };
    i64::try_from(taken(n)).unwrap_or(0)
}

/// What jemalloc takes for `n` bytes: it has four sizes for each doubling,
/// and it is the whole one that is given back.
fn taken(n: usize) -> usize {
    if n <= 8 {
        return 8;
    }
    if n <= 128 {
        return n.next_multiple_of(16);
    }
    n.next_multiple_of(1 << ((n - 1).ilog2() - 2))
}

/// Whether the last script of this thread that was stopped held too much
/// (else it had spent its CPU time); asked once.
pub fn stopped() -> bool {
    STOPPED.replace(false)
}

/// What one context holds, as the engine asks for it.
#[derive(Debug)]
pub struct Account {
    /// What was held when it began, less what it held then itself.
    base: Cell<i64>,
    /// What it held when the invocation began.
    began: Cell<i64>,
    /// The least it ever holds: what it held once it was made.
    least: Cell<i64>,
    /// Where it is worth looking for garbage: the collector itself counts
    /// objects alone, not the texts and buffers they hold.
    collect_at: Cell<i64>,
    /// What the node was last told that it holds.
    taken: super::room::Taken,
}

/// The node is told of it again after so much more or less.
const TOLD_EVERY: i64 = 1 << 20;

impl Account {
    /// The context is made from now on.
    pub fn new() -> Account {
        STOPPED.set(false);
        Account { base: Cell::new(held()), began: Cell::new(0), least: Cell::new(i64::MAX), collect_at: Cell::new(limit() / 4), taken: super::room::purse().open(&super::running()) }
    }

    fn holds(&self) -> i64 {
        held() - self.base.get()
    }

    /// The runtime is set up in it, and the script loaded.
    pub fn loaded(&self) {
        self.least.set(self.holds());
        self.began.set(self.holds());
    }

    /// An invocation is over and the context may be kept: what it holds now,
    /// for [`Account::resume`]. `None`: so much that the next one had better
    /// begin with a new one, as at Cloudflare. (That is also where it ends if
    /// something counts a little wrong every time.)
    pub fn put_away(&self) -> Option<i64> {
        // (the collector is the thread's: garbage left here is given back in another context's name)
        if self.holds() - self.began.get() > 8 << 20 {
            boa_engine::gc::force_collect();
        }
        self.taken.set(self.holds().max(0));
        Some(self.holds().max(self.least.get())).filter(|n| *n < limit() / 4)
    }

    /// It goes on, holding this much.
    pub fn resume(&self, holds: i64) {
        STOPPED.set(false);
        self.base.set(held() - holds);
        self.began.set(holds);
        self.collect_at.set((holds + limit() / 4).min(limit()));
    }

    /// Whether it holds more than it may, once what is garbage is gone.
    #[inline]
    pub fn over(&self) -> bool {
        let holds = self.holds();
        if (holds - self.taken.bytes()).abs() > TOLD_EVERY {
            self.taken.set(holds.max(0));
            if self.taken.is_too_much() {
                return self.give_way();
            }
        }
        holds > self.collect_at.get() && self.look()
    }

    /// The Workers of the node hold too much together, and this one more
    /// than a little of it.
    #[cold]
    fn give_way(&self) -> bool {
        boa_engine::gc::force_collect();
        self.taken.set(self.holds().max(0));
        if self.taken.is_too_much() {
            STOPPED.set(true);
            return true;
        }
        false
    }

    #[cold]
    fn look(&self) -> bool {
        boa_engine::gc::force_collect();
        let (holds, limit) = (self.holds(), limit());
        // (one that is nearly there would only be collected again and again)
        if holds > limit / 8 * 7 {
            STOPPED.set(true);
            return true;
        }
        self.collect_at.set((holds + limit / 4).min(limit));
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_script_may_hold_follows_the_process() {
        assert_eq!(limit_for(None), 512 << 20);
        assert_eq!(limit_for(Some(8 << 30)), 512 << 20);
        assert_eq!(limit_for(Some(900 << 20)), 300 << 20);
        assert_eq!(limit_for(Some(100 << 20)), 128 << 20);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_allocated_here_is_counted_and_what_is_apart_is_not() {
        let account = Account::new();
        let a = vec![1u8; 10 << 20];
        assert!((10 << 20..11 << 20).contains(&account.holds()), "{}", account.holds());
        let b = apart(|| vec![1u8; 20 << 20]);
        assert!(account.holds() < 11 << 20, "{}", account.holds());
        apart(|| drop(b));
        let there = std::thread::spawn(|| vec![1u8; 30 << 20]).join().unwrap();
        apart(|| drop(there));
        assert!((10 << 20..11 << 20).contains(&account.holds()), "{}", account.holds());
        drop(a);
        assert!(account.holds() < 1 << 20, "{}", account.holds());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_taken_for_so_many_bytes_is_known() {
        for n in [1usize, 16, 17, 100, 128, 129, 160, 161, 1000, 4097, 14_337, 70_000, 1_000_000, 1 << 20, (1 << 20) + 1, 10_000_000] {
            let before = net();
            let v = Vec::<u8>::with_capacity(n);
            assert_eq!(net() - before, taken(n) as i64, "{n}");
            drop(v);
        }
    }
}
