//! How much one piece of work may hold in memory: what it is given, and what
//! it answers.

use super::{D1Param, Value};
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The largest string or blob a query may be given (Cloudflare's: 2 MB).
pub(super) const MAX_PARAM: usize = 4 << 20;
/// What the parameters of one query or batch may take together.
pub(super) const MAX_WORK: usize = 64 << 20;
/// What a query, batch or exec may answer, all its rows together.
pub(super) const MAX_ANSWER: usize = 32 << 20;
/// Answers larger than this are few at a time.
const LARGE: usize = 4 << 20;
const LARGE_AT_ONCE: usize = 4;
/// What a value takes beside its own bytes.
const EACH: usize = 48;

static LARGE_NOW: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
struct Spent {
    depth: u32,
    bytes: usize,
    large: bool,
}

thread_local! {
    static SPENT: RefCell<Spent> = RefCell::default();
}

/// While this lives, what this thread's queries answer is counted together.
pub(super) struct Counting;

impl Counting {
    pub fn begin() -> Counting {
        SPENT.with_borrow_mut(|s| s.depth += 1);
        Counting
    }
}

impl Drop for Counting {
    fn drop(&mut self) {
        SPENT.with_borrow_mut(|s| {
            s.depth -= 1;
            if s.depth == 0 {
                if s.large {
                    LARGE_NOW.fetch_sub(1, Ordering::Relaxed);
                }
                *s = Spent::default();
            }
        });
    }
}

/// One more value of `bytes` in the answer.
pub(super) fn spend(bytes: usize) -> Result<(), String> {
    SPENT.with_borrow_mut(|s| {
        if s.depth == 0 {
            return Ok(()); // (the node's own reading: migrations, copies)
        }
        s.bytes += bytes + EACH;
        if s.bytes > MAX_ANSWER {
            return Err(format!("D1_ERROR: the answer is larger than {} MiB; ask for fewer rows at a time", MAX_ANSWER >> 20));
        }
        if s.bytes > LARGE && !s.large {
            if LARGE_NOW.fetch_add(1, Ordering::Relaxed) >= LARGE_AT_ONCE {
                LARGE_NOW.fetch_sub(1, Ordering::Relaxed);
                return Err("D1_ERROR: too many large answers are being read on this node; try again in a moment".into());
            }
            s.large = true;
        }
        Ok(())
    })
}

/// Are the parameters of a piece of work within what it may be given?
pub(super) fn within<'a>(params: impl Iterator<Item = &'a D1Param>) -> Result<(), String> {
    let mut all = 0;
    for p in params {
        let n = p.bytes();
        all += n;
        if n > MAX_PARAM {
            return Err(format!("D1_ERROR: string or blob too big (at most {} MiB): SQLITE_TOOBIG", MAX_PARAM >> 20));
        }
        if all > MAX_WORK {
            return Err(format!("D1_ERROR: the parameters are larger than {} MiB together: SQLITE_TOOBIG", MAX_WORK >> 20));
        }
    }
    Ok(())
}

pub(super) fn size_of(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        Value::Object(m) => m.values().map(size_of).sum(),
        _ => 8,
    }
}
