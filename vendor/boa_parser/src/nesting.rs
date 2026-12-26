//! How deep things may be nested (patched into this copy, see PATCHED.md).
//!
//! The parser, what walks its tree afterwards, and what the engine does by
//! calling itself all use the thread's stack, and a stack that overflows takes
//! the whole process with it. So a thread that runs scripts says how much stack
//! it has, and what would need more is refused while there is still some left.

use std::cell::Cell;

thread_local! {
    static FLOOR: Cell<usize> = const { Cell::new(0) };
}

/// Operators, property accesses and calls in a row (`a + b + c`, `a.b.c()`):
/// they are parsed in a loop, but their tree is as deep as there are of them.
pub(crate) const MAX_DEPTH: usize = 12_000;

#[inline(always)]
fn here() -> usize {
    let on_the_stack = 0_u8;
    std::hint::black_box(&raw const on_the_stack) as usize
}

/// This thread may use `bytes` more of its stack from here on.
pub fn allow(bytes: usize) {
    FLOOR.set(here().saturating_sub(bytes));
}

/// Has this thread used what it was allowed? Never without [`allow`].
#[inline]
#[must_use]
pub fn is_low() -> bool {
    here() < FLOOR.get()
}
