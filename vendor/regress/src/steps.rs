//! How often a match may go back and try another way (patched in): some
//! expressions take longer than anyone waits, for some texts. The engine sets
//! the number before a match and asks afterwards what is left of it; none
//! means that it was not finished.

use std::cell::Cell;

thread_local! {
    static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
}

pub fn set(steps: u64) {
    LEFT.with(|left| left.set(steps));
}

pub fn left() -> u64 {
    LEFT.with(Cell::get)
}
