//! Strings that grow at their end (patched in, see PATCHED.md): `s += x` in a
//! loop. The published crate copies all of `s` each time.
//!
//! A [`GrownString`] is the first `len` units of a buffer that has room left.
//! Appending to the one that ends where the buffer's used part ends writes
//! behind it, where no other string looks, and makes a string of the same
//! buffer; appending to any other copies it into a new buffer.
use crate::iter::CodePointsIter;
use crate::vtable::JsStringVTable;
use crate::{JsStr, JsStrVariant, JsString, JsStringKind, alloc_overflow};
use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::cell::Cell;
use std::process::abort;
use std::ptr::NonNull;
use std::rc::Rc;

struct Buffer {
    data: NonNull<u8>,
    /// Units there is room for, and those written.
    room: usize,
    used: Cell<usize>,
    /// UTF-16 units, not Latin-1 ones.
    wide: bool,
}

impl Buffer {
    fn layout(room: usize, wide: bool) -> Layout {
        let layout = if wide { Layout::array::<u16>(room) } else { Layout::array::<u8>(room) };
        layout.unwrap_or_else(|_| alloc_overflow())
    }

    fn new(room: usize, wide: bool) -> Self {
        let layout = Self::layout(room, wide);
        // SAFETY: `room` is never 0 (see `append`).
        let data = unsafe { alloc(layout) };
        let data = NonNull::new(data).unwrap_or_else(|| handle_alloc_error(layout));
        Buffer { data, room, used: Cell::new(0), wide }
    }

    /// Write behind what is there. The caller has seen that it fits, in size
    /// and in kind.
    fn push(&self, more: JsStr<'_>) {
        let used = self.used.get();
        assert!(more.len() <= self.room - used);
        // SAFETY: the units from `used` on are inside the allocation, are
        // seen by no string (each ends at `used` or before), and so do not
        // overlap with `more`. The allocation is aligned for its units.
        #[allow(clippy::cast_ptr_alignment)]
        unsafe {
            match (self.wide, more.variant()) {
                (false, JsStrVariant::Latin1(s)) => self.data.as_ptr().add(used).copy_from_nonoverlapping(s.as_ptr(), s.len()),
                (true, JsStrVariant::Utf16(s)) => self.data.as_ptr().cast::<u16>().add(used).copy_from_nonoverlapping(s.as_ptr(), s.len()),
                (true, JsStrVariant::Latin1(s)) => {
                    let to = self.data.as_ptr().cast::<u16>().add(used);
                    for (i, unit) in s.iter().enumerate() {
                        to.add(i).write(u16::from(*unit));
                    }
                }
                (false, JsStrVariant::Utf16(_)) => unreachable!("the caller has looked"),
            }
        }
        self.used.set(used + more.len());
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: allocated with this very layout in `new`.
        unsafe { dealloc(self.data.as_ptr(), Self::layout(self.room, self.wide)) }
    }
}

#[repr(C)]
pub(crate) struct GrownString {
    /// Embedded `VTable` - must be the first field for vtable dispatch.
    vtable: JsStringVTable,
    buffer: Rc<Buffer>,
    refcount: Cell<usize>,
}

/// Strings shorter than this are copied: a buffer would cost more.
const FROM: usize = 512;

/// `first` followed by `rest`; `None` where a plain copy is as good.
pub(crate) fn append(first: &JsString, rest: &[JsStr<'_>]) -> Option<JsString> {
    let more: usize = rest.iter().map(JsStr::len).fold(0, |a, b| a.checked_add(b).unwrap_or_else(|| alloc_overflow()));
    let len = first.len();
    if len < FROM || more > len {
        return None;
    }
    if more == 0 {
        return Some(first.clone());
    }
    let total = len.checked_add(more).unwrap_or_else(|| alloc_overflow());
    let wide = rest.iter().any(|s| !s.is_latin1());
    if first.kind() == JsStringKind::Grown {
        // SAFETY: the kind says what it is.
        let this: &GrownString = unsafe { first.as_inner() };
        let buffer = &this.buffer;
        if buffer.used.get() == len && buffer.room - len >= more && (buffer.wide || !wide) {
            rest.iter().for_each(|s| buffer.push(*s));
            return Some(GrownString::make(buffer.clone(), total));
        }
    }
    let buffer = Buffer::new(total.checked_add(total).unwrap_or_else(|| alloc_overflow()), wide || !first.as_str().is_latin1());
    buffer.push(first.as_str());
    rest.iter().for_each(|s| buffer.push(*s));
    Some(GrownString::make(Rc::new(buffer), total))
}

impl GrownString {
    fn make(buffer: Rc<Buffer>, len: usize) -> JsString {
        let this = Box::new(GrownString {
            vtable: JsStringVTable {
                clone: grown_clone,
                drop: grown_drop,
                as_str: grown_as_str,
                code_points: grown_code_points,
                refcount: grown_refcount,
                len,
                kind: JsStringKind::Grown,
            },
            buffer,
            refcount: Cell::new(1),
        });
        // SAFETY: a string with its vtable in front.
        unsafe { JsString::from_ptr(NonNull::from(Box::leak(this)).cast()) }
    }
}

fn grown_clone(vtable: NonNull<JsStringVTable>) -> JsString {
    // SAFETY: This is part of the correct vtable which is validated on construction.
    let this: &GrownString = unsafe { vtable.cast().as_ref() };
    let Some(strong) = this.refcount.get().checked_add(1) else {
        abort();
    };
    this.refcount.set(strong);
    // SAFETY: validated the string outside this function.
    unsafe { JsString::from_ptr(vtable) }
}

fn grown_drop(vtable: NonNull<JsStringVTable>) {
    // SAFETY: This is part of the correct vtable which is validated on construction.
    let this: &GrownString = unsafe { vtable.cast().as_ref() };
    let Some(new) = this.refcount.get().checked_sub(1) else {
        abort();
    };
    this.refcount.set(new);
    if new == 0 {
        // SAFETY: This is the last reference; made by `Box::leak` in `make`.
        unsafe { drop(Box::from_raw(vtable.cast::<GrownString>().as_ptr())) }
    }
}

fn grown_as_str(vtable: NonNull<JsStringVTable>) -> JsStr<'static> {
    // SAFETY: This is part of the correct vtable which is validated on construction.
    let this: &GrownString = unsafe { vtable.cast().as_ref() };
    let (data, len) = (this.buffer.data.as_ptr(), this.vtable.len);
    // SAFETY: the first `len` units are written, never change again, and live
    // as long as the string (the lifetime is the API's to keep, as for every kind).
    #[allow(clippy::cast_ptr_alignment)]
    unsafe {
        if this.buffer.wide { JsStr::utf16(std::slice::from_raw_parts(data.cast::<u16>(), len)) } else { JsStr::latin1(std::slice::from_raw_parts(data, len)) }
    }
}

fn grown_code_points(vtable: NonNull<JsStringVTable>) -> CodePointsIter<'static> {
    CodePointsIter::new(grown_as_str(vtable))
}

#[allow(clippy::unnecessary_wraps)]
fn grown_refcount(vtable: NonNull<JsStringVTable>) -> Option<usize> {
    // SAFETY: This is part of the correct vtable which is validated on construction.
    let this: &GrownString = unsafe { vtable.cast().as_ref() };
    Some(this.refcount.get())
}
