//! Debug output to the node's trace log. Has no effect on the ledger.

use crate::{len, rp, sys, Xfl};

/// Logs `label` followed by `data`, as hex if `as_hex`, otherwise as text.
#[inline(always)]
pub fn trace(label: &[u8], data: &[u8], as_hex: bool) {
    unsafe { sys::trace(rp(label), len(label), rp(data), len(data), as_hex as u32) };
}

/// Logs a line of text.
#[inline(always)]
pub fn msg(text: &[u8]) {
    trace(text, &[], false)
}

/// Logs `label` followed by an integer.
#[inline(always)]
pub fn num(label: &[u8], number: i64) {
    unsafe { sys::trace_num(rp(label), len(label), number) };
}

/// Logs `label` followed by an XFL in decimal form.
#[inline(always)]
pub fn float(label: &[u8], value: Xfl) {
    unsafe { sys::trace_float(rp(label), len(label), value.raw()) };
}

/// Logs `label` followed by the contents of a slot.
#[cfg(feature = "legacy")]
#[inline(always)]
pub fn slot(label: &[u8], slot_no: u32) {
    unsafe { sys::trace_slot(rp(label), len(label), slot_no) };
}
