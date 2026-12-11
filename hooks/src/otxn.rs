//! The originating transaction: the one that triggered the hook.

use crate::error::check;
use crate::{len, rp, sys, wp, Hash, Result};

/// The burden of the originating transaction.
#[inline(always)]
pub fn burden() -> Result<u64> {
    check(unsafe { sys::otxn_burden() }).map(|n| n as u64)
}

/// The generation of the originating transaction.
#[inline(always)]
pub fn generation() -> Result<u64> {
    check(unsafe { sys::otxn_generation() }).map(|n| n as u64)
}

/// Writes the payload of field `field_id` into `out`. Returns the bytes
/// written.
#[inline(always)]
pub fn field(field_id: u32, out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::otxn_field(wp(out), len(out), field_id) }).map(|n| n as usize)
}

/// The transaction ID. Inside `cbak`, pass `flags = 1` to get the ID of the
/// emitted transaction the callback is about rather than the pseudo
/// transaction's.
#[inline(always)]
pub fn id(flags: u32) -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::otxn_id(p, n, flags) },
    )
}

/// The transaction type; compare with the constants in [`crate::codes::tt`].
#[inline(always)]
pub fn txn_type() -> Result<u32> {
    check(unsafe { sys::otxn_type() }).map(|n| n as u32)
}

/// Loads the originating transaction into a slot (`0` picks a free one).
#[inline(always)]
pub fn slot(slot_no: u32) -> Result<u32> {
    check(unsafe { sys::otxn_slot(slot_no) }).map(|n| n as u32)
}

/// Reads the transaction's hook parameter `name` into `out`. Returns the
/// bytes written.
#[inline(always)]
pub fn param(name: &[u8], out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::otxn_param(wp(out), len(out), rp(name), len(name)) }).map(|n| n as usize)
}

/// Loads the originating transaction's metadata into a slot. Only available
/// during a weak (after-application) execution.
#[inline(always)]
pub fn meta_slot(slot_no: u32) -> Result<u32> {
    check(unsafe { sys::meta_slot(slot_no) }).map(|n| n as u32)
}

/// Writes field `field_id` into `out` as human-readable text.
#[cfg(feature = "legacy")]
#[inline(always)]
pub fn field_txt(field_id: u32, out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::otxn_field_txt(wp(out), len(out), field_id) }).map(|n| n as usize)
}
