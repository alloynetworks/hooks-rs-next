//! Slots: handles to ledger objects and fields held by the host.
//!
//! Wherever a destination slot number is taken, `0` asks the host to pick a
//! free slot; the slot actually used is returned.

use crate::error::check;
use crate::{len, rp, sys, wp, Result, Xfl};

/// Serializes the object in `slot_no` into `out`. Returns the bytes written.
#[inline(always)]
pub fn get(slot_no: u32, out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::slot(wp(out), len(out), slot_no) }).map(|n| n as usize)
}

/// Frees a slot.
#[inline(always)]
pub fn clear(slot_no: u32) -> Result<()> {
    check(unsafe { sys::slot_clear(slot_no) }).map(|_| ())
}

/// Number of elements in the array held in `slot_no`.
#[inline(always)]
pub fn count(slot_no: u32) -> Result<u32> {
    check(unsafe { sys::slot_count(slot_no) }).map(|n| n as u32)
}

/// Loads the ledger object named by a 34-byte keylet (or the transaction
/// named by a 32-byte hash) into a slot.
#[inline(always)]
pub fn set(keylet_or_hash: &[u8], slot_no: u32) -> Result<u32> {
    check(unsafe { sys::slot_set(rp(keylet_or_hash), len(keylet_or_hash), slot_no) })
        .map(|n| n as u32)
}

/// Serialized size, in bytes, of the object in `slot_no`.
#[inline(always)]
pub fn size(slot_no: u32) -> Result<usize> {
    check(unsafe { sys::slot_size(slot_no) }).map(|n| n as usize)
}

/// Loads element `index` of the array in `parent` into `new_slot`.
#[inline(always)]
pub fn subarray(parent: u32, index: u32, new_slot: u32) -> Result<u32> {
    check(unsafe { sys::slot_subarray(parent, index, new_slot) }).map(|n| n as u32)
}

/// Loads field `field_id` of the object in `parent` into `new_slot`.
#[inline(always)]
pub fn subfield(parent: u32, field_id: u32, new_slot: u32) -> Result<u32> {
    check(unsafe { sys::slot_subfield(parent, field_id, new_slot) }).map(|n| n as u32)
}

/// The `sf` field code of the object in `slot_no`.
#[inline(always)]
pub fn field_code(slot_no: u32) -> Result<u32> {
    check(unsafe { sys::slot_type(slot_no, 0) }).map(|n| n as u32)
}

/// Whether the amount in `slot_no` is the native currency. Fails with
/// `NOT_AN_AMOUNT` if the slot does not hold an amount.
#[inline(always)]
pub fn is_native_amount(slot_no: u32) -> Result<bool> {
    check(unsafe { sys::slot_type(slot_no, 1) }).map(|n| n == 1)
}

/// Raw `slot_type` call with caller-chosen flags.
#[inline(always)]
pub fn slot_type(slot_no: u32, flags: u32) -> Result<i64> {
    check(unsafe { sys::slot_type(slot_no, flags) })
}

/// The amount in `slot_no` as an XFL.
#[inline(always)]
pub fn float(slot_no: u32) -> Result<Xfl> {
    check(unsafe { sys::slot_float(slot_no) }).map(Xfl::from_raw)
}

/// Loads the inner transaction and metadata of an Import transaction's XPOP
/// into two slots. Returns `(tx_slot, meta_slot)`, decoded from the host's
/// `(tx_slot << 16) + meta_slot` result.
#[inline(always)]
pub fn xpop(slot_no_tx: u32, slot_no_meta: u32) -> Result<(u32, u32)> {
    check(unsafe { sys::xpop_slot(slot_no_tx, slot_no_meta) })
        .map(|n| ((n >> 16) as u32, (n & 0xFFFF) as u32))
}

/// Writes the canonical hash of the object in `slot_no` into `out`.
#[cfg(feature = "legacy")]
#[inline(always)]
pub fn id(slot_no: u32, out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::slot_id(wp(out), len(out), slot_no) }).map(|n| n as usize)
}
