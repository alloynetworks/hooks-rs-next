//! Working with serialized objects (STObjects) held in hook memory.

use crate::error::check;
use crate::{len, rp, sys, wp, Error, Result};

#[inline(always)]
fn sub(sto: &[u8], rc: i64) -> Result<&[u8]> {
    let rc = check(rc)?;
    let offset = (rc >> 32) as usize;
    let length = (rc & 0xFFFF_FFFF) as usize;
    sto.get(offset..offset + length)
        .ok_or(Error::INTERNAL_ERROR)
}

/// Finds a field inside a serialized object and returns its payload.
#[inline(always)]
pub fn subfield(sto: &[u8], field_id: u32) -> Result<&[u8]> {
    sub(sto, unsafe {
        sys::sto_subfield(rp(sto), len(sto), field_id)
    })
}

/// Returns the element at `index` of a serialized array.
#[inline(always)]
pub fn subarray(sto: &[u8], index: u32) -> Result<&[u8]> {
    sub(sto, unsafe { sys::sto_subarray(rp(sto), len(sto), index) })
}

/// Writes a copy of `sto` into `out` with `field` (a complete serialized
/// field, header included) inserted or replaced. Returns the bytes written.
#[inline(always)]
pub fn emplace(out: &mut [u8], sto: &[u8], field: &[u8], field_id: u32) -> Result<usize> {
    check(unsafe {
        sys::sto_emplace(
            wp(out),
            len(out),
            rp(sto),
            len(sto),
            rp(field),
            len(field),
            field_id,
        )
    })
    .map(|n| n as usize)
}

/// Writes a copy of `sto` into `out` with the given field removed. Returns
/// the bytes written.
#[inline(always)]
pub fn erase(out: &mut [u8], sto: &[u8], field_id: u32) -> Result<usize> {
    check(unsafe { sys::sto_erase(wp(out), len(out), rp(sto), len(sto), field_id) })
        .map(|n| n as usize)
}

/// Checks whether `sto` is a well-formed serialized object.
#[inline(always)]
pub fn validate(sto: &[u8]) -> Result<bool> {
    check(unsafe { sys::sto_validate(rp(sto), len(sto)) }).map(|v| v == 1)
}
