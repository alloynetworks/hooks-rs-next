//! Emitting transactions.

use crate::error::check;
use crate::{len, rp, sys, wp, Hash, Result};

/// Largest size of the EmitDetails field written by [`details`] (with
/// callback). Without a callback it is 116 bytes.
pub const DETAILS_SIZE: usize = 138;

/// Declares how many transactions this execution will emit. Must be called
/// once before any other function in this module.
#[inline(always)]
pub fn reserve(count: u32) -> Result<u32> {
    check(unsafe { sys::etxn_reserve(count) }).map(|n| n as u32)
}

/// The burden the emitted transactions will carry.
#[inline(always)]
pub fn burden() -> Result<u64> {
    check(unsafe { sys::etxn_burden() }).map(|n| n as u64)
}

/// The generation the emitted transactions will carry.
#[inline(always)]
pub fn generation() -> Result<u64> {
    check(unsafe { sys::etxn_generation() }).map(|n| n as u64)
}

/// Writes a complete `sfEmitDetails` field into `out`. Returns the bytes
/// written.
#[inline(always)]
pub fn details(out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::etxn_details(wp(out), len(out)) }).map(|n| n as usize)
}

/// The minimum fee, in drops, for the serialized transaction `txn`.
#[inline(always)]
pub fn fee_base(txn: &[u8]) -> Result<u64> {
    check(unsafe { sys::etxn_fee_base(rp(txn), len(txn)) }).map(|n| n as u64)
}

/// A nonce for an emitted transaction, unique within this execution.
#[inline(always)]
pub fn nonce() -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::etxn_nonce(p, n) },
    )
}

/// Emits the serialized transaction `txn` and returns its hash.
#[inline(always)]
pub fn emit(txn: &[u8]) -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::emit(p, n, rp(txn), len(txn)) },
    )
}

/// Completes a partially specified transaction `txn` for emission, writing
/// the result into `out`. Returns the bytes written.
#[cfg(feature = "unstable")]
#[inline(always)]
pub fn prepare(out: &mut [u8], txn: &[u8]) -> Result<usize> {
    check(unsafe { sys::prepare(wp(out), len(out), rp(txn), len(txn)) }).map(|n| n as usize)
}
