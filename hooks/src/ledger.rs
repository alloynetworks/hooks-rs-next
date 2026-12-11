//! Information about the ledger.

use crate::error::check;
use crate::{rp, sys, Hash, Keylet, Result};

/// The base fee of the current ledger, in drops.
#[inline(always)]
pub fn fee_base() -> Result<u64> {
    check(unsafe { sys::fee_base() }).map(|n| n as u64)
}

/// The sequence number of the ledger being built.
#[inline(always)]
pub fn seq() -> Result<u32> {
    check(unsafe { sys::ledger_seq() }).map(|n| n as u32)
}

/// Close time of the last closed ledger, in seconds since the Ripple epoch.
#[inline(always)]
pub fn last_time() -> Result<i64> {
    check(unsafe { sys::ledger_last_time() })
}

/// Hash of the last closed ledger.
#[inline(always)]
pub fn last_hash() -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::ledger_last_hash(p, n) },
    )
}

/// A pseudo-random nonce, different on every call.
#[inline(always)]
pub fn nonce() -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::ledger_nonce(p, n) },
    )
}

/// Finds the first ledger object whose keylet lies between `low` and `high`.
#[inline(always)]
pub fn keylet(low: &Keylet, high: &Keylet) -> Result<Keylet> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::ledger_keylet(p, n, rp(low), 34, rp(high), 34) },
    )
}

/// Rolls a die with `sides` sides.
#[cfg(feature = "unstable")]
#[inline(always)]
pub fn dice(sides: u32) -> Result<u32> {
    check(unsafe { sys::dice(sides) }).map(|n| n as u32)
}
