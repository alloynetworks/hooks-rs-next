//! Information about the executing hook and its chain.

use crate::error::check;
use crate::{len, rp, sys, wp, AccountId, Hash, Result};

/// `flags` for [`skip`]: add the hook to the skip list.
pub const SKIP_ADD: u32 = 0;
/// `flags` for [`skip`]: remove the hook from the skip list.
pub const SKIP_REMOVE: u32 = 1;

/// The account the hook is installed on.
#[inline(always)]
pub fn account() -> Result<AccountId> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::hook_account(p, n) },
    )
}

/// The hash of the hook at position `hook_no` in the chain; `-1` is the
/// executing hook.
#[inline(always)]
pub fn hash(hook_no: i32) -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::hook_hash(p, n, hook_no) },
    )
}

/// Reads the hook parameter `name` into `out`. Returns the bytes written.
#[inline(always)]
pub fn param(name: &[u8], out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::hook_param(wp(out), len(out), rp(name), len(name)) }).map(|n| n as usize)
}

/// Sets parameter `name` to `value` for a later hook in the chain,
/// identified by `hook_hash`. An empty `value` deletes the parameter.
#[inline(always)]
pub fn param_set(value: &[u8], name: &[u8], hook_hash: &Hash) -> Result<usize> {
    check(unsafe {
        sys::hook_param_set(
            rp(value),
            len(value),
            rp(name),
            len(name),
            rp(hook_hash),
            32,
        )
    })
    .map(|n| n as usize)
}

/// Requests a second, weak execution of this hook after the originating
/// transaction has been applied.
#[inline(always)]
pub fn again() -> Result<()> {
    check(unsafe { sys::hook_again() }).map(|_| ())
}

/// Skips (or, with [`SKIP_REMOVE`], un-skips) a later hook in the chain.
#[inline(always)]
pub fn skip(hook_hash: &Hash, flags: u32) -> Result<()> {
    check(unsafe { sys::hook_skip(rp(hook_hash), 32, flags) }).map(|_| ())
}

/// The position of the executing hook in the chain, from 0.
#[inline(always)]
pub fn pos() -> Result<u32> {
    check(unsafe { sys::hook_pos() }).map(|n| n as u32)
}
