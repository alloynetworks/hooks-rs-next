//! Hook state: a key-value store kept on the ledger.
//!
//! Keys are at most 32 bytes; shorter keys are left-padded with zeros by the
//! host.

use crate::error::check;
use crate::{len, rp, sys, wp, AccountId, Hash, Result};

/// Reads the value under `key` into `out`. Returns the bytes written.
#[inline(always)]
pub fn get(key: &[u8], out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::state(wp(out), len(out), rp(key), len(key)) }).map(|n| n as usize)
}

/// Stores `value` under `key`. Returns the bytes written.
#[inline(always)]
pub fn set(key: &[u8], value: &[u8]) -> Result<usize> {
    check(unsafe { sys::state_set(rp(value), len(value), rp(key), len(key)) }).map(|n| n as usize)
}

/// Deletes the entry under `key`.
///
/// Within the same execution a later [`get`] of the key returns `Ok(0)`;
/// from the next transaction on it returns [`Error::DOESNT_EXIST`](crate::Error::DOESNT_EXIST).
#[inline(always)]
pub fn delete(key: &[u8]) -> Result<()> {
    check(unsafe { sys::state_set(0, 0, rp(key), len(key)) }).map(|_| ())
}

/// Reads state belonging to another account and namespace.
#[inline(always)]
pub fn foreign_get(
    key: &[u8],
    namespace: &Hash,
    account: &AccountId,
    out: &mut [u8],
) -> Result<usize> {
    check(unsafe {
        sys::state_foreign(
            wp(out),
            len(out),
            rp(key),
            len(key),
            rp(namespace),
            32,
            rp(account),
            20,
        )
    })
    .map(|n| n as usize)
}

/// Writes state belonging to another account and namespace. That account
/// must have granted this hook access with a HookGrant.
#[inline(always)]
pub fn foreign_set(
    key: &[u8],
    value: &[u8],
    namespace: &Hash,
    account: &AccountId,
) -> Result<usize> {
    check(unsafe {
        sys::state_foreign_set(
            rp(value),
            len(value),
            rp(key),
            len(key),
            rp(namespace),
            32,
            rp(account),
            20,
        )
    })
    .map(|n| n as usize)
}

/// Deletes state belonging to another account and namespace.
#[inline(always)]
pub fn foreign_delete(key: &[u8], namespace: &Hash, account: &AccountId) -> Result<()> {
    check(unsafe {
        sys::state_foreign_set(0, 0, rp(key), len(key), rp(namespace), 32, rp(account), 20)
    })
    .map(|_| ())
}
