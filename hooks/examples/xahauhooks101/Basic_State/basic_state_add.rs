//! Basic State Add Hook: allows the owner to add custom state on-chain. Only
//! the hook owner can invoke this hook.
//!
//! Rust port of Basic_State/basic_state_add.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (Invoke transactions to the hook account).
//! Invoke parameters:
//! - `KEY` (bytes): the custom key for the state.
//! - `VAL` (bytes): the value to store for the key.
//!
//! Send an Invoke transaction with `KEY` and `VAL` to add state. Use hex
//! strings for the parameters (see
//! https://transia-rnd.github.io/xrpl-hex-visualizer/). Transactions not from
//! the hook owner, and Invokes without valid `KEY` or `VAL`, are rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BasicStateAdd: called");

    // (the original ignores the return values of both calls)
    let hook_acct: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut otx_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otx_acc);

    if !eq20(&hook_acct, &otx_acc) {
        rollback(
            b"Error: Only hook owner can invoke this hook",
            line!() as i64,
        );
    }

    if !matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        rollback(b"Error: Transaction must be an Invoke", line!() as i64);
    }

    let key_buf = buffer!(256);
    let key_len = otxn::param(b"KEY", key_buf);

    let val_buf = buffer!(1024);
    let val_len = otxn::param(b"VAL", val_buf);

    // Both lengths must be above zero (an error is negative in C)
    let (key_len, val_len) = match (key_len, val_len) {
        (Ok(k), Ok(v)) if k > 0 && v > 0 => (k.min(256), v.min(1024)),
        _ => rollback(
            b"Error: Both KEY and VAL parameters are required",
            line!() as i64,
        ),
    };

    if state::set(&key_buf[..key_len], &val_buf[..val_len]).is_err() {
        rollback(b"Error: Could not set state", line!() as i64);
    }

    accept(b"Success: State added", line!() as i64)
}
