//! Basic State Delete Hook: allows the owner to add or delete notes on-chain.
//! Only the hook owner can invoke this hook.
//!
//! Rust port of Basic_State/basic_state_delete.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (Invoke transactions to the hook account).
//! Invoke parameters:
//! - `VAL` (bytes): the note to add. If present, a new note is stored.
//! - `DEL` (8 bytes): the note number to delete (big-endian u64). If present,
//!   deletes the note with this number.
//!
//! State: `CNT` (8 bytes) counts the notes stored (managed by the hook); each
//! note is stored under its 8-byte note number.
//!
//! To add a note, send an Invoke with `VAL`. To delete a note, send an Invoke
//! with `DEL`. Transactions not from the hook owner, non-Invoke transactions
//! and Invokes without a valid `VAL` or `DEL` are rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BSM :: Basic State Management :: called");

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

    let val_buf = buffer!(1024);
    let val_len = otxn::param(b"VAL", val_buf);

    let mut del_buf = [0u8; 8];
    let del_len = otxn::param(b"DEL", &mut del_buf);

    let mut count_buf = [0u8; 8];
    let count_key = b"CNT";
    let mut count: u64 = 0;
    if state::get(count_key, &mut count_buf).is_ok() {
        count = u64::from_be_bytes(count_buf);
    }

    // Add a note (val_len > 0 in the original; an error is negative)
    if let Ok(val_len) = val_len {
        if val_len > 0 {
            // Port note: a new note is stored under CNT + 1, and a delete
            // lowers CNT, so adding after deleting any note but the last one
            // overwrites an existing note. Behaviour kept.
            let val_num_buf = count.wrapping_add(1).to_be_bytes();

            if state::set(&val_num_buf, &val_buf[..val_len.min(1024)]).is_err() {
                rollback(b"Error: Could not set state", line!() as i64);
            }

            count = count.wrapping_add(1);
            count_buf = count.to_be_bytes();
            if state::set(count_key, &count_buf).is_err() {
                rollback(b"Error: Could not update count state", line!() as i64);
            }

            accept(b"Success: VAL added", line!() as i64);
        }
    }

    if matches!(del_len, Ok(8)) {
        if state::delete(&del_buf).is_err() {
            rollback(b"Error: Could not delete VAL", line!() as i64);
        }

        // Port note: the original decrements CNT without checking that the
        // note existed or that CNT is above 0; at 0 the unsigned counter
        // wraps to 2^64 - 1. Behaviour kept.
        count = count.wrapping_sub(1);
        count_buf = count.to_be_bytes();
        if state::set(count_key, &count_buf).is_err() {
            rollback(b"Error: Could not update count state", line!() as i64);
        }

        accept(b"Success: VAL deleted", line!() as i64);
    }

    rollback(b"Error: No valid operation specified", line!() as i64)
}
