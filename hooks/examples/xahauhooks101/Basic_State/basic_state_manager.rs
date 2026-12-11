//! Basic State Manager Hook: allows the owner to add, update, or delete state
//! entries on-chain. Only the hook owner can invoke this hook. A counter
//! tracks the number of entries.
//!
//! Rust port of Basic_State/basic_state_manager.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (Invoke transactions to the hook account).
//! Invoke parameters:
//! - `VAL` (bytes): the value to add (new entry) or update (if `UPD` is also
//!   provided).
//! - `UPD` (8 bytes): the key to update (replaced with `VAL`).
//! - `DEL` (8 bytes): the key to delete.
//!
//! To add, send an Invoke with `VAL`. To update, send `UPD` (key) and `VAL`
//! (new value). To delete, send `DEL` (key). Transactions not from the hook
//! owner, non-Invoke transactions and Invokes without valid parameters are
//! rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BSM :: Basic State Manager :: called");

    // (the original ignores the return values of both calls)
    let hook_acct: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut otx_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otx_acc);

    if !eq20(&hook_acct, &otx_acc) {
        rollback(
            b"BSM :: Error :: Only hook owner can invoke this hook",
            line!() as i64,
        );
    }

    if !matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        rollback(
            b"BSM :: Error :: Transaction must be an Invoke",
            line!() as i64,
        );
    }

    let val_buf = buffer!(1024);
    let val_len = otxn::param(b"VAL", val_buf);

    let mut upd_buf = [0u8; 8];
    let upd_len = otxn::param(b"UPD", &mut upd_buf);

    let mut del_buf = [0u8; 8];
    let del_len = otxn::param(b"DEL", &mut del_buf);

    let mut count_buf = [0u8; 8];
    let count_key = b"CNT";
    let mut count: u64 = 0;
    if state::get(count_key, &mut count_buf).is_ok() {
        count = u64::from_be_bytes(count_buf);
    }

    // val_len > 0 in the original (an error is negative)
    if let Ok(val_len) = val_len {
        if val_len > 0 {
            let val = &val_buf[..val_len.min(1024)];

            if matches!(upd_len, Ok(8)) {
                // Update: replace value for existing key
                //
                // Port note: the original header says the key must exist, but
                // nothing checks it: UPD with an unknown key creates the
                // entry without counting it. Behaviour kept.
                if state::set(&upd_buf, val).is_err() {
                    rollback(b"BSM :: Error :: Could not update state", line!() as i64);
                }
                accept(b"BSM :: Success :: State updated", line!() as i64);
            }

            // Add: new entry
            let val_num_buf = count.wrapping_add(1).to_be_bytes();

            if state::set(&val_num_buf, val).is_err() {
                rollback(b"BSM :: Error :: Could not set state", line!() as i64);
            }

            count = count.wrapping_add(1);
            count_buf = count.to_be_bytes();
            if state::set(count_key, &count_buf).is_err() {
                rollback(
                    b"BSM :: Error :: Could not update count state",
                    line!() as i64,
                );
            }

            accept(b"BSM :: Success :: VAL added", line!() as i64);
        }
    }

    if matches!(del_len, Ok(8)) {
        // Delete
        //
        // Port note: the original does not lower CNT on delete, so CNT counts
        // the entries ever added, not the entries stored. Behaviour kept.
        if state::delete(&del_buf).is_err() {
            rollback(b"BSM :: Error :: Could not delete state", line!() as i64);
        }

        accept(b"BSM :: Success :: State deleted", line!() as i64);
    }

    rollback(
        b"BSM :: Error :: No valid operation specified",
        line!() as i64,
    )
}
