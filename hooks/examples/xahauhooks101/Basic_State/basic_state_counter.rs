//! Basic State Counter Hook: increments a counter in state each time a
//! Payment transaction is processed on the hook account. The counter is
//! stored in hook state under the key `CNT` and counts all Payment
//! transactions (incoming and outgoing). The hook owner can also set the
//! counter with an Invoke transaction.
//!
//! Rust port of Basic_State/basic_state_counter.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (increments the counter) and Invoke (manual update by
//! the owner).
//! Invoke parameter:
//! - `CNT` (8 bytes): the new value to set for the counter (big-endian u64).
//!
//! Payment transactions increment the counter automatically. To set the
//! counter, send an Invoke with `CNT` from the hook owner. Invokes from other
//! accounts or without a valid `CNT` are rejected; other transaction types
//! are accepted without action.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BSU :: Basic State Update :: called");

    // (the original ignores the return values of both calls)
    let hook_acct: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut otx_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otx_acc);

    let txn_type = otxn::txn_type();

    if matches!(txn_type, Ok(tt::INVOKE)) {
        if !eq20(&hook_acct, &otx_acc) {
            rollback(
                b"BSU :: Error :: Only hook owner can invoke this hook",
                line!() as i64,
            );
        }

        // The parameter name is also the state key
        let cnt_param = b"CNT";
        let mut cnt_buf = [0u8; 8];
        let cnt_len = otxn::param(cnt_param, &mut cnt_buf);

        if !matches!(cnt_len, Ok(8)) {
            rollback(
                b"BSU :: Error :: CNT parameter must be 8 bytes",
                line!() as i64,
            );
        }

        if state::set(cnt_param, &cnt_buf).is_err() {
            rollback(
                b"BSU :: Error :: Could not update counter state on Invoke",
                line!() as i64,
            );
        }

        trace::msg(b"BasicStateUpdate: Counter manually updated");

        accept(
            b"Success: Counter manually updated via Invoke",
            line!() as i64,
        )
    } else if matches!(txn_type, Ok(tt::PAYMENT)) {
        // Increment counter on Payment transactions
        let mut count_buf = [0u8; 8];
        let count_key = b"CNT";
        let mut count: u64 = 0;
        if state::get(count_key, &mut count_buf).is_ok() {
            count = u64::from_be_bytes(count_buf);
        }

        // Unsigned increment wraps, as in C.
        count = count.wrapping_add(1);
        count_buf = count.to_be_bytes();

        if state::set(count_key, &count_buf).is_err() {
            rollback(
                b"BSU :: Error :: Could not update counter state on Payment",
                line!() as i64,
            );
        }

        trace::num(b"count", count as i64);

        accept(
            b"BSU :: Success :: Counter incremented for Payment transaction",
            line!() as i64,
        )
    } else {
        accept(
            b"BSU: Transaction type not handled, accepting",
            line!() as i64,
        )
    }
}
