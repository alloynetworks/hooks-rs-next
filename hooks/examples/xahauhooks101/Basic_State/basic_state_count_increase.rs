//! Basic State Count Increase Hook: increments a counter in state each time a
//! Payment transaction is processed on the hook account. The counter is
//! stored in hook state under the key `CNT` and counts all Payment
//! transactions (incoming and outgoing). Once it reaches 100, further Payment
//! transactions are rejected.
//!
//! Rust port of Basic_State/basic_state_count_increase.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters (the counter is managed internally). All non-Payment
//! transactions are accepted.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BSC :: Basic State Counter :: called");

    if !matches!(otxn::txn_type(), Ok(tt::PAYMENT)) {
        accept(
            b"BSC :: Accepted :: Not a Payment transaction, accepting",
            line!() as i64,
        );
    }

    // Retrieve current count from state
    let mut count_buf = [0u8; 8];
    let count_key = b"CNT";
    let mut count: u64 = 0;
    if state::get(count_key, &mut count_buf).is_ok() {
        count = u64::from_be_bytes(count_buf);
    }

    // Check if limit reached
    if count >= 100 {
        rollback(
            b"Error: Counter reached 100, execution limit reached",
            line!() as i64,
        );
    }

    // Increment the counter
    count += 1;
    count_buf = count.to_be_bytes();

    // Store the new count in state
    if state::set(count_key, &count_buf).is_err() {
        rollback(
            b"BSC :: Error :: Could not update counter state",
            line!() as i64,
        );
    }

    // Port note: the original spells this `TRAVCEVAR(count)`, an undeclared
    // name, so it does not build into an installable hook as published; it
    // evidently meant TRACEVAR.
    trace::num(b"count", count as i64);

    accept(
        b"BSC :: Accepted :: Counter incremented for Payment transaction",
        line!() as i64,
    )
}
