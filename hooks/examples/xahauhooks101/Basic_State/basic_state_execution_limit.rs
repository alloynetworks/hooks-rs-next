//! Basic State Execution Limit Hook: enforces an execution limit by
//! decrementing a counter in state each time a Payment transaction is
//! processed on the hook account. The counter starts at a hardcoded value of
//! 5 and decreases by 1 for each Payment. Once it reaches 0, further Payment
//! transactions are rejected.
//!
//! Rust port of Basic_State/basic_state_execution_limit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters (the counter is managed internally, in hook state under the
//! key `CNT`). All non-Payment transactions are accepted.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BasicStateLimit: called");

    if !matches!(otxn::txn_type(), Ok(tt::PAYMENT)) {
        accept(
            b"Info: Not a Payment transaction, accepting",
            line!() as i64,
        );
    }

    // Retrieve current count from state, default to 5 if not set
    let mut count_buf = [0u8; 8];
    let count_key = b"CNT";
    let mut count: u64 = 5;
    if state::get(count_key, &mut count_buf).is_ok() {
        count = u64::from_be_bytes(count_buf);
    }

    // Check if limit reached
    if count == 0 {
        rollback(b"Error: Execution limit reached", line!() as i64);
    }

    // Decrement the counter
    count -= 1;
    count_buf = count.to_be_bytes();

    // Store the new count in state
    if state::set(count_key, &count_buf).is_err() {
        rollback(b"Error: Could not update counter state", line!() as i64);
    }

    trace::num(b"count", count as i64);

    accept(
        b"Success: Counter decremented for Payment transaction",
        line!() as i64,
    )
}
