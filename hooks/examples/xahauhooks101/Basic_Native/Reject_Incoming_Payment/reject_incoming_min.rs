//! Reject Incoming Min: rejects outgoing payments, incoming XAH payments
//! below the minimum threshold (1 XAH), and incoming IOU payments.
//!
//! Rust port of Basic_Native/Reject_Incoming_Payment/reject_incoming_min.c
//! from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! Parameters: none (the minimum is hardcoded: 1 XAH). Incoming XAH payments
//! of 1 XAH or more are accepted; outgoing payments, incoming XAH payments
//! below 1 XAH and incoming IOU payments are rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"RIP :: Reject Incoming Payment :: Called.");

    // Define the minimum allowed amount in XAH
    let min_amount: u64 = 1; // 1 XAH
    let min_drops: u64 = min_amount * 1000000; // Convert to drops

    // Get the Hook account (the original ignores the return value)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    trace::trace(b"hook_acc", &hook_acc, true);

    // Get the Originating account of the transaction
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    trace::trace(b"otxn_acc", &otxn_acc, true);

    // Reject all outgoing payments
    if eq20(&hook_acc, &otxn_acc) {
        rollback(b"RIP Hook :: Rejected :: Outgoing payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction. An IOU amount is
    // 48 bytes and does not fit in it: the read then fails, the buffer stays
    // zeroed and the length check below rejects the payment.
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    // AMOUNT_TO_DROPS yields -2 for a non-native amount.
    let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
        Some(drops) => drops as i64,
        None => -2,
    };
    // As in the original, whatever float_set returns (an XFL or an error
    // code) is handed to float_int, and its return value is traced.
    let amount_xfl: i64 = match Xfl::new(-6, otxn_drops) {
        Ok(xfl) => xfl.raw(),
        Err(e) => e.code(),
    };
    let amount_int: i64 = match Xfl::from_raw(amount_xfl).to_int(0, true) {
        Ok(n) => n as i64,
        Err(e) => e.code(),
    };

    trace::num(b"min_amount", min_amount as i64);
    trace::num(b"amount_int", amount_int);

    // Check if the payment is in XAH (native currency), amount_len == 8 for XAH
    if !matches!(amount_len, Ok(8)) {
        rollback(b"RIP :: Rejected :: Incoming IOU payment.", line!() as i64);
    }

    // The comparison is unsigned, as in C (int64_t against uint64_t).
    if (otxn_drops as u64) < min_drops {
        rollback(
            b"RIP :: Rejected :: Incoming payment is below minimum amount.",
            line!() as i64,
        );
    }

    // Accept the payment as it is above the minimum threshold
    accept(
        b"RIP :: Accepted :: Incoming amount above the minimum amount threshold.",
        line!() as i64,
    )
}
