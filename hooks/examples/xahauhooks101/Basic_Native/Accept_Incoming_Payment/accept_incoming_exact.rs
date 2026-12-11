//! Accept Incoming Exact Hook: accepts incoming XAH payments that match the
//! specified amount (10 XAH), outgoing payments, and incoming IOU payments;
//! rejects incoming XAH payments that do not match the exact amount.
//!
//! Rust port of Basic_Native/Accept_Incoming_Payment/accept_incoming_exact.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters (the amount is hardcoded: 10 XAH). Deploy the hook to your
//! account; incoming XAH payments must match exactly 10 XAH.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AIP :: Accept Incoming Payment :: Called.");

    // Define the exact required amount in XAH
    let exact_amount: u64 = 10; // 10 XAH
    let exact_drops: u64 = exact_amount * 1_000_000; // Convert to drops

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

    // Accept all outgoing payments
    if eq20(&hook_acc, &otxn_acc) {
        accept(b"AIP :: Accepted :: Outgoing payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction. With 8 bytes the
    // read only succeeds (returning 8) for a native amount.
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    // AMOUNT_TO_DROPS yields -2 for a non-native amount.
    let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
        Some(drops) => drops as i64,
        None => -2,
    };
    // The whole-XAH value is only traced; as in the original, a failed call
    // just passes its return code along.
    let amount_xfl: i64 = match Xfl::new(-6, otxn_drops) {
        Ok(xfl) => xfl.raw(),
        Err(e) => e.code(),
    };
    let amount_int: i64 = match Xfl::from_raw(amount_xfl).to_int(0, true) {
        Ok(n) => n as i64,
        Err(e) => e.code(),
    };

    trace::num(b"exact_amount", exact_amount as i64);
    trace::num(b"amount_int", amount_int);

    // Check if the payment is in XAH (native currency), amount_len == 8 for XAH
    if !matches!(amount_len, Ok(8)) {
        accept(b"AIP :: Incoming IOU Accepted.", line!() as i64);
    }

    // Check if the payment amount exactly matches the required amount
    // (the original compares int64_t with uint64_t, which is unsigned)
    if otxn_drops as u64 != exact_drops {
        rollback(
            b"AIP :: Incoming payment doesn't match the amount required.",
            line!() as i64,
        );
    }

    // Accept the payment as it matches the required amount
    accept(
        b"AIP :: Incoming payment matches the amount required.",
        line!() as i64,
    )
}
