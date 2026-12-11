//! Invoke Parameter Max Hook: accepts incoming XAH payments when the amount
//! is below the maximum threshold set by Invoke parameter; accepts outgoing
//! payments and incoming IOU payments; rejects incoming payments above the
//! maximum amount.
//!
//! Rust port of Basic_Invoke_Parameters/invoke_parameter_max.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (for setting the parameter) and Payment (incoming and
//! outgoing payments).
//! Invoke parameter:
//! - `MAX` (8 bytes): the maximum allowed amount in XAH (big-endian u64) to
//!   set in state.
//!
//! Invoke from the hook owner with `MAX` to set the amount. Incoming XAH
//! payments must be below this amount; others are accepted or rejected
//! accordingly. Payments are rejected while the MAX amount is not set in
//! state.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BIP :: Basic Invoke Parameter :: Called.");

    // Get the Hook account (the original ignores the return value)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    // Get the Originating account of the transaction
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    let txn_type = otxn::txn_type();

    // The parameter name is also the state key
    let max_key = b"MAX";

    if matches!(txn_type, Ok(tt::INVOKE)) {
        if !eq20(&hook_acc, &otxn_acc) {
            rollback(
                b"BIP :: Error :: Only hook owner can invoke.",
                line!() as i64,
            );
        }

        let mut max_buf = [0u8; 8];
        let max_len = otxn::param(max_key, &mut max_buf);

        if !matches!(max_len, Ok(8)) {
            rollback(
                b"BIP :: Error :: MAX parameter not set or invalid.",
                line!() as i64,
            );
        }

        // Set the max amount in state
        if state::set(max_key, &max_buf).is_err() {
            rollback(
                b"BIP :: Error :: Could not set max amount in state.",
                line!() as i64,
            );
        }

        accept(
            b"BIP :: Accepted :: Max amount set in state.",
            line!() as i64,
        );
    }

    if !matches!(txn_type, Ok(tt::PAYMENT)) {
        accept(
            b"BIP :: Accepted :: Non-Payment transaction.",
            line!() as i64,
        );
    }

    // For Payment transactions
    // Get the maximum allowed amount from state
    let mut max_buf = [0u8; 8];
    if !matches!(state::get(max_key, &mut max_buf), Ok(8)) {
        rollback(
            b"BIP :: Error :: Max amount not set in state.",
            line!() as i64,
        );
    }

    let max_amount = u64::from_be_bytes(max_buf);

    trace::trace(b"hook_acc", &hook_acc, true);
    trace::trace(b"otxn_acc", &otxn_acc, true);

    // Accept all outgoing payments
    if eq20(&hook_acc, &otxn_acc) {
        accept(b"BIP :: Accepted :: Outgoing payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    // AMOUNT_TO_DROPS: -2 for a non-native amount
    let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
        Some(drops) => drops as i64,
        None => -2,
    };
    // The original feeds the raw float_set result into float_int, unchecked.
    let amount_xfl: i64 = match Xfl::new(-6, otxn_drops) {
        Ok(xfl) => xfl.raw(),
        Err(e) => e.code(),
    };
    let amount_int: i64 = match Xfl::from_raw(amount_xfl).to_int(0, true) {
        Ok(n) => n as i64,
        Err(e) => e.code(),
    };

    trace::num(b"max_amount", max_amount as i64);
    trace::num(b"amount_int", amount_int);

    // Check if the payment is in XAH (native currency), amount_len == 8 for XAH
    if !matches!(amount_len, Ok(8)) {
        accept(b"BIP :: Accepted :: Incoming IOU Accepted.", line!() as i64);
    }

    // Convert drops to XAH and check if below maximum
    let xah_amount = otxn_drops as f64 / 1000000.0;
    if xah_amount > max_amount as f64 {
        rollback(
            b"BIP :: Error :: Incoming payment above maximum amount.",
            line!() as i64,
        );
    }

    // Accept the payment as it is below the maximum threshold
    accept(
        b"BIP :: Accepted :: Incoming amount below the maximum amount threshold.",
        line!() as i64,
    )
}
