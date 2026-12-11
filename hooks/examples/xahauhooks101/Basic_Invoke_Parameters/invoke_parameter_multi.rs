//! Invoke Parameter Multi Hook: accepts incoming XAH payments that are a
//! multiple of the fixed XAH amount set by Invoke parameter; accepts outgoing
//! payments and incoming IOU payments; rejects if the payment is less than
//! the fixed amount or not a multiple.
//!
//! Rust port of Basic_Invoke_Parameters/invoke_parameter_multi.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (for setting the parameter) and Payment (incoming and
//! outgoing payments).
//! Invoke parameter:
//! - `MULTI` (8 bytes): the fixed amount in XAH (big-endian u64) to set in
//!   state.
//!
//! Invoke from the hook owner with `MULTI` to set the amount. Incoming XAH
//! payments must be multiples of this amount; others are accepted or rejected
//! accordingly. Payments are rejected while the MULTI amount is not set in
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

    // Get transaction type
    let txn_type = otxn::txn_type();

    // The parameter name is also the state key
    let multi_key = b"MULTI";

    if matches!(txn_type, Ok(tt::INVOKE)) {
        if !eq20(&hook_acc, &otxn_acc) {
            rollback(
                b"BIP :: Rejected :: Only hook owner can invoke.",
                line!() as i64,
            );
        }

        // Get MULTI parameter from Invoke
        let mut multi_buf = [0u8; 8];
        let multi_len = otxn::param(multi_key, &mut multi_buf);

        if !matches!(multi_len, Ok(8)) {
            rollback(
                b"BIP :: Error :: MULTI parameter not set or invalid.",
                line!() as i64,
            );
        }

        // Set the multi amount in state
        if state::set(multi_key, &multi_buf).is_err() {
            rollback(
                b"BIP :: Error :: Could not set multi amount in state.",
                line!() as i64,
            );
        }

        // Successfully set multi amount
        accept(
            b"BIP :: Accepted :: Multi amount set in state.",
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
    // Get the fixed amount from state
    let mut multi_buf = [0u8; 8];
    if !matches!(state::get(multi_key, &mut multi_buf), Ok(8)) {
        rollback(
            b"BIP :: Error :: Multi amount not set in state.",
            line!() as i64,
        );
    }

    // Convert fixed amount to drops (unsigned multiplication wraps, as in C)
    let cost_xah = u64::from_be_bytes(multi_buf);
    let cost_drops = cost_xah.wrapping_mul(1000000);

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

    trace::num(b"cost_xah", cost_xah as i64);
    trace::num(b"amount_int", amount_int);

    // Check if the payment is in XAH (native currency), amount_len == 8 for XAH
    if !matches!(amount_len, Ok(8)) {
        accept(b"BIP :: Incoming IOU Accepted.", line!() as i64);
    }

    // The original compares and divides the signed drops with the unsigned
    // cost, which C does as unsigned 64-bit arithmetic.
    let otxn_drops = otxn_drops as u64;

    // If the payment exactly matches the cost, accept immediately
    if otxn_drops == cost_drops {
        accept(
            b"BIP :: Payment matches the required amount.",
            line!() as i64,
        );
    }

    // Port note: when MULTI is 0 (or a value whose drops wrap to 0) the
    // original divides by zero here, which is undefined in C and traps in
    // WebAssembly, failing the transaction. The port rolls back instead, with
    // the hook's own message for an invalid MULTI.
    if cost_drops == 0 {
        rollback(
            b"BIP :: Error :: MULTI parameter not set or invalid.",
            line!() as i64,
        );
    }

    // Calculate how many times the fixed amount fits into the payment
    let multi_count = otxn_drops / cost_drops;

    // If the payment is less than the fixed amount, reject
    if multi_count == 0 {
        rollback(
            b"BIP :: Payment is less than the required amount!",
            line!() as i64,
        );
    }

    // If the payment is not an exact multiple, reject
    if otxn_drops % cost_drops != 0 {
        rollback(
            b"BIP :: Payment amount must be a multiple of the required!",
            line!() as i64,
        );
    }

    trace::num(b"multi_count", multi_count as i64);

    // Accept the payment as it meets all criteria
    accept(
        b"BIP :: Incoming XAH payment is a multiple of the required amount.",
        line!() as i64,
    )
}
