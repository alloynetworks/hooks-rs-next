//! Install Multi Native Emit: emits native XAH payments to two accounts, for
//! an amount set via install parameters, when the incoming XAH payment matches
//! the exact amount set by install parameter.
//!
//! Rust port of Emit_Native/install_multi_native_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payment of the exact amount).
//! Install parameters:
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64).
//! - `AMT_OUT` (8 bytes): the amount to emit (XAH, big-endian uint64).
//! - `F_ACC1` (20 bytes): first recipient account (AccountID).
//! - `F_ACC2` (20 bytes): second recipient account (AccountID), different
//!   from the first.
//!
//! Accepts: outgoing payments, and incoming XAH payments that match `AMT_IN`
//! exactly (the hook then emits `AMT_OUT` XAH to each recipient). Rejects:
//! everything else.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

/// `AMOUNT_TO_DROPS`: the drops of a native amount, -2 for an issued amount.
#[inline(always)]
fn amount_to_drops(amount: &[u8; 8]) -> i64 {
    match txn::amount_to_drops(amount) {
        Some(drops) => drops as i64,
        None => -2,
    }
}

/// `float_set` as the C code sees it: the XFL, or the negative error code in
/// its place.
#[inline(always)]
fn float_set(exponent: i32, mantissa: i64) -> Xfl {
    match Xfl::new(exponent, mantissa) {
        Ok(xfl) => xfl,
        Err(e) => Xfl::from_raw(e.code()),
    }
}

/// `float_int(xfl, 0, 1)` as the C code sees it: the absolute whole number,
/// or the negative error code.
#[inline(always)]
fn float_int_abs(xfl: Xfl) -> i64 {
    match xfl.to_int(0, true) {
        Ok(n) => n as i64,
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"IMNE :: Install Multi Native Emit :: Called.");

    // ACCOUNT: Hook Account (the original ignores the return value)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    // ACCOUNT: Origin Tx Account
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // Get the amount to receive from the hook param
    let mut exact_buf = [0u8; 8];
    if !matches!(hook::param(b"AMT_IN", &mut exact_buf), Ok(8)) {
        rollback(
            b"IMNE :: Error: Payment exactAmount not set",
            line!() as i64,
        );
    }

    let exact_amount = u64::from_be_bytes(exact_buf);
    if exact_amount == 0 {
        rollback(b"IMNE :: Error: exactAmount cannot be zero", line!() as i64);
    }

    // Get the amount to send from the hook param (In XAH)
    let mut amount_out_buf = [0u8; 8];
    if !matches!(hook::param(b"AMT_OUT", &mut amount_out_buf), Ok(8)) {
        rollback(b"IMNE :: Error: Payment amountOut not set", line!() as i64);
    }

    let amount_out = u64::from_be_bytes(amount_out_buf);
    if amount_out == 0 {
        rollback(b"IMNE :: Error: amountOut cannot be zero", line!() as i64);
    }

    // Get the first account from the hook param
    let mut ftxn_acc1: AccountId = [0; 20];
    if !matches!(hook::param(b"F_ACC1", &mut ftxn_acc1), Ok(20)) {
        rollback(b"IMNE :: Error: Account F_ACC1 not set", line!() as i64);
    }

    // Get the second account from the hook param
    let mut ftxn_acc2: AccountId = [0; 20];
    if !matches!(hook::param(b"F_ACC2", &mut ftxn_acc2), Ok(20)) {
        rollback(b"IMNE :: Error: Account F_ACC2 not set", line!() as i64);
    }

    // Ensure the accounts are unique
    if eq20(&ftxn_acc1, &ftxn_acc2) {
        rollback(
            b"IMNE :: Error: Matching accounts found. Bailing..",
            line!() as i64,
        );
    }

    // To know the type of origin txn
    let tt = otxn::txn_type();

    // If the transaction is outgoing from the hook account, accept it
    if eq20(&hook_acc, &otxn_acc) && matches!(tt, Ok(tt::PAYMENT)) {
        accept(
            b"IMNE :: Accepted : Outgoing payment transaction accepted",
            line!() as i64,
        );
    }

    // Buffer to hold the amount field from the transaction
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    let otxn_drops = amount_to_drops(&amount_buffer);
    let amount_xfl = float_set(-6, otxn_drops);
    let amount_int = float_int_abs(amount_xfl);

    trace::num(b"exactAmount", exact_amount as i64);
    trace::num(b"amount_int", amount_int);

    // Ensure the payment is XAH
    // Port note: the original header lists "Incoming IOU payments" under
    // Accepts, but its code rolls back here for anything whose sfAmount is not
    // 8 bytes (issued amounts, and transactions without sfAmount); the code is
    // what is kept.
    if !matches!(amount_len, Ok(8)) {
        rollback(b"IMNE :: Error: Non-XAH payment rejected.", line!() as i64);
    }

    // Check if the payment is equal to the exact amount (drops).
    // Unsigned multiplication wraps, as in C.
    let exact_amount_drops = exact_amount.wrapping_mul(1_000_000);
    if otxn_drops as u64 != exact_amount_drops {
        rollback(
            b"IMNE :: Error: Payment amount doesn't match the exact_amount_value.",
            line!() as i64,
        );
    }

    // Reserve space for two emitted transactions
    let _ = etxn::reserve(2);

    // Prepare the first payment transactions
    let amount_out_drops = amount_out.wrapping_mul(1_000_000);
    let tx1 = buffer!(txn::XRP_PAYMENT_SIZE);
    let prepared1 = txn::xrp_payment(tx1, &ftxn_acc1, amount_out_drops, Some(0), Some(0));

    // Prepare the second payment transaction
    let tx2 = buffer!(txn::XRP_PAYMENT_SIZE);
    let prepared2 = txn::xrp_payment(tx2, &ftxn_acc2, amount_out_drops, Some(0), Some(0));

    // Emit the transactions and check if they were successful.
    // PREPARE_PAYMENT_SIMPLE ignores host errors, which then make the emit
    // fail; a payment that cannot be built ends in the same rollback.
    let emitted = match (prepared1, prepared2) {
        (Ok(len1), Ok(len2)) => {
            etxn::emit(&tx1[..len1.min(txn::XRP_PAYMENT_SIZE)]).is_ok()
                && etxn::emit(&tx2[..len2.min(txn::XRP_PAYMENT_SIZE)]).is_ok()
        }
        _ => false,
    };
    if !emitted {
        rollback(
            b"IMNE :: Error: Failed to emit transactions",
            line!() as i64,
        );
    }

    accept(
        b"IMNE :: Accepted : Payment recieved and forwarded Successfully",
        line!() as i64,
    )
}
