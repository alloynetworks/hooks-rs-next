//! Hardcoded Multi Native Emit: emits two hardcoded native XAH payments, to
//! two hardcoded accounts, when an incoming payment of the exact amount
//! arrives.
//!
//! Rust port of Emit_Native/hardcoded_multi_native_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payment of the exact amount).
//! No parameters: the destination accounts and the XAH amount are hardcoded
//! below; replace them as needed. Any payment of 10 XAH to the hook account
//! makes it emit the two hardcoded payments.
//!
//! Accepts: outgoing payments, and incoming XAH payments that match the exact
//! amount. Rejects: everything else.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

// Configure the amount to emit (In drops)
const AMOUNT_OUT: u64 = 5_000_000; // 5 XAH

// Configure Account to emit the payment to.
const FTXN_ACC1: AccountId = [
    0xE8, 0xF1, 0x0C, 0xA2, 0x7B, 0xD8, 0xEC, 0xDB, 0x28, 0x9B, 0x94, 0x7C, 0xB1, 0xA7, 0x75, 0x48,
    0xCA, 0x0E, 0x80, 0xD9,
];
const FTXN_ACC2: AccountId = [
    0x17, 0xFA, 0xCB, 0xEC, 0xBF, 0x53, 0xD4, 0x10, 0x08, 0x15, 0xF0, 0x6A, 0x74, 0x2F, 0xCD, 0x2A,
    0x15, 0x82, 0x34, 0x52,
];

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

    trace::msg(b"HMNE :: Hardcoded Multi Native Emit :: Called.");

    // Configure an exact amount to recieve
    let exact_amount_value: u64 = 10; // 10 XAH
    let exact_amount_drops: u64 = exact_amount_value * 1_000_000; // Convert to drops

    // ACCOUNT: Hook Account (the original ignores the return value)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    // ACCOUNT: Origin Tx Account
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // To know the type of origin txn
    let tt = otxn::txn_type();

    // If the transaction is outgoing from the hook account, accept it
    if eq20(&hook_acc, &otxn_acc) && matches!(tt, Ok(tt::PAYMENT)) {
        accept(
            b"HMNE :: Accepted : Outgoing payment transaction accepted",
            line!() as i64,
        );
    }

    // Buffer to hold the amount field from the transaction
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    let otxn_drops = amount_to_drops(&amount_buffer);
    let amount_xfl = float_set(-6, otxn_drops);
    let amount_int = float_int_abs(amount_xfl);

    // Trace the values (in XAH)
    trace::num(b"exact_amount_value", exact_amount_value as i64);
    trace::num(b"amount_int", amount_int);

    // Ensure the payment is XAH: an issued amount does not fit the 8-byte
    // buffer, and a transaction that is not a payment has no sfAmount.
    if !matches!(amount_len, Ok(8)) {
        rollback(b"HMNE :: Error: Non-XAH payment rejected.", line!() as i64);
    }

    // Check if the payment is equal to the exact amount
    if otxn_drops as u64 != exact_amount_drops {
        rollback(
            b"HMNE :: Error: Payment amount doesn't match the exact_amount_value.",
            line!() as i64,
        );
    }

    // Reserve space for two emitted transactions
    let _ = etxn::reserve(2);

    // Prepare the first payment transactions
    let tx1 = buffer!(txn::XRP_PAYMENT_SIZE);
    let prepared1 = txn::xrp_payment(tx1, &FTXN_ACC1, AMOUNT_OUT, Some(0), Some(0));

    // Prepare the second payment transaction
    let tx2 = buffer!(txn::XRP_PAYMENT_SIZE);
    let prepared2 = txn::xrp_payment(tx2, &FTXN_ACC2, AMOUNT_OUT, Some(0), Some(0));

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
            b"HMNE :: Error: Failed to emit transactions",
            line!() as i64,
        );
    }

    accept(
        b"HMNE :: Accepted : Payment received and forwarded Successfully",
        line!() as i64,
    )
}
