//! Hardcoded Multi IOU Emit: emits two hardcoded IOU token payments, to two
//! hardcoded accounts, when an incoming payment of the exact amount arrives.
//!
//! Rust port of Emit_IOU/hardcoded_multi_iou_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payment of the exact amount).
//! No parameters: the destination accounts, IOU amount, currency and issuer
//! are hardcoded below; replace them as needed. Any payment of 10 XAH to the
//! hook account makes it emit the two IOU payments (see the port note in the
//! code about the amount they carry).
//!
//! Accepts: outgoing payments, and incoming XAH payments that match the exact
//! amount. Rejects: everything else.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

// Configure the IOU amount to emit (as uint64 in smallest units)
const AMOUNT_OUT: u64 = 5; // 5 IOU tokens

// Configure Accounts to emit the payment to
const FTXN_ACC1: AccountId = [
    0x58, 0xBF, 0x50, 0x22, 0x87, 0x21, 0xCF, 0x7E, 0x6B, 0x3A, 0xE4, 0x5A, 0xCE, 0xFE, 0xEB, 0x71,
    0x97, 0x4C, 0xA5, 0x71,
];
const FTXN_ACC2: AccountId = [
    0xE8, 0xF1, 0x0C, 0xA2, 0x7B, 0xD8, 0xEC, 0xDB, 0x28, 0x9B, 0x94, 0x7C, 0xB1, 0xA7, 0x75, 0x48,
    0xCA, 0x0E, 0x80, 0xD9,
];

// Configure IOU currency code (20 bytes, e.g., "XPN")
const CURRENCY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'X', b'P', b'N', 0, 0, 0, 0, 0,
];

// Configure IOU issuer (hardcoded issuer account)
const ISSUER: AccountId = [
    0xB9, 0x59, 0xD6, 0xAC, 0x9D, 0x15, 0x89, 0x17, 0xEC, 0x26, 0x9E, 0xAC, 0x05, 0x70, 0x19, 0x07,
    0x4F, 0x56, 0xD6, 0x39,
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

    trace::msg(b"HMIE :: Hardcoded Multi IOU Emit :: Called.");

    // Configure an exact amount to receive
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
            b"HMIE :: Accepted : Outgoing payment transaction accepted",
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
        rollback(b"HMIE :: Error: Non-XAH payment rejected.", line!() as i64);
    }

    // Check if the payment is equal to the exact amount
    if otxn_drops as u64 != exact_amount_drops {
        rollback(
            b"HMIE :: Error: Payment amount doesn't match the exact_amount_value.",
            line!() as i64,
        );
    }

    // Reserve space for two emitted transactions
    let _ = etxn::reserve(2);

    // Prepare IOU amount in XFL format
    let _iou_amount_xfl = float_set(0, AMOUNT_OUT as i64); // Convert uint64 to XFL
                                                           // Port note: the original computes `iou_amount_xfl` from the configured
                                                           // amount (5 tokens) but then serialises `amount_xfl`, the incoming XAH
                                                           // amount, so each emitted payment is for 10 tokens (the 10 XAH received),
                                                           // not 5. It probably meant `iou_amount_xfl`. The behaviour is kept.
                                                           // Port note: the original has float_sto write 49 bytes at `amt_out - 1`,
                                                           // one byte before its 48-byte buffer (out of bounds in C), so that the
                                                           // buffer holds the amount without its field header. Here the amount is
                                                           // serialised in bounds to make the same check, and `txn::issued_payment`
                                                           // writes the same field into the transaction.
    let amt_out = buffer!(49);
    if amount_xfl
        .to_sto(amt_out, Some(&CURRENCY), Some(&ISSUER), sf::Amount)
        .is_err()
    {
        rollback(
            b"HMIE :: Error: Failed to serialize IOU amount",
            line!() as i64,
        );
    }

    // Prepare the first IOU payment transaction
    let tx1 = buffer!(txn::ISSUED_PAYMENT_SIZE);
    let prepared1 = txn::issued_payment(
        tx1,
        &FTXN_ACC1,
        amount_xfl,
        &CURRENCY,
        &ISSUER,
        Some(0),
        Some(0),
    );

    // Prepare the second IOU payment transaction
    let tx2 = buffer!(txn::ISSUED_PAYMENT_SIZE);
    let prepared2 = txn::issued_payment(
        tx2,
        &FTXN_ACC2,
        amount_xfl,
        &CURRENCY,
        &ISSUER,
        Some(0),
        Some(0),
    );

    // Emit the transactions and check if they were successful.
    // PREPARE_PAYMENT_SIMPLE_TRUSTLINE ignores host errors, which then make
    // the emit fail; a payment that cannot be built ends in the same rollback.
    let emitted = match (prepared1, prepared2) {
        (Ok(len1), Ok(len2)) => {
            etxn::emit(&tx1[..len1.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok()
                && etxn::emit(&tx2[..len2.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok()
        }
        _ => false,
    };
    if !emitted {
        rollback(
            b"HMIE :: Error: Failed to emit IOU transactions",
            line!() as i64,
        );
    }

    accept(
        b"HMIE :: Accepted : Payment received and IOU forwarded successfully",
        line!() as i64,
    )
}
