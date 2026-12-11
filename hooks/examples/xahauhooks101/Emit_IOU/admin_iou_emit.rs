//! Admin IOU Emit: allows a designated admin account to trigger IOU token
//! payments from the hook account via Invoke transactions.
//!
//! Rust port of Emit_IOU/admin_iou_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (the admin triggers the emission).
//! Install parameters:
//! - `ADMIN` (20 bytes): admin account ID that can trigger emissions.
//! - `CURRENCY` (20 bytes): IOU currency code.
//! - `ISSUER` (20 bytes): IOU issuer account.
//!
//! Invoke parameters (sent by the admin):
//! - `AMT` (8 bytes): IOU amount to emit (big-endian uint64, whole tokens).
//! - `DEST` (20 bytes): destination account.
//!
//! Accepts: an Invoke from the admin with valid `AMT` and `DEST` (the hook
//! emits an IOU payment of `AMT` from itself to `DEST`), an Invoke from anyone
//! else (passed through), outgoing payments and every other transaction.
//! Rejects: invalid parameters and emission failures.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

/// `float_set` as the C code sees it: the XFL, or the negative error code in
/// its place.
#[inline(always)]
fn float_set(exponent: i32, mantissa: i64) -> Xfl {
    match Xfl::new(exponent, mantissa) {
        Ok(xfl) => xfl,
        Err(e) => Xfl::from_raw(e.code()),
    }
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AIE :: Admin IOU Emit :: Called.");

    // Hook and origin accounts (the original ignores both return values)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // Transaction type
    let tt = otxn::txn_type();

    // Accept outgoing payments
    if eq20(&hook_acc, &otxn_acc) && matches!(tt, Ok(tt::PAYMENT)) {
        accept(b"AIE :: Accepted :: Outgoing payment", line!() as i64);
    }

    // Handle ttINVOKE
    if matches!(tt, Ok(tt::INVOKE)) {
        // Get admin from hook param
        let mut admin_acc: AccountId = [0; 20];
        if !matches!(hook::param(b"ADMIN", &mut admin_acc), Ok(20)) {
            rollback(b"AIE :: Error: ADMIN not set", line!() as i64);
        }

        // Get currency from hook param
        let mut currency = [0u8; 20];
        if !matches!(hook::param(b"CURRENCY", &mut currency), Ok(20)) {
            rollback(b"AIE :: Error: CURRENCY not set", line!() as i64);
        }

        // Get issuer from hook param
        let mut issuer: AccountId = [0; 20];
        if !matches!(hook::param(b"ISSUER", &mut issuer), Ok(20)) {
            rollback(b"AIE :: Error: ISSUER not set", line!() as i64);
        }

        // Check if invoker is admin
        if !eq20(&otxn_acc, &admin_acc) {
            accept(
                b"AIE :: Accepted :: Non-admin invoke passed through",
                line!() as i64,
            );
        }

        // Get AMT and DEST from invoke params
        let mut amt_buf = [0u8; 8];
        if !matches!(otxn::param(b"AMT", &mut amt_buf), Ok(8)) {
            rollback(b"AIE :: Error: AMT not provided", line!() as i64);
        }

        let mut dest_acc: AccountId = [0; 20];
        if !matches!(otxn::param(b"DEST", &mut dest_acc), Ok(20)) {
            rollback(b"AIE :: Error: DEST not provided", line!() as i64);
        }
        let amt_iou = u64::from_be_bytes(amt_buf);
        if amt_iou == 0 {
            rollback(b"AIE :: Error: AMT must be positive", line!() as i64);
        }

        // Reserve and emit
        let _ = etxn::reserve(1);

        // Prepare IOU amount in XFL format
        let amount_xfl = float_set(0, amt_iou as i64); // Convert uint64 to XFL
                                                       // Port note: the original has float_sto write 49 bytes at
                                                       // `amt_out - 1`, one byte before its 48-byte buffer (out of bounds in
                                                       // C), so that the buffer holds the amount without its field header.
                                                       // Here the amount is serialised in bounds to make the same check, and
                                                       // `txn::issued_payment` writes the same field into the transaction.
        let amt_out = buffer!(49);
        if amount_xfl
            .to_sto(amt_out, Some(&currency), Some(&issuer), sf::Amount)
            .is_err()
        {
            rollback(
                b"AIE :: Error: Failed to serialize IOU amount",
                line!() as i64,
            );
        }

        let tx = buffer!(txn::ISSUED_PAYMENT_SIZE);
        let prepared = txn::issued_payment(
            tx,
            &dest_acc,
            amount_xfl,
            &currency,
            &issuer,
            Some(0),
            Some(0),
        );

        // PREPARE_PAYMENT_SIMPLE_TRUSTLINE ignores host errors, which then
        // make the emit fail; a payment that cannot be built ends in the same
        // rollback.
        let emitted = match prepared {
            Ok(len) => etxn::emit(&tx[..len.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok(),
            Err(_) => false,
        };
        if !emitted {
            rollback(b"AIE :: Error: Failed to emit IOU payment", line!() as i64);
        }

        accept(
            b"AIE :: Accepted :: IOU payment emitted successfully",
            line!() as i64,
        );
    }

    // Pass through other transactions
    accept(
        b"AIE :: Accepted :: Transaction passed through",
        line!() as i64,
    )
}
