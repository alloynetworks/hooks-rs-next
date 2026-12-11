//! Admin Native Emit: allows a designated admin account to trigger native XAH
//! payments from the hook account via Invoke transactions.
//!
//! Rust port of Emit_Native/admin_native_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (the admin triggers the emission).
//! Install parameter:
//! - `ADMIN` (20 bytes): admin account ID that can trigger emissions.
//!
//! Invoke parameters (sent by the admin):
//! - `AMT` (8 bytes): XAH amount to emit (big-endian uint64, whole XAH).
//! - `DEST` (20 bytes): destination account.
//!
//! Accepts: an Invoke from the admin with valid `AMT` and `DEST` (the hook
//! emits a payment of `AMT` XAH from itself to `DEST`), an Invoke from anyone
//! else (passed through), outgoing payments and every other transaction.
//! Rejects: invalid parameters and emission failures.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"ANE :: Admin Native Emit :: Called.");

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
        accept(b"ANE :: Accepted :: Outgoing payment", line!() as i64);
    }

    // Handle ttINVOKE
    if matches!(tt, Ok(tt::INVOKE)) {
        // Get admin from hook param
        let mut admin_acc: AccountId = [0; 20];
        if !matches!(hook::param(b"ADMIN", &mut admin_acc), Ok(20)) {
            rollback(b"ANE :: Error: ADMIN not set", line!() as i64);
        }

        // Check if invoker is admin
        if !eq20(&otxn_acc, &admin_acc) {
            accept(
                b"ANE :: Accepted :: Non-admin invoke passed through",
                line!() as i64,
            );
        }

        // Get AMT and DEST from invoke params
        let mut amt_buf = [0u8; 8];
        if !matches!(otxn::param(b"AMT", &mut amt_buf), Ok(8)) {
            rollback(b"ANE :: Error: AMT not provided", line!() as i64);
        }

        let mut dest_acc: AccountId = [0; 20];
        if !matches!(otxn::param(b"DEST", &mut dest_acc), Ok(20)) {
            rollback(b"ANE :: Error: DEST not provided", line!() as i64);
        }

        let amt_xah = u64::from_be_bytes(amt_buf);
        if amt_xah == 0 {
            rollback(b"ANE :: Error: AMT must be positive", line!() as i64);
        }

        // Unsigned multiplication wraps, as in C.
        let amt_drops = amt_xah.wrapping_mul(1_000_000);

        // Reserve and emit
        let _ = etxn::reserve(1);
        let tx = buffer!(txn::XRP_PAYMENT_SIZE);
        // PREPARE_PAYMENT_SIMPLE ignores host errors, which then make the emit
        // fail; a payment that cannot be built ends in the same rollback.
        let emitted = match txn::xrp_payment(tx, &dest_acc, amt_drops, Some(0), Some(0)) {
            Ok(len) => etxn::emit(&tx[..len.min(txn::XRP_PAYMENT_SIZE)]).is_ok(),
            Err(_) => false,
        };
        if !emitted {
            rollback(b"ANE :: Error: Failed to emit payment", line!() as i64);
        }

        accept(
            b"ANE :: Accepted :: Payment emitted successfully",
            line!() as i64,
        );
    }

    // Pass through other transactions
    accept(
        b"ANE :: Accepted :: Transaction passed through",
        line!() as i64,
    )
}
