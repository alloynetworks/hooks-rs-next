//! Invoke IOU Emit: emits an IOU token payment to an account set via Invoke
//! parameters (kept in hook state), when the incoming XAH payment matches the
//! exact amount set by Invoke parameter.
//!
//! Rust port of Emit_IOU/invoke_iou_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payment of the exact amount) and Invoke (to
//! set the parameters).
//! Invoke parameters, sent by the hook account itself, one per Invoke:
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64).
//! - `AMT_OUT` (8 bytes): the IOU amount to emit (big-endian uint64; see the
//!   port note in the code about the amount actually emitted).
//! - `F_ACC` (20 bytes): recipient account (AccountID), not the hook account.
//! - `CURRENCY` (20 bytes): IOU currency code.
//! - `ISSUER` (20 bytes): IOU issuer account.
//!
//! Accepts: outgoing payments, an Invoke from the hook account that sets a
//! parameter, and incoming XAH payments that match `AMT_IN` exactly (the hook
//! then emits the IOU payment to `F_ACC`). Rejects: everything else.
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

    trace::msg(b"IIE :: Invoke IOU Emit :: Called.");

    // Hook and origin accounts (the original ignores both return values)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // Transaction type
    let tt = otxn::txn_type();

    if eq20(&hook_acc, &otxn_acc) && matches!(tt, Ok(tt::PAYMENT)) {
        accept(
            b"IIE :: Accepted : Outgoing payment transaction accepted",
            line!() as i64,
        );
    }

    // Parameters for invoke transactions; the names are also the state keys
    let am_key = b"AMT_IN";
    let mut am_param = [0u8; 8];
    let is_am = otxn::param(am_key, &mut am_param);

    let ao_key = b"AMT_OUT";
    let mut ao_param = [0u8; 8];
    let is_ao = otxn::param(ao_key, &mut ao_param);

    let ac_key = b"F_ACC";
    let mut ac_param: AccountId = [0; 20];
    let is_ac = otxn::param(ac_key, &mut ac_param);

    let cur_key = b"CURRENCY";
    let mut cur_param = [0u8; 20];
    let is_cur = otxn::param(cur_key, &mut cur_param);

    let iss_key = b"ISSUER";
    let mut iss_param: AccountId = [0; 20];
    let is_iss = otxn::param(iss_key, &mut iss_param);

    // Handle ttINVOKE (type 99) for setting parameters
    if matches!(tt, Ok(tt::INVOKE)) {
        // Verify hook owner
        if !eq20(&otxn_acc, &hook_acc) {
            rollback(
                b"IIE :: Error: Only hook owner can change settings",
                line!() as i64,
            );
        }

        // Port note: the original only checks that a parameter is present
        // (more than 0 bytes), not that it has the full size, and stores the
        // whole buffer; after a shorter value the rest of the buffer is
        // uninitialised in C, here it is zero.
        // Port note: each branch ends in accept, so one Invoke stores only the
        // first parameter it carries (AMT_IN, AMT_OUT, F_ACC, CURRENCY, then
        // ISSUER); kept.

        // Set AMT_IN state
        if matches!(is_am, Ok(n) if n > 0) {
            let am_value = u64::from_be_bytes(am_param);
            if am_value == 0 {
                rollback(b"IIE :: Error: AMT_IN must be positive", line!() as i64);
            }
            if state::set(am_key, &am_param).is_err() {
                rollback(b"IIE :: Error: Failed to set AMT_IN state", line!() as i64);
            }
            trace::num(b"am_value", am_value as i64);
            accept(
                b"IIE :: Accepted : AMT_IN state set successfully",
                line!() as i64,
            );
        }

        // Set AMT_OUT state
        if matches!(is_ao, Ok(n) if n > 0) {
            let ao_value = u64::from_be_bytes(ao_param);
            if ao_value == 0 {
                rollback(b"IIE :: Error: AMT_OUT must be positive", line!() as i64);
            }
            if state::set(ao_key, &ao_param).is_err() {
                rollback(b"IIE :: Error: Failed to set AMT_OUT state", line!() as i64);
            }
            trace::num(b"ao_value", ao_value as i64);
            accept(
                b"IIE :: Accepted : AMT_OUT state set successfully",
                line!() as i64,
            );
        }

        // Set F_ACC state
        if matches!(is_ac, Ok(n) if n > 0) {
            if eq20(&ac_param, &hook_acc) {
                rollback(
                    b"IIE :: Error: F_ACC cannot match hook account",
                    line!() as i64,
                );
            }
            if state::set(ac_key, &ac_param).is_err() {
                rollback(b"IIE :: Error: Failed to set F_ACC state", line!() as i64);
            }
            trace::trace(b"ac_param", &ac_param, true);
            accept(
                b"IIE :: Accepted : F_ACC state set successfully",
                line!() as i64,
            );
        }

        // Set CURRENCY state
        if matches!(is_cur, Ok(n) if n > 0) {
            if state::set(cur_key, &cur_param).is_err() {
                rollback(
                    b"IIE :: Error: Failed to set CURRENCY state",
                    line!() as i64,
                );
            }
            accept(
                b"IIE :: Accepted : CURRENCY state set successfully",
                line!() as i64,
            );
        }

        // Set ISSUER state
        if matches!(is_iss, Ok(n) if n > 0) {
            if state::set(iss_key, &iss_param).is_err() {
                rollback(b"IIE :: Error: Failed to set ISSUER state", line!() as i64);
            }
            accept(
                b"IIE :: Accepted : ISSUER state set successfully",
                line!() as i64,
            );
        }

        rollback(
            b"IIE :: Error: No valid parameters provided for invoke",
            line!() as i64,
        );
    }

    // Handle ttPAYMENT (type 0)
    if matches!(tt, Ok(tt::PAYMENT)) {
        // Load parameters from state. The amounts are signed here, as in the
        // original (int64_t), so a value with the top bit set is rejected.
        let mut am_state = [0u8; 8];
        if state::get(am_key, &mut am_state).is_err() {
            rollback(b"IIE :: Error: AMT_IN state not set", line!() as i64);
        }
        let exact_amount = u64::from_be_bytes(am_state) as i64;
        if exact_amount <= 0 {
            rollback(b"IIE :: Error: AMT_IN must be positive", line!() as i64);
        }

        let mut ao_state = [0u8; 8];
        if state::get(ao_key, &mut ao_state).is_err() {
            rollback(b"IIE :: Error: AMT_OUT state not set", line!() as i64);
        }

        let amount_out = u64::from_be_bytes(ao_state) as i64;
        if amount_out <= 0 {
            rollback(b"IIE :: Error: AMT_OUT must be positive", line!() as i64);
        }
        let mut ftxn_acc: AccountId = [0; 20];
        if state::get(ac_key, &mut ftxn_acc).is_err() {
            rollback(b"IIE :: Error: F_ACC state not set", line!() as i64);
        }

        let mut currency = [0u8; 20];
        if state::get(cur_key, &mut currency).is_err() {
            rollback(b"IIE :: Error: CURRENCY state not set", line!() as i64);
        }
        let mut issuer: AccountId = [0; 20];
        if state::get(iss_key, &mut issuer).is_err() {
            rollback(b"IIE :: Error: ISSUER state not set", line!() as i64);
        }

        if eq20(&ftxn_acc, &hook_acc) {
            rollback(
                b"IIE :: Error: F_ACC cannot match hook account",
                line!() as i64,
            );
        }

        // Validate incoming payment
        let mut amount_buffer = [0u8; 8];
        let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
        let otxn_drops = amount_to_drops(&amount_buffer);
        let amount_xfl = float_set(-6, otxn_drops);
        let amount_int = float_int_abs(amount_xfl);

        trace::num(b"exact_amount", exact_amount);
        trace::num(b"amount_int", amount_int);

        // Ensure the payment is XAH
        // Port note: the original header lists "Incoming IOU payments" under
        // Accepts, but its code rolls back here for an issued amount (it does
        // not fit the 8-byte buffer); the code is what is kept.
        if !matches!(amount_len, Ok(8)) {
            rollback(b"IIE :: Error: Non-XAH payment rejected", line!() as i64);
        }

        // Port note: `exact_amount * 1000000` is a signed multiplication in
        // the original, undefined in C when it overflows; here it wraps, as
        // the compiled wasm does.
        let exact_amount_drops = exact_amount.wrapping_mul(1_000_000) as u64;

        // Check if payment matches exact_amount (drops)
        if otxn_drops as u64 != exact_amount_drops {
            rollback(
                b"IIE :: Error: Payment amount doesn't match AMT_IN",
                line!() as i64,
            );
        }

        // Reserve space for the emitted transaction
        let _ = etxn::reserve(1);

        // Prepare IOU amount in XFL format
        let _iou_amount_xfl = float_set(0, amount_out); // Convert uint64 to XFL
                                                        // Port note: the original computes `iou_amount_xfl` from AMT_OUT but
                                                        // then serialises `amount_xfl`, the incoming XAH amount, so the
                                                        // emitted payment is for as many tokens as XAH were received (AMT_IN)
                                                        // and AMT_OUT only has to be positive. It probably meant
                                                        // `iou_amount_xfl`. The behaviour is kept.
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
                b"IIE :: Error: Failed to serialize IOU amount",
                line!() as i64,
            );
        }

        // Prepare the IOU payment transaction
        let tx = buffer!(txn::ISSUED_PAYMENT_SIZE);
        let prepared = txn::issued_payment(
            tx,
            &ftxn_acc,
            amount_xfl,
            &currency,
            &issuer,
            Some(0),
            Some(0),
        );

        // Emit the transaction and check if it was successful.
        // PREPARE_PAYMENT_SIMPLE_TRUSTLINE ignores host errors, which then
        // make the emit fail; a payment that cannot be built ends in the same
        // rollback.
        let emitted = match prepared {
            Ok(len) => etxn::emit(&tx[..len.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok(),
            Err(_) => false,
        };
        if !emitted {
            rollback(
                b"IIE :: Error: Failed to emit IOU transaction",
                line!() as i64,
            );
        }

        accept(
            b"IIE :: Accepted : Payment received and IOU forwarded successfully",
            line!() as i64,
        );
    }

    rollback(
        b"IIE :: Error: Transaction type not supported",
        line!() as i64,
    )
}
