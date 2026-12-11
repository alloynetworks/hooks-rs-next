//! Invoke Multi IOU Emit: emits IOU token payments to up to 3 accounts set via
//! Invoke parameters (kept in hook state), when the incoming XAH payment
//! matches the exact amount set by Invoke parameter.
//!
//! Rust port of Emit_IOU/invoke_multi_iou_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payment of the exact amount) and Invoke (to
//! set the parameters).
//! Invoke parameters, sent by the hook account itself, one per Invoke:
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64).
//! - `AMT_OUT` (8 bytes): the IOU amount to emit (big-endian uint64).
//! - `F_ACC1` (20 bytes): first recipient account (AccountID).
//! - `F_ACC2` (20 bytes): second recipient account (AccountID).
//! - `F_ACC3` (20 bytes): third recipient account (AccountID).
//! - `CURRENCY` (20 bytes): IOU currency code.
//! - `ISSUER` (20 bytes): IOU issuer account.
//!
//! Accepts: outgoing payments, an Invoke from the hook account that sets a
//! parameter, and incoming XAH payments that match `AMT_IN` exactly (the hook
//! then emits `AMT_OUT` tokens to each configured recipient). Rejects: an
//! Invoke that is not from the hook account, and everything else.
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

    trace::msg(b"IMIE :: Invoke Multi IOU Emit :: Called.");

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
            b"IMIE :: Accepted :: Outgoing payment accepted",
            line!() as i64,
        );
    }

    // Parameters for invoke transactions; the names are also the state keys
    let amt_in_key = b"AMT_IN";
    let mut amt_in_param = [0u8; 8];
    let is_amt_in = otxn::param(amt_in_key, &mut amt_in_param);

    let amt_out_key = b"AMT_OUT";
    let mut amt_out_param = [0u8; 8];
    let is_amt_out = otxn::param(amt_out_key, &mut amt_out_param);

    let facc1_key = b"F_ACC1";
    let mut facc1_param: AccountId = [0; 20];
    let is_facc1 = otxn::param(facc1_key, &mut facc1_param);

    let facc2_key = b"F_ACC2";
    let mut facc2_param: AccountId = [0; 20];
    let is_facc2 = otxn::param(facc2_key, &mut facc2_param);

    let facc3_key = b"F_ACC3";
    let mut facc3_param: AccountId = [0; 20];
    let is_facc3 = otxn::param(facc3_key, &mut facc3_param);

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
                b"IMIE :: Error: Only hook owner can change settings",
                line!() as i64,
            );
        }

        // Port note: the original only checks that a parameter is present
        // (more than 0 bytes), not that it has the full size, and stores the
        // whole buffer; after a shorter value the rest of the buffer is
        // uninitialised in C, here it is zero.
        // Port note: each branch ends in accept, so one Invoke stores only the
        // first parameter it carries (AMT_IN, AMT_OUT, F_ACC1, F_ACC2, F_ACC3,
        // CURRENCY, then ISSUER); kept.

        // Set AMT_IN state
        if matches!(is_amt_in, Ok(n) if n > 0) {
            let amt_in_value = u64::from_be_bytes(amt_in_param);
            if amt_in_value == 0 {
                rollback(b"IMIE :: Error: AMT_IN must be positive", line!() as i64);
            }
            if state::set(amt_in_key, &amt_in_param).is_err() {
                rollback(b"IMIE :: Error: Failed to set AMT_IN state", line!() as i64);
            }
            trace::num(b"amt_in_value", amt_in_value as i64);
            accept(
                b"IMIE :: Accepted :: AMT_IN state set successfully",
                line!() as i64,
            );
        }

        // Set AMT_OUT state
        if matches!(is_amt_out, Ok(n) if n > 0) {
            let amt_out_value = u64::from_be_bytes(amt_out_param);
            if amt_out_value == 0 {
                rollback(b"IMIE :: Error: AMT_OUT must be positive", line!() as i64);
            }
            if state::set(amt_out_key, &amt_out_param).is_err() {
                rollback(
                    b"IMIE :: Error: Failed to set AMT_OUT state",
                    line!() as i64,
                );
            }
            trace::num(b"amt_out_value", amt_out_value as i64);
            accept(
                b"IMIE :: Accepted :: AMT_OUT state set successfully",
                line!() as i64,
            );
        }

        // Set F_ACC1 state
        if matches!(is_facc1, Ok(n) if n > 0) {
            if state::set(facc1_key, &facc1_param).is_err() {
                rollback(b"IMIE :: Error: Failed to set F_ACC1 state", line!() as i64);
            }
            trace::trace(b"facc1_param", &facc1_param, true);
            accept(
                b"IMIE :: Accepted :: F_ACC1 state set successfully",
                line!() as i64,
            );
        }

        // Set F_ACC2 state
        if matches!(is_facc2, Ok(n) if n > 0) {
            if state::set(facc2_key, &facc2_param).is_err() {
                rollback(b"IMIE :: Error: Failed to set F_ACC2 state", line!() as i64);
            }
            trace::trace(b"facc2_param", &facc2_param, true);
            accept(
                b"IMIE :: Accepted :: F_ACC2 state set successfully",
                line!() as i64,
            );
        }

        // Set F_ACC3 state
        if matches!(is_facc3, Ok(n) if n > 0) {
            if state::set(facc3_key, &facc3_param).is_err() {
                rollback(b"IMIE :: Error: Failed to set F_ACC3 state", line!() as i64);
            }
            trace::trace(b"facc3_param", &facc3_param, true);
            accept(
                b"IMIE :: Accepted :: F_ACC3 state set successfully",
                line!() as i64,
            );
        }

        // Set CURRENCY state
        if matches!(is_cur, Ok(n) if n > 0) {
            if state::set(cur_key, &cur_param).is_err() {
                rollback(
                    b"IMIE :: Error: Failed to set CURRENCY state",
                    line!() as i64,
                );
            }
            accept(
                b"IMIE :: Accepted :: CURRENCY state set successfully",
                line!() as i64,
            );
        }

        // Set ISSUER state
        if matches!(is_iss, Ok(n) if n > 0) {
            if state::set(iss_key, &iss_param).is_err() {
                rollback(b"IMIE :: Error: Failed to set ISSUER state", line!() as i64);
            }
            accept(
                b"IMIE :: Accepted :: ISSUER state set successfully",
                line!() as i64,
            );
        }

        rollback(
            b"IMIE :: Error: No valid parameters provided for invoke",
            line!() as i64,
        );
    }

    // Handle ttPAYMENT (type 0)
    if matches!(tt, Ok(tt::PAYMENT)) {
        // Load parameters from state. The amounts are signed here, as in the
        // original (int64_t), so a value with the top bit set is rejected.
        let mut amt_in_state = [0u8; 8];
        if state::get(amt_in_key, &mut amt_in_state).is_err() {
            rollback(b"IMIE :: Error: AMT_IN state not set", line!() as i64);
        }
        let exact_amount = u64::from_be_bytes(amt_in_state) as i64;
        if exact_amount <= 0 {
            rollback(b"IMIE :: Error: AMT_IN must be positive", line!() as i64);
        }

        let mut amt_out_state = [0u8; 8];
        if state::get(amt_out_key, &mut amt_out_state).is_err() {
            rollback(b"IMIE :: Error: AMT_OUT state not set", line!() as i64);
        }
        let amount_out = u64::from_be_bytes(amt_out_state) as i64;
        if amount_out <= 0 {
            rollback(b"IMIE :: Error: AMT_OUT must be positive", line!() as i64);
        }

        let mut currency = [0u8; 20];
        if state::get(cur_key, &mut currency).is_err() {
            rollback(b"IMIE :: Error: CURRENCY state not set", line!() as i64);
        }

        let mut issuer: AccountId = [0; 20];
        if state::get(iss_key, &mut issuer).is_err() {
            rollback(b"IMIE :: Error: ISSUER state not set", line!() as i64);
        }

        // Count configured accounts
        let mut configured_accounts = 0u32;
        let mut facc1: AccountId = [0; 20];
        let mut facc2: AccountId = [0; 20];
        let mut facc3: AccountId = [0; 20];

        if matches!(state::get(facc1_key, &mut facc1), Ok(20)) {
            configured_accounts += 1;
        }
        if matches!(state::get(facc2_key, &mut facc2), Ok(20)) {
            configured_accounts += 1;
        }
        if matches!(state::get(facc3_key, &mut facc3), Ok(20)) {
            configured_accounts += 1;
        }

        if configured_accounts == 0 {
            rollback(
                b"IMIE :: Error: No recipient accounts configured",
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
            rollback(b"IMIE :: Error: Non-XAH payment rejected", line!() as i64);
        }

        // Port note: `exact_amount * 1000000` is a signed multiplication in
        // the original, undefined in C when it overflows; here it wraps, as
        // the compiled wasm does.
        let exact_amount_drops = exact_amount.wrapping_mul(1_000_000) as u64;

        // Check if payment matches exact_amount (drops)
        if otxn_drops as u64 != exact_amount_drops {
            rollback(
                b"IMIE :: Error: Payment amount doesn't match AMT_IN",
                line!() as i64,
            );
        }

        // Reserve space for emitted transactions
        let _ = etxn::reserve(configured_accounts);

        // Prepare IOU amount in XFL format
        // Port note: the original declares `amount_xfl` a second time here,
        // in the same scope as the one above, which is a redefinition error
        // in C (the file does not compile as published). The evident intent
        // is done: the emitted amount is this second value, AMT_OUT tokens.
        let amount_xfl = float_set(0, amount_out); // Convert uint64 to XFL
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
                b"IMIE :: Error: Failed to serialize IOU amount",
                line!() as i64,
            );
        }

        // Emit to configured accounts
        // Port note: the original does not use the result of the state reads
        // to decide whom to pay: it pays every account that differs from the
        // hook account and whose first byte is not zero. A configured account
        // equal to the hook account, or one whose ID starts with a zero byte,
        // is therefore skipped silently, and a failed emit is tolerated as
        // long as one payment is emitted. Kept.
        let mut emitted = 0u32;

        if !eq20(&facc1, &hook_acc) && facc1[0] != 0 {
            let tx1 = buffer!(txn::ISSUED_PAYMENT_SIZE);
            let prepared = txn::issued_payment(
                tx1,
                &facc1,
                amount_xfl,
                &currency,
                &issuer,
                Some(0),
                Some(0),
            );
            if let Ok(len) = prepared {
                if etxn::emit(&tx1[..len.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok() {
                    emitted += 1;
                }
            }
        }

        if !eq20(&facc2, &hook_acc) && facc2[0] != 0 {
            let tx2 = buffer!(txn::ISSUED_PAYMENT_SIZE);
            let prepared = txn::issued_payment(
                tx2,
                &facc2,
                amount_xfl,
                &currency,
                &issuer,
                Some(0),
                Some(0),
            );
            if let Ok(len) = prepared {
                if etxn::emit(&tx2[..len.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok() {
                    emitted += 1;
                }
            }
        }

        if !eq20(&facc3, &hook_acc) && facc3[0] != 0 {
            let tx3 = buffer!(txn::ISSUED_PAYMENT_SIZE);
            let prepared = txn::issued_payment(
                tx3,
                &facc3,
                amount_xfl,
                &currency,
                &issuer,
                Some(0),
                Some(0),
            );
            if let Ok(len) = prepared {
                if etxn::emit(&tx3[..len.min(txn::ISSUED_PAYMENT_SIZE)]).is_ok() {
                    emitted += 1;
                }
            }
        }

        if emitted == 0 {
            rollback(
                b"IMIE :: Error: Failed to emit any IOU transactions",
                line!() as i64,
            );
        }

        accept(
            b"IMIE :: Accepted : Payment received and IOU forwarded successfully",
            line!() as i64,
        );
    }

    rollback(
        b"IMIE :: Error: Transaction type not supported",
        line!() as i64,
    )
}
