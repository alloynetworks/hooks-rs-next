//! Invoke Multi Native Emit: emits native XAH payments to up to 3 accounts,
//! for an amount set via Invoke parameters (kept in hook state), when the
//! incoming XAH payment matches the exact amount set by Invoke parameter.
//!
//! Rust port of Emit_Native/invoke_multi_native_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payment of the exact amount) and Invoke (to
//! set the parameters).
//! Invoke parameters, sent by the hook account itself:
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64).
//! - `AMT_OUT` (8 bytes): the amount to emit (XAH, big-endian uint64).
//! - `F_ACC1` (20 bytes): first recipient account (AccountID).
//! - `F_ACC2` (20 bytes): second recipient account (AccountID).
//! - `F_ACC3` (20 bytes): third recipient account (AccountID).
//!
//! Accepts: outgoing payments, an Invoke from the hook account that sets
//! parameters, and incoming XAH payments that match `AMT_IN` exactly (the hook
//! then emits `AMT_OUT` XAH to each configured recipient). Rejects: an Invoke
//! that is not from the hook account, and everything else.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

// State keys for AMT_IN and AMT_OUT (also the names of the parameters)
const AMT_IN_KEY: &[u8; 6] = b"AMT_IN";
const AMT_OUT_KEY: &[u8; 7] = b"AMT_OUT";

// State keys for F_ACC: 8 bytes, the name followed by two zero bytes
const F_ACC1_KEY: [u8; 8] = 0x465F_4143_4331_0000u64.to_be_bytes(); // "F_ACC1"
const F_ACC2_KEY: [u8; 8] = 0x465F_4143_4332_0000u64.to_be_bytes(); // "F_ACC2"
const F_ACC3_KEY: [u8; 8] = 0x465F_4143_4333_0000u64.to_be_bytes(); // "F_ACC3"

/// `AMOUNT_TO_DROPS`: the drops of a native amount, -2 for an issued amount.
#[inline(always)]
fn amount_to_drops(amount: &[u8; 8]) -> i64 {
    match txn::amount_to_drops(amount) {
        Some(drops) => drops as i64,
        None => -2,
    }
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"IMNE :: Invoke Multi Native Emit :: Called.");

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
            b"IMNE :: Accepted :: Outgoing payment accepted",
            line!() as i64,
        );
    }

    // Parameters for invoke transactions
    let mut amt_in_param = [0u8; 8];
    let is_amt_in = otxn::param(AMT_IN_KEY, &mut amt_in_param);

    let mut amt_out_param = [0u8; 8];
    let is_amt_out = otxn::param(AMT_OUT_KEY, &mut amt_out_param);

    // Handle ttINVOKE (type 99) for setting parameters
    if matches!(tt, Ok(tt::INVOKE)) {
        // Verify hook owner
        if !eq20(&otxn_acc, &hook_acc) {
            rollback(
                b"IMNE :: Error: Only hook owner can change settings",
                line!() as i64,
            );
        }

        let mut params_set = false;

        // Port note: the original only checks that AMT_IN / AMT_OUT are
        // present (more than 0 bytes), not that they are 8 bytes, and stores
        // the whole buffer; after a shorter value the rest of the buffer is
        // uninitialised in C, here it is zero.
        // Port note: the AMT_IN and AMT_OUT branches end in accept (their
        // `params_set = 1` is never used), so an Invoke that carries one of
        // them stores only that parameter; several F_ACC parameters can be
        // stored by one Invoke. Kept.

        // Set AMT_IN state
        if matches!(is_amt_in, Ok(n) if n > 0) {
            let amt_in_value = u64::from_be_bytes(amt_in_param);
            if amt_in_value == 0 {
                rollback(b"IMNE :: Error: AMT_IN must be positive", line!() as i64);
            }
            if state::set(AMT_IN_KEY, &amt_in_param).is_err() {
                rollback(b"IMNE :: Error: Failed to set AMT_IN state", line!() as i64);
            }
            trace::num(b"amt_in_value", amt_in_value as i64);
            accept(
                b"IMNE :: Accepted :: AMT_IN state set successfully",
                line!() as i64,
            );
        }

        // Set AMT_OUT state
        if matches!(is_amt_out, Ok(n) if n > 0) {
            let amt_out_value = u64::from_be_bytes(amt_out_param);
            if amt_out_value == 0 {
                rollback(b"IMNE :: Error: AMT_OUT must be positive", line!() as i64);
            }
            if state::set(AMT_OUT_KEY, &amt_out_param).is_err() {
                rollback(
                    b"IMNE :: Error: Failed to set AMT_OUT state",
                    line!() as i64,
                );
            }
            trace::num(b"amt_out_value", amt_out_value as i64);
            accept(
                b"IMNE :: Accepted :: AMT_OUT state set successfully",
                line!() as i64,
            );
        }

        // Set F_ACC1 state
        let mut facc_param: AccountId = [0; 20];
        if matches!(otxn::param(b"F_ACC1", &mut facc_param), Ok(20)) {
            if state::set(&F_ACC1_KEY, &facc_param).is_err() {
                rollback(b"IMNE :: Error: Failed to set F_ACC1 state", line!() as i64);
            }
            trace::trace(b"facc_param", &facc_param, true);
            params_set = true;
        }

        // Set F_ACC2 state
        if matches!(otxn::param(b"F_ACC2", &mut facc_param), Ok(20)) {
            if state::set(&F_ACC2_KEY, &facc_param).is_err() {
                rollback(b"IMNE :: Error: Failed to set F_ACC2 state", line!() as i64);
            }
            trace::trace(b"facc_param", &facc_param, true);
            params_set = true;
        }

        // Set F_ACC3 state
        if matches!(otxn::param(b"F_ACC3", &mut facc_param), Ok(20)) {
            if state::set(&F_ACC3_KEY, &facc_param).is_err() {
                rollback(b"IMNE :: Error: Failed to set F_ACC3 state", line!() as i64);
            }
            trace::trace(b"facc_param", &facc_param, true);
            params_set = true;
        }

        if params_set {
            accept(
                b"IMNE :: Accepted :: Parameters updated successfully",
                line!() as i64,
            );
        } else {
            rollback(
                b"IMNE :: Error: No valid parameters provided for invoke",
                line!() as i64,
            );
        }
    }

    // Handle ttPAYMENT (type 0)
    if matches!(tt, Ok(tt::PAYMENT)) {
        // Load parameters from state. The amounts are signed here, as in the
        // original (int64_t), so a value with the top bit set is rejected.
        let mut amt_in_state = [0u8; 8];
        if state::get(AMT_IN_KEY, &mut amt_in_state).is_err() {
            rollback(b"IMNE :: Error: AMT_IN state not set", line!() as i64);
        }
        let exact_amount = u64::from_be_bytes(amt_in_state) as i64;
        if exact_amount <= 0 {
            rollback(b"IMNE :: Error: AMT_IN must be positive", line!() as i64);
        }

        let mut amt_out_state = [0u8; 8];
        if state::get(AMT_OUT_KEY, &mut amt_out_state).is_err() {
            rollback(b"IMNE :: Error: AMT_OUT state not set", line!() as i64);
        }
        let amount_out = u64::from_be_bytes(amt_out_state) as i64;
        if amount_out <= 0 {
            rollback(b"IMNE :: Error: AMT_OUT must be positive", line!() as i64);
        }

        // Check incoming payment amount
        let amount_buffer = buffer!(48);
        let amount_len = otxn::field(sf::Amount, amount_buffer);
        let otxn_drops = amount_to_drops(&[
            amount_buffer[0],
            amount_buffer[1],
            amount_buffer[2],
            amount_buffer[3],
            amount_buffer[4],
            amount_buffer[5],
            amount_buffer[6],
            amount_buffer[7],
        ]);
        // Port note: the original header lists "Incoming IOU payments" under
        // Accepts, but its code rolls back here for an issued amount (48
        // bytes); the code is what is kept.
        if !matches!(amount_len, Ok(8)) {
            rollback(b"IMNE :: Error: Non-XAH payment rejected", line!() as i64);
        }
        // Port note: `exact_amount * 1000000` (and `amount_out * 1000000`
        // below) is a signed multiplication in the original, undefined in C
        // when it overflows; here it wraps, as the compiled wasm does.
        let exact_amount_drops = exact_amount.wrapping_mul(1_000_000);
        if otxn_drops != exact_amount_drops {
            rollback(
                b"IMNE :: Error: Payment amount doesn't match AMT_IN",
                line!() as i64,
            );
        }

        // Load F_ACC states
        let mut f_acc1: AccountId = [0; 20];
        let mut f_acc2: AccountId = [0; 20];
        let mut f_acc3: AccountId = [0; 20];

        let set1 = matches!(state::get(&F_ACC1_KEY, &mut f_acc1), Ok(20));
        let set2 = matches!(state::get(&F_ACC2_KEY, &mut f_acc2), Ok(20));
        let set3 = matches!(state::get(&F_ACC3_KEY, &mut f_acc3), Ok(20));
        let configured_accounts = set1 as u32 + set2 as u32 + set3 as u32;

        if configured_accounts == 0 {
            rollback(
                b"IMNE :: Error: No valid destination accounts set",
                line!() as i64,
            );
        }

        let _ = etxn::reserve(configured_accounts);

        // Port note: the original counts the configured accounts and then
        // pays the first `configured_accounts` entries of its account array.
        // When the configured accounts are not the leading ones (say only
        // F_ACC2 is set) it reads an entry that was never written
        // (uninitialised memory in C). This port does the evident intent: it
        // pays exactly the accounts that are configured. With F_ACC1.. set in
        // order the two behave the same.
        let mut i = 0u32;
        while {
            guard!(3); // the original guards with 60; 3 is the real bound
            i < 3
        } {
            let (configured, f_acc) = match i {
                0 => (set1, &f_acc1),
                1 => (set2, &f_acc2),
                _ => (set3, &f_acc3),
            };
            if configured {
                // Prepare payment transaction
                let amount_out_drops = amount_out.wrapping_mul(1_000_000);
                let tx = buffer!(txn::XRP_PAYMENT_SIZE);
                let prepared =
                    txn::xrp_payment(tx, f_acc, amount_out_drops as u64, Some(0), Some(0));
                // Emit the transaction. PREPARE_PAYMENT_SIMPLE ignores host
                // errors, which then make the emit fail; a payment that
                // cannot be built ends in the same rollback.
                let emitted = match prepared {
                    Ok(len) => etxn::emit(&tx[..len.min(txn::XRP_PAYMENT_SIZE)]).is_ok(),
                    Err(_) => false,
                };
                if !emitted {
                    rollback(b"IMNE :: Error: Failed to emit transaction", line!() as i64);
                }
            }
            i += 1;
        }
        accept(
            b"IMNE :: Accepted :: Payment received and forwarded to all accounts successfully",
            line!() as i64,
        );
    }

    rollback(
        b"IMNE :: Error: Transaction type not supported",
        line!() as i64,
    )
}
