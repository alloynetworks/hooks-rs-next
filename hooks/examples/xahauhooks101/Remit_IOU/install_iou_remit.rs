//! Install IOU Remit: emits an IOU token remit to an account and for an
//! amount set with install parameters, when an incoming XAH payment matches
//! the exact amount set with an install parameter. Uses the Remit transaction
//! type, so the trustline is created automatically.
//!
//! Rust port of Remit_IOU/install_iou_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming, exact amount).
//! Install parameters:
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64)
//! - `AMT_OUT` (8 bytes): the IOU amount to remit (big-endian uint64)
//! - `F_ACC` (20 bytes): recipient account (AccountID)
//! - `CURRENCY` (20 bytes): IOU currency code
//! - `ISSUER` (20 bytes): IOU issuer account
//!
//! Incoming XAH payments must match `AMT_IN` exactly to trigger the IOU remit
//! to `F_ACC`.
//!
//! Accepts: outgoing payments; incoming XAH payments that match the exact
//! amount. Rejects: every other incoming payment.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

/// Accepts with the source line as the code, like `DONE` in the C file.
macro_rules! done {
    ($msg:expr) => {
        accept($msg, line!() as i64)
    };
}

/// Rolls back with the source line as the code, like `NOPE` in the C file.
macro_rules! nope {
    ($msg:expr) => {
        rollback($msg, line!() as i64)
    };
}

/// Size of the Remit template up to and including EmitDetails.
const BASE_SIZE: usize = 229;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // Base Remit transaction template (229 bytes). The Amounts array
    // (sfAmounts 0xF0 0x5C, holding sfAmountEntry 0xE0 0x5B objects) is
    // appended at 229.
    #[rustfmt::skip]
    let txn = buffer!(350, [
        /* size,upto */
        /*   3,   0 */ 0x12, 0x00, 0x5F,                                     // ttREMIT
        /*   5,   3 */ 0x22, 0x80, 0x00, 0x00, 0x00,                         // Flags
        /*   5,   8 */ 0x24, 0x00, 0x00, 0x00, 0x00,                         // Sequence
        /*   6,  13 */ 0x20, 0x1A, 0x00, 0x00, 0x00, 0x00,                   // FirstLedgerSequence
        /*   6,  19 */ 0x20, 0x1B, 0x00, 0x00, 0x00, 0x00,                   // LastLedgerSequence
        /*   9,  25 */ 0x68, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Fee
        /*  35,  34 */ 0x73, 0x21, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, // SigningPubKey
        /*  22,  69 */ 0x81, 0x14, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,  // Account
        /*  22,  91 */ 0x83, 0x14, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,  // Destination
        /* 116, 113 */ // EmitDetails (zero until etxn::details fills it in)
        /*   0, 229 */ // Amounts array appended here
    ]);

    trace::msg(b"IIR :: Install IOU Remit :: Called.");

    // Get hook account
    let hook_acc = hook::account().unwrap_or([0; 20]);

    // Get origin account
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // Get install parameters
    let mut exact_buf = [0u8; 8];
    if !matches!(hook::param(b"AMT_IN", &mut exact_buf), Ok(8)) {
        nope!(b"IIR :: Error: AMT_IN parameter not set.");
    }

    let exact_amount = u64::from_be_bytes(exact_buf);
    if exact_amount == 0 {
        nope!(b"IIR :: Error: AMT_IN cannot be zero.");
    }

    let mut amount_out_buf = [0u8; 8];
    if !matches!(hook::param(b"AMT_OUT", &mut amount_out_buf), Ok(8)) {
        nope!(b"IIR :: Error: AMT_OUT parameter not set.");
    }

    let amount_out = u64::from_be_bytes(amount_out_buf);
    if amount_out == 0 {
        nope!(b"IIR :: Error: AMT_OUT cannot be zero.");
    }

    let mut ftxn_acc: AccountId = [0; 20];
    if !matches!(hook::param(b"F_ACC", &mut ftxn_acc), Ok(20)) {
        nope!(b"IIR :: Error: F_ACC parameter not set.");
    }

    let mut currency = [0u8; 20];
    if !matches!(hook::param(b"CURRENCY", &mut currency), Ok(20)) {
        nope!(b"IIR :: Error: CURRENCY parameter not set.");
    }

    let mut issuer: AccountId = [0; 20];
    if !matches!(hook::param(b"ISSUER", &mut issuer), Ok(20)) {
        nope!(b"IIR :: Error: ISSUER parameter not set.");
    }

    // Ensure the accounts are unique
    if eq20(&ftxn_acc, &hook_acc) {
        nope!(b"IIR :: Error: F_ACC matches hook account.");
    }

    // Transaction type
    let otxn_tt = otxn::txn_type();

    // If the transaction is outgoing from the hook account, accept it
    if eq20(&hook_acc, &otxn_acc) && matches!(otxn_tt, Ok(tt::PAYMENT)) {
        done!(b"IIR :: Outgoing payment accepted.");
    }

    // Buffer to hold the amount field from the transaction
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    // AMOUNT_TO_DROPS: -2 for a non-native amount.
    let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
        Some(drops) => drops as i64,
        None => -2,
    };
    // The C does not check float_set or float_int: an error code is passed on
    // and traced like a value.
    let amount_xfl = match Xfl::new(-6, otxn_drops) {
        Ok(x) => x,
        Err(e) => Xfl::from_raw(e.code()),
    };
    let amount_int = match amount_xfl.to_int(0, true) {
        Ok(v) => v as i64,
        Err(e) => e.code(),
    };

    trace::num(b"exactAmount", exact_amount as i64);
    trace::num(b"amount_int", amount_int);

    // Ensure the payment is XAH
    // Port note: the C header lists incoming IOU payments under "Accepts", but
    // the code rolls them back: the 48-byte issued amount is read into an
    // 8-byte buffer, so it fails this check or the amount check below. Kept
    // as the code does it.
    if !matches!(amount_len, Ok(8)) {
        nope!(b"IIR :: Error: Non-XAH payment rejected.");
    }

    // Check if the payment is equal to the exact amount (drops)
    // (the multiplication wraps, and int64_t against uint64_t is an unsigned
    // comparison, as in C)
    let exact_amount_drops = exact_amount.wrapping_mul(1_000_000);
    if otxn_drops as u64 != exact_amount_drops {
        nope!(b"IIR :: Error: Payment amount doesn't match AMT_IN.");
    }

    // Convert IOU amount to XFL format
    let iou_amount_xfl = match Xfl::new(0, amount_out as i64) {
        Ok(x) => x,
        Err(e) => Xfl::from_raw(e.code()),
    };

    // Build Amounts array
    txn[229] = 0xF0; // sfAmounts array start
    txn[230] = 0x5C;

    txn[231] = 0xE0; // sfAmountEntry object start
    txn[232] = 0x5B;

    let amount_len_out = match iou_amount_xfl.to_sto(
        &mut txn[233..282],
        Some(&currency[..]),
        Some(&issuer),
        sf::Amount,
    ) {
        Ok(n) => n.min(49),
        Err(_) => nope!(b"IIR :: Error: Failed to serialize IOU amount."),
    };

    txn[233 + amount_len_out] = 0xE1; // End AmountEntry
    txn[234 + amount_len_out] = 0xF1; // End Amounts array

    let amounts_len = 4 + amount_len_out + 2;

    // Fill transaction fields
    if let Ok(acc) = hook::account() {
        txn[71..91].copy_from_slice(&acc);
    }

    txn[93..113].copy_from_slice(&ftxn_acc);

    // Prepare for emission
    let _ = etxn::reserve(1);

    let total_size = BASE_SIZE + amounts_len;

    let _ = etxn::details(&mut txn[113..229]);

    // Encode ledger sequences
    let mut seq = match ledger::seq() {
        Ok(s) => s as i64,
        Err(e) => e.code(),
    } + 1;
    txn[15..19].copy_from_slice(&(seq as u32).to_be_bytes());

    seq += 4;
    txn[21..25].copy_from_slice(&(seq as u32).to_be_bytes());

    // Calculate and encode fee
    let fee = match etxn::fee_base(&txn[..total_size]) {
        Ok(f) => f,
        Err(_) => nope!(b"IIR :: Error: Fee calculation failed."),
    };

    txn[26..34].copy_from_slice(&txn::drops_to_amount(fee));

    // Emit transaction
    if etxn::emit(&txn[..total_size]).is_err() {
        nope!(b"IIR :: Error: Failed to emit remit.");
    }

    done!(b"IIR :: Payment received and IOU remitted successfully.")
}
