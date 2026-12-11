//! Install Multi IOU Remit: emits IOU token remits to two accounts and for
//! an amount set with install parameters, when an incoming XAH payment matches
//! the exact amount. Each recipient gets its own Remit transaction, so the
//! trustlines are created automatically.
//!
//! Rust port of Remit_IOU/install_multi_iou_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming, exact amount).
//! Install parameters:
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64)
//! - `AMT_OUT` (8 bytes): the IOU amount to remit (big-endian uint64)
//! - `F_ACC1` (20 bytes): first recipient account (AccountID)
//! - `F_ACC2` (20 bytes): second recipient account (AccountID)
//! - `CURRENCY` (20 bytes): IOU currency code
//! - `ISSUER` (20 bytes): IOU issuer account
//!
//! Incoming XAH payments matching `AMT_IN` trigger IOU remits to both
//! recipients.
//!
//! Accepts: outgoing payments; incoming XAH payments that match AMT_IN
//! exactly. Rejects: every other incoming payment.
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

/// Transaction template - used for both remit transactions.
///
/// The C file copies one constant template into two stack buffers with a
/// guarded loop. Here each use of the macro is its own 350-byte buffer that
/// already holds the template, so there is nothing to copy.
macro_rules! txn_template {
    () => {{
        #[rustfmt::skip]
        let txn = buffer!(350, [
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
        txn
    }};
}

/// Size of the Remit template up to and including EmitDetails.
const BASE_SIZE: usize = 229;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"IMIR :: Install Multi IOU Remit :: Called.");

    let hook_acc = hook::account().unwrap_or([0; 20]);

    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // Get install parameters
    let mut exact_buf = [0u8; 8];
    if !matches!(hook::param(b"AMT_IN", &mut exact_buf), Ok(8)) {
        nope!(b"IMIR :: Error: AMT_IN not set.");
    }

    let exact_amount = u64::from_be_bytes(exact_buf);
    if exact_amount == 0 {
        nope!(b"IMIR :: Error: AMT_IN cannot be zero.");
    }

    let mut amount_out_buf = [0u8; 8];
    if !matches!(hook::param(b"AMT_OUT", &mut amount_out_buf), Ok(8)) {
        nope!(b"IMIR :: Error: AMT_OUT not set.");
    }

    let amount_out = u64::from_be_bytes(amount_out_buf);
    if amount_out == 0 {
        nope!(b"IMIR :: Error: AMT_OUT cannot be zero.");
    }

    let mut ftxn_acc1: AccountId = [0; 20];
    if !matches!(hook::param(b"F_ACC1", &mut ftxn_acc1), Ok(20)) {
        nope!(b"IMIR :: Error: F_ACC1 not set.");
    }

    let mut ftxn_acc2: AccountId = [0; 20];
    if !matches!(hook::param(b"F_ACC2", &mut ftxn_acc2), Ok(20)) {
        nope!(b"IMIR :: Error: F_ACC2 not set.");
    }

    let mut currency = [0u8; 20];
    if !matches!(hook::param(b"CURRENCY", &mut currency), Ok(20)) {
        nope!(b"IMIR :: Error: CURRENCY not set.");
    }

    let mut issuer: AccountId = [0; 20];
    if !matches!(hook::param(b"ISSUER", &mut issuer), Ok(20)) {
        nope!(b"IMIR :: Error: ISSUER not set.");
    }

    if eq20(&ftxn_acc1, &ftxn_acc2) {
        nope!(b"IMIR :: Error: Matching accounts found.");
    }

    let otxn_tt = otxn::txn_type();

    if eq20(&hook_acc, &otxn_acc) && matches!(otxn_tt, Ok(tt::PAYMENT)) {
        done!(b"IMIR :: Outgoing payment accepted.");
    }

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
        nope!(b"IMIR :: Error: Non-XAH payment rejected.");
    }

    // The multiplication wraps, and int64_t against uint64_t is an unsigned
    // comparison, as in C.
    let exact_amount_drops = exact_amount.wrapping_mul(1_000_000);
    if otxn_drops as u64 != exact_amount_drops {
        nope!(b"IMIR :: Error: Payment amount doesn't match AMT_IN.");
    }

    let _ = etxn::reserve(2);

    let iou_amount_xfl = match Xfl::new(0, amount_out as i64) {
        Ok(x) => x,
        Err(e) => Xfl::from_raw(e.code()),
    };

    // Both transaction buffers start as the template
    let txn1 = txn_template!();
    let txn2 = txn_template!();

    // Build first remit transaction
    txn1[229] = 0xF0; // sfAmounts array start
    txn1[230] = 0x5C;

    txn1[231] = 0xE0; // sfAmountEntry object start
    txn1[232] = 0x5B;

    let amount_len1 = match iou_amount_xfl.to_sto(
        &mut txn1[233..282],
        Some(&currency[..]),
        Some(&issuer),
        sf::Amount,
    ) {
        Ok(n) => n.min(49),
        Err(_) => nope!(b"IMIR :: Error: Failed to serialize amount 1."),
    };

    txn1[233 + amount_len1] = 0xE1; // End AmountEntry
    txn1[234 + amount_len1] = 0xF1; // End Amounts array

    let amounts_len1 = 4 + amount_len1 + 2;

    // Fill first transaction fields
    if let Ok(acc) = hook::account() {
        txn1[71..91].copy_from_slice(&acc);
    }
    txn1[93..113].copy_from_slice(&ftxn_acc1);

    let total_size1 = BASE_SIZE + amounts_len1;
    let _ = etxn::details(&mut txn1[113..229]);

    // Encode ledger sequences for txn1
    let mut seq = match ledger::seq() {
        Ok(s) => s as i64,
        Err(e) => e.code(),
    } + 1;
    txn1[15..19].copy_from_slice(&(seq as u32).to_be_bytes());

    seq += 4;
    txn1[21..25].copy_from_slice(&(seq as u32).to_be_bytes());

    // Calculate and encode fee for txn1
    let fee1 = match etxn::fee_base(&txn1[..total_size1]) {
        Ok(f) => f,
        Err(_) => nope!(b"IMIR :: Error: Fee calculation failed for txn1."),
    };
    txn1[26..34].copy_from_slice(&txn::drops_to_amount(fee1));

    // Build second remit transaction
    txn2[229] = 0xF0;
    txn2[230] = 0x5C;
    txn2[231] = 0xE0;
    txn2[232] = 0x5B;

    let amount_len2 = match iou_amount_xfl.to_sto(
        &mut txn2[233..282],
        Some(&currency[..]),
        Some(&issuer),
        sf::Amount,
    ) {
        Ok(n) => n.min(49),
        Err(_) => nope!(b"IMIR :: Error: Failed to serialize amount 2."),
    };

    txn2[233 + amount_len2] = 0xE1;
    txn2[234 + amount_len2] = 0xF1;

    let amounts_len2 = 4 + amount_len2 + 2;

    // Fill second transaction fields
    if let Ok(acc) = hook::account() {
        txn2[71..91].copy_from_slice(&acc);
    }
    txn2[93..113].copy_from_slice(&ftxn_acc2);

    let total_size2 = BASE_SIZE + amounts_len2;
    let _ = etxn::details(&mut txn2[113..229]);

    // Encode ledger sequences for txn2
    seq = match ledger::seq() {
        Ok(s) => s as i64,
        Err(e) => e.code(),
    } + 1;
    txn2[15..19].copy_from_slice(&(seq as u32).to_be_bytes());

    seq += 4;
    txn2[21..25].copy_from_slice(&(seq as u32).to_be_bytes());

    // Calculate and encode fee for txn2
    let fee2 = match etxn::fee_base(&txn2[..total_size2]) {
        Ok(f) => f,
        Err(_) => nope!(b"IMIR :: Error: Fee calculation failed for txn2."),
    };
    txn2[26..34].copy_from_slice(&txn::drops_to_amount(fee2));

    // Emit both transactions
    if etxn::emit(&txn1[..total_size1]).is_err() || etxn::emit(&txn2[..total_size2]).is_err() {
        nope!(b"IMIR :: Error: Failed to emit remit transactions.");
    }

    done!(b"IMIR :: Payment received and IOU remitted to multiple accounts successfully.")
}
