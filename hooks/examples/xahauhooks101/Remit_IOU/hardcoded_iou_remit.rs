//! Hardcoded IOU Remit: emits a hardcoded IOU token remit when an incoming
//! payment of an exact XAH amount is received. Uses the Remit transaction
//! type, so the trustline is created automatically.
//!
//! Rust port of Remit_IOU/hardcoded_iou_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming, exact amount).
//! No parameters: the recipient account, IOU amount, currency and issuer are
//! hardcoded below; replace them as needed. Any payment of 10 XAH triggers
//! the hardcoded IOU remit.
//!
//! Accepts: outgoing payments; incoming XAH payments that match the exact
//! amount. Rejects: incoming XAH payments that do not match the exact amount.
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

/// Configure the IOU amount to remit (as uint64 in smallest units).
const AMOUNT_OUT: u64 = 5; // 5 IOU tokens

/// Configure Account to remit the payment to.
static FTXN_ACC: AccountId = [
    0x58, 0xBF, 0x50, 0x22, 0x87, 0x21, 0xCF, 0x7E, 0x6B, 0x3A, 0xE4, 0x5A, 0xCE, 0xFE, 0xEB, 0x71,
    0x97, 0x4C, 0xA5, 0x71,
];

/// Configure IOU currency code (20 bytes, e.g., "XPN").
static CURRENCY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'X', b'P', b'N', 0, 0, 0, 0, 0,
];

/// Configure IOU issuer (hardcoded issuer account).
static ISSUER: AccountId = [
    0xB9, 0x59, 0xD6, 0xAC, 0x9D, 0x15, 0x89, 0x17, 0xEC, 0x26, 0x9E, 0xAC, 0x05, 0x70, 0x19, 0x07,
    0x4F, 0x56, 0xD6, 0x39,
];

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

    trace::msg(b"HIR :: Hardcoded IOU Remit :: Called.");

    // Configure an exact amount to receive
    let exact_amount_value: u64 = 10; // 10 XAH
    let exact_amount_drops: u64 = exact_amount_value * 1_000_000; // Convert to drops

    // Get hook account
    let hook_acc = hook::account().unwrap_or([0; 20]);

    // Get origin account
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    // Transaction type
    let otxn_tt = otxn::txn_type();

    // If the transaction is outgoing from the hook account, accept it
    // Port note: only an outgoing Payment is accepted here. Any other outgoing
    // transaction type (the C header says "Outgoing transactions") carries on
    // and is rolled back below as "Non-XAH payment", so install on Payment only.
    if eq20(&hook_acc, &otxn_acc) && matches!(otxn_tt, Ok(tt::PAYMENT)) {
        done!(b"HIR :: Outgoing payment accepted.");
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

    // Trace the values (in XAH)
    trace::num(b"exact_amount_value", exact_amount_value as i64);
    trace::num(b"amount_int", amount_int);

    // Ensure the payment is XAH
    if !matches!(amount_len, Ok(8)) {
        nope!(b"HIR :: Error: Non-XAH payment rejected.");
    }

    // Check if the payment is equal to the exact amount
    // (int64_t against uint64_t in C: an unsigned comparison)
    if otxn_drops as u64 != exact_amount_drops {
        nope!(b"HIR :: Error: Payment amount doesn't match exact_amount_value.");
    }

    // Convert IOU amount to XFL format
    let iou_amount_xfl = match Xfl::new(0, AMOUNT_OUT as i64) {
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
        Some(&CURRENCY[..]),
        Some(&ISSUER),
        sf::Amount,
    ) {
        Ok(n) => n.min(49),
        Err(_) => nope!(b"HIR :: Error: Failed to serialize IOU amount."),
    };

    txn[233 + amount_len_out] = 0xE1; // End AmountEntry
    txn[234 + amount_len_out] = 0xF1; // End Amounts array

    let amounts_len = 4 + amount_len_out + 2;

    // Fill transaction fields
    if let Ok(acc) = hook::account() {
        txn[71..91].copy_from_slice(&acc);
    }

    txn[93..113].copy_from_slice(&FTXN_ACC);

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
        Err(_) => nope!(b"HIR :: Error: Fee calculation failed."),
    };

    txn[26..34].copy_from_slice(&txn::drops_to_amount(fee));

    // Emit transaction
    if etxn::emit(&txn[..total_size]).is_err() {
        nope!(b"HIR :: Error: Failed to emit remit.");
    }

    done!(b"HIR :: Payment received and IOU remitted successfully.")
}
