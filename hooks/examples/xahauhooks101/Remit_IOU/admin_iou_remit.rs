//! Admin IOU Remit: lets a designated admin account trigger IOU token remits
//! from the hook account with an Invoke. Uses the Remit transaction type, so
//! the trustline is created automatically.
//!
//! Rust port of Remit_IOU/admin_iou_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (admin only), Payment (outgoing only).
//! Install parameters:
//! - `ADMIN` (20 bytes): admin account ID that can trigger remits
//! - `CURRENCY` (20 bytes): IOU currency code
//! - `ISSUER` (20 bytes): IOU issuer account
//!
//! Usage: the admin sends an Invoke with `AMT` (8 bytes, IOU amount as a
//! big-endian uint64) and `DEST` (20 bytes, destination account). The hook
//! emits a Remit from the hook account to DEST for AMT.
//!
//! Accepts: Invoke from the admin with valid AMT and DEST; outgoing
//! transactions. Rejects: invalid parameters, emission failures.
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

    trace::msg(b"AIR :: Admin IOU Remit :: Called.");

    // Only process Invoke transactions
    if !matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        done!(b"AIR :: Non-INVOKE transaction passed through.");
    }

    // Get hook account
    let hook_acc = match hook::account() {
        Ok(a) => a,
        Err(_) => nope!(b"AIR :: Failed to get hook account."),
    };

    // Get originating account
    let mut otxn_acc: AccountId = [0; 20];
    if !matches!(otxn::field(sf::Account, &mut otxn_acc), Ok(20)) {
        nope!(b"AIR :: Failed to get origin account.");
    }

    // Pass through outgoing transactions
    if eq20(&hook_acc, &otxn_acc) {
        done!(b"AIR :: Outgoing transaction passed through.");
    }

    // Get admin account from hook param
    let mut admin_acc: AccountId = [0; 20];
    if !matches!(hook::param(b"ADMIN", &mut admin_acc), Ok(20)) {
        nope!(b"AIR :: Error: ADMIN parameter not set.");
    }

    // Check if invoker is admin
    if !eq20(&otxn_acc, &admin_acc) {
        done!(b"AIR :: Non-admin invoke passed through.");
    }

    // Get currency from hook param
    let mut currency = [0u8; 20];
    if !matches!(hook::param(b"CURRENCY", &mut currency), Ok(20)) {
        nope!(b"AIR :: Error: CURRENCY parameter not set.");
    }

    // Get issuer from hook param
    let mut issuer: AccountId = [0; 20];
    if !matches!(hook::param(b"ISSUER", &mut issuer), Ok(20)) {
        nope!(b"AIR :: Error: ISSUER parameter not set.");
    }

    // Get AMT from invoke params
    let mut amt_buf = [0u8; 8];
    if !matches!(otxn::param(b"AMT", &mut amt_buf), Ok(8)) {
        nope!(b"AIR :: Error: AMT parameter not provided.");
    }

    // Get DEST from invoke params
    let mut dest_acc: AccountId = [0; 20];
    if !matches!(otxn::param(b"DEST", &mut dest_acc), Ok(20)) {
        nope!(b"AIR :: Error: DEST parameter not provided.");
    }

    let amt_iou = u64::from_be_bytes(amt_buf);
    if amt_iou == 0 {
        nope!(b"AIR :: Error: AMT must be positive.");
    }

    // Convert to XFL format. The C does not check float_set: an error code
    // would go on to float_sto, which then fails.
    let amount_xfl = match Xfl::new(0, amt_iou as i64) {
        Ok(x) => x,
        Err(e) => Xfl::from_raw(e.code()),
    };

    // Build Amounts array
    txn[229] = 0xF0; // sfAmounts array start
    txn[230] = 0x5C;

    txn[231] = 0xE0; // sfAmountEntry object start
    txn[232] = 0x5B;

    let amount_len = match amount_xfl.to_sto(
        &mut txn[233..282],
        Some(&currency[..]),
        Some(&issuer),
        sf::Amount,
    ) {
        Ok(n) => n.min(49),
        Err(_) => nope!(b"AIR :: Error: Failed to serialize amount."),
    };

    txn[233 + amount_len] = 0xE1; // End AmountEntry
    txn[234 + amount_len] = 0xF1; // End Amounts array

    let amounts_len = 4 + amount_len + 2;

    // Fill transaction fields
    if let Ok(acc) = hook::account() {
        txn[71..91].copy_from_slice(&acc);
    }

    txn[93..113].copy_from_slice(&dest_acc);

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
        Err(_) => nope!(b"AIR :: Error: Fee calculation failed."),
    };

    txn[26..34].copy_from_slice(&txn::drops_to_amount(fee));

    // Emit transaction
    if etxn::emit(&txn[..total_size]).is_err() {
        nope!(b"AIR :: Error: Emit failed.");
    }

    done!(b"AIR :: IOU remitted successfully.")
}
