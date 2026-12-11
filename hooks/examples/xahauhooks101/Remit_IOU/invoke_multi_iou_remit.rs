//! Invoke Multi IOU Remit: emits IOU token remits to two accounts, with the
//! amount kept in hook state, which the owner sets with Invoke transactions.
//! Incoming payments trigger remits to both recipients based on that
//! configuration. Each recipient gets its own Remit transaction, so the
//! trustlines are created automatically.
//!
//! Rust port of Remit_IOU/invoke_multi_iou_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (owner sets state), Payment (incoming, exact amount;
//! outgoing).
//! Parameters, set one per Invoke from the hook account (the first one found
//! with the right length, in this order, is stored and the Invoke ends):
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64)
//! - `AMT_OUT` (8 bytes): the IOU amount to remit (big-endian uint64)
//! - `F_ACC1` (20 bytes): first recipient account (AccountID)
//! - `F_ACC2` (20 bytes): second recipient account (AccountID)
//! - `CURRENCY` (20 bytes): IOU currency code
//! - `ISSUER` (20 bytes): IOU issuer account
//!
//! Incoming XAH payments matching `AMT_IN` trigger IOU remits to both
//! accounts.
//!
//! Accepts: Invoke from the owner that sets a parameter; outgoing payments;
//! incoming XAH payments that match AMT_IN. Rejects: Invoke from anyone else;
//! every other incoming payment; missing state configuration; other
//! transaction types.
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

// State keys (also the names of the Invoke parameters)
const AM_KEY: &[u8] = b"AMT_IN";
const AO_KEY: &[u8] = b"AMT_OUT";
const AC1_KEY: &[u8] = b"F_ACC1";
const AC2_KEY: &[u8] = b"F_ACC2";
const CUR_KEY: &[u8] = b"CURRENCY";
const ISS_KEY: &[u8] = b"ISSUER";

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"IVMIR :: Invoke Multi IOU Remit :: Called.");

    let hook_acc = hook::account().unwrap_or([0; 20]);

    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    let otxn_tt = otxn::txn_type();

    if eq20(&hook_acc, &otxn_acc) && matches!(otxn_tt, Ok(tt::PAYMENT)) {
        done!(b"IVMIR :: Outgoing payment accepted.");
    }

    // Handle ttINVOKE
    if matches!(otxn_tt, Ok(tt::INVOKE)) {
        if !eq20(&otxn_acc, &hook_acc) {
            nope!(b"IVMIR :: Error: Only hook owner can change settings.");
        }

        // One buffer for every parameter, as in C. A value is only used when
        // the host wrote exactly the expected number of bytes.
        let mut param = [0u8; 20];

        // Set AMT_IN
        if matches!(otxn::param(AM_KEY, &mut param), Ok(8)) {
            let val = u64::from_be_bytes([
                param[0], param[1], param[2], param[3], param[4], param[5], param[6], param[7],
            ]);
            if val == 0 {
                nope!(b"IVMIR :: Error: AMT_IN must be positive.");
            }
            if state::set(AM_KEY, &param[..8]).is_err() {
                nope!(b"IVMIR :: Error: Failed to set AMT_IN.");
            }
            done!(b"IVMIR :: AMT_IN set successfully.");
        }

        // Set AMT_OUT
        if matches!(otxn::param(AO_KEY, &mut param), Ok(8)) {
            let val = u64::from_be_bytes([
                param[0], param[1], param[2], param[3], param[4], param[5], param[6], param[7],
            ]);
            if val == 0 {
                nope!(b"IVMIR :: Error: AMT_OUT must be positive.");
            }
            if state::set(AO_KEY, &param[..8]).is_err() {
                nope!(b"IVMIR :: Error: Failed to set AMT_OUT.");
            }
            done!(b"IVMIR :: AMT_OUT set successfully.");
        }

        // Set F_ACC1
        if matches!(otxn::param(AC1_KEY, &mut param), Ok(20)) {
            if eq20(&param, &hook_acc) {
                nope!(b"IVMIR :: Error: F_ACC1 cannot match hook account.");
            }
            if state::set(AC1_KEY, &param).is_err() {
                nope!(b"IVMIR :: Error: Failed to set F_ACC1.");
            }
            done!(b"IVMIR :: F_ACC1 set successfully.");
        }

        // Set F_ACC2
        if matches!(otxn::param(AC2_KEY, &mut param), Ok(20)) {
            if eq20(&param, &hook_acc) {
                nope!(b"IVMIR :: Error: F_ACC2 cannot match hook account.");
            }
            if state::set(AC2_KEY, &param).is_err() {
                nope!(b"IVMIR :: Error: Failed to set F_ACC2.");
            }
            done!(b"IVMIR :: F_ACC2 set successfully.");
        }

        // Set CURRENCY
        if matches!(otxn::param(CUR_KEY, &mut param), Ok(20)) {
            if state::set(CUR_KEY, &param).is_err() {
                nope!(b"IVMIR :: Error: Failed to set CURRENCY.");
            }
            done!(b"IVMIR :: CURRENCY set successfully.");
        }

        // Set ISSUER
        if matches!(otxn::param(ISS_KEY, &mut param), Ok(20)) {
            if state::set(ISS_KEY, &param).is_err() {
                nope!(b"IVMIR :: Error: Failed to set ISSUER.");
            }
            done!(b"IVMIR :: ISSUER set successfully.");
        }

        nope!(b"IVMIR :: Error: No valid parameters provided.");
    }

    // Handle ttPAYMENT
    if matches!(otxn_tt, Ok(tt::PAYMENT)) {
        // Load all state
        let mut am_state = [0u8; 8];
        if state::get(AM_KEY, &mut am_state).is_err() {
            nope!(b"IVMIR :: Error: AMT_IN not set.");
        }
        let exact_amount = u64::from_be_bytes(am_state);

        let mut ao_state = [0u8; 8];
        if state::get(AO_KEY, &mut ao_state).is_err() {
            nope!(b"IVMIR :: Error: AMT_OUT not set.");
        }
        let amount_out = u64::from_be_bytes(ao_state);

        let mut ftxn_acc1: AccountId = [0; 20];
        if state::get(AC1_KEY, &mut ftxn_acc1).is_err() {
            nope!(b"IVMIR :: Error: F_ACC1 not set.");
        }

        let mut ftxn_acc2: AccountId = [0; 20];
        if state::get(AC2_KEY, &mut ftxn_acc2).is_err() {
            nope!(b"IVMIR :: Error: F_ACC2 not set.");
        }

        let mut currency = [0u8; 20];
        if state::get(CUR_KEY, &mut currency).is_err() {
            nope!(b"IVMIR :: Error: CURRENCY not set.");
        }

        let mut issuer: AccountId = [0; 20];
        if state::get(ISS_KEY, &mut issuer).is_err() {
            nope!(b"IVMIR :: Error: ISSUER not set.");
        }

        if eq20(&ftxn_acc1, &ftxn_acc2) {
            nope!(b"IVMIR :: Error: F_ACC1 and F_ACC2 cannot match.");
        }

        // Validate payment
        let mut amount_buffer = [0u8; 8];
        let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
        // AMOUNT_TO_DROPS: -2 for a non-native amount.
        let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
            Some(drops) => drops as i64,
            None => -2,
        };

        // Port note: the C header lists incoming IOU payments under
        // "Accepts", but the code rolls them back: the 48-byte issued amount
        // is read into an 8-byte buffer, so it fails this check or the amount
        // check below. Kept as the code does it.
        if !matches!(amount_len, Ok(8)) {
            nope!(b"IVMIR :: Error: Non-XAH payment rejected.");
        }

        // The multiplication wraps, and int64_t against uint64_t is an
        // unsigned comparison, as in C.
        let exact_amount_drops = exact_amount.wrapping_mul(1_000_000);
        if otxn_drops as u64 != exact_amount_drops {
            nope!(b"IVMIR :: Error: Payment amount doesn't match AMT_IN.");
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
            Err(_) => nope!(b"IVMIR :: Error: Failed to serialize amount 1."),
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
            Err(_) => nope!(b"IVMIR :: Error: Fee calc failed for txn1."),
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
            Err(_) => nope!(b"IVMIR :: Error: Failed to serialize amount 2."),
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
            Err(_) => nope!(b"IVMIR :: Error: Fee calc failed for txn2."),
        };
        txn2[26..34].copy_from_slice(&txn::drops_to_amount(fee2));

        // Emit both transactions
        if etxn::emit(&txn1[..total_size1]).is_err() || etxn::emit(&txn2[..total_size2]).is_err() {
            nope!(b"IVMIR :: Error: Failed to emit remit transactions.");
        }

        done!(b"IVMIR :: Payment received and IOU remitted to multiple accounts successfully.");
    }

    nope!(b"IVMIR :: Error: Transaction type not supported.")
}
