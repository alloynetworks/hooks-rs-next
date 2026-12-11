//! Invoke IOU Remit: emits an IOU token remit to an account and for an amount
//! kept in hook state, which the owner sets with Invoke transactions. Incoming
//! payments trigger the remit based on that configuration. Uses the Remit
//! transaction type, so the trustline is created automatically.
//!
//! Rust port of Remit_IOU/invoke_iou_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (owner sets state), Payment (incoming, exact amount;
//! outgoing).
//! Parameters, set one per Invoke from the hook account (the first one found,
//! in this order, is stored and the Invoke ends):
//! - `AMT_IN` (8 bytes): the exact amount to receive (XAH, big-endian uint64)
//! - `AMT_OUT` (8 bytes): the IOU amount to remit (big-endian uint64)
//! - `F_ACC` (20 bytes): recipient account (AccountID)
//! - `CURRENCY` (20 bytes): IOU currency code
//! - `ISSUER` (20 bytes): IOU issuer account
//!
//! Incoming XAH payments matching `AMT_IN` trigger the IOU remit to `F_ACC`.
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

/// Size of the Remit template up to and including EmitDetails.
const BASE_SIZE: usize = 229;

// State keys (also the names of the Invoke parameters)
const AM_KEY: &[u8] = b"AMT_IN";
const AO_KEY: &[u8] = b"AMT_OUT";
const AC_KEY: &[u8] = b"F_ACC";
const CUR_KEY: &[u8] = b"CURRENCY";
const ISS_KEY: &[u8] = b"ISSUER";

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // Base Remit transaction template (229 bytes). The Amounts array
    // (sfAmounts 0xF0 0x5C, holding sfAmountEntry 0xE0 0x5B objects) is
    // appended at 229.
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

    trace::msg(b"IVOIR :: Invoke IOU Remit :: Called.");

    let hook_acc = hook::account().unwrap_or([0; 20]);

    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    let otxn_tt = otxn::txn_type();

    if eq20(&hook_acc, &otxn_acc) && matches!(otxn_tt, Ok(tt::PAYMENT)) {
        done!(b"IVOIR :: Outgoing payment accepted.");
    }

    // Handle ttINVOKE for setting parameters
    if matches!(otxn_tt, Ok(tt::INVOKE)) {
        if !eq20(&otxn_acc, &hook_acc) {
            nope!(b"IVOIR :: Error: Only hook owner can change settings.");
        }

        // Port note: the C only checks that each parameter is present and not
        // empty (`> 0`), not that it has the full length, and then stores the
        // whole buffer. For a shorter value the rest of the buffer is
        // uninitialised in C; here it is zero. The intent was probably an
        // exact length check (8 or 20 bytes), as in invoke_multi_iou_remit.
        let mut am_param = [0u8; 8];
        if matches!(otxn::param(AM_KEY, &mut am_param), Ok(n) if n > 0) {
            let am_value = u64::from_be_bytes(am_param);
            if am_value == 0 {
                nope!(b"IVOIR :: Error: AMT_IN must be positive.");
            }
            if state::set(AM_KEY, &am_param).is_err() {
                nope!(b"IVOIR :: Error: Failed to set AMT_IN state.");
            }
            trace::num(b"am_value", am_value as i64);
            done!(b"IVOIR :: AMT_IN state set successfully.");
        }

        let mut ao_param = [0u8; 8];
        if matches!(otxn::param(AO_KEY, &mut ao_param), Ok(n) if n > 0) {
            let ao_value = u64::from_be_bytes(ao_param);
            if ao_value == 0 {
                nope!(b"IVOIR :: Error: AMT_OUT must be positive.");
            }
            if state::set(AO_KEY, &ao_param).is_err() {
                nope!(b"IVOIR :: Error: Failed to set AMT_OUT state.");
            }
            trace::num(b"ao_value", ao_value as i64);
            done!(b"IVOIR :: AMT_OUT state set successfully.");
        }

        let mut ac_param: AccountId = [0; 20];
        if matches!(otxn::param(AC_KEY, &mut ac_param), Ok(n) if n > 0) {
            if eq20(&ac_param, &hook_acc) {
                nope!(b"IVOIR :: Error: F_ACC cannot match hook account.");
            }
            if state::set(AC_KEY, &ac_param).is_err() {
                nope!(b"IVOIR :: Error: Failed to set F_ACC state.");
            }
            trace::trace(b"ac_param", &ac_param, true);
            done!(b"IVOIR :: F_ACC state set successfully.");
        }

        let mut cur_param = [0u8; 20];
        if matches!(otxn::param(CUR_KEY, &mut cur_param), Ok(n) if n > 0) {
            if state::set(CUR_KEY, &cur_param).is_err() {
                nope!(b"IVOIR :: Error: Failed to set CURRENCY state.");
            }
            done!(b"IVOIR :: CURRENCY state set successfully.");
        }

        let mut iss_param: AccountId = [0; 20];
        if matches!(otxn::param(ISS_KEY, &mut iss_param), Ok(n) if n > 0) {
            if state::set(ISS_KEY, &iss_param).is_err() {
                nope!(b"IVOIR :: Error: Failed to set ISSUER state.");
            }
            done!(b"IVOIR :: ISSUER state set successfully.");
        }

        nope!(b"IVOIR :: Error: No valid parameters provided for invoke.");
    }

    // Handle ttPAYMENT
    if matches!(otxn_tt, Ok(tt::PAYMENT)) {
        // Load state
        let mut am_state = [0u8; 8];
        if state::get(AM_KEY, &mut am_state).is_err() {
            nope!(b"IVOIR :: Error: AMT_IN state not set.");
        }

        let exact_amount = u64::from_be_bytes(am_state);
        if exact_amount == 0 {
            nope!(b"IVOIR :: Error: AMT_IN must be positive.");
        }

        let mut ao_state = [0u8; 8];
        if state::get(AO_KEY, &mut ao_state).is_err() {
            nope!(b"IVOIR :: Error: AMT_OUT state not set.");
        }

        let amount_out = u64::from_be_bytes(ao_state);
        if amount_out == 0 {
            nope!(b"IVOIR :: Error: AMT_OUT must be positive.");
        }

        let mut ftxn_acc: AccountId = [0; 20];
        if state::get(AC_KEY, &mut ftxn_acc).is_err() {
            nope!(b"IVOIR :: Error: F_ACC state not set.");
        }

        let mut currency = [0u8; 20];
        if state::get(CUR_KEY, &mut currency).is_err() {
            nope!(b"IVOIR :: Error: CURRENCY state not set.");
        }

        let mut issuer: AccountId = [0; 20];
        if state::get(ISS_KEY, &mut issuer).is_err() {
            nope!(b"IVOIR :: Error: ISSUER state not set.");
        }

        if eq20(&ftxn_acc, &hook_acc) {
            nope!(b"IVOIR :: Error: F_ACC cannot match hook account.");
        }

        // Validate incoming payment
        let mut amount_buffer = [0u8; 8];
        let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
        // AMOUNT_TO_DROPS: -2 for a non-native amount.
        let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
            Some(drops) => drops as i64,
            None => -2,
        };
        // The C does not check float_set or float_int: an error code is
        // passed on and traced like a value.
        let amount_xfl = match Xfl::new(-6, otxn_drops) {
            Ok(x) => x,
            Err(e) => Xfl::from_raw(e.code()),
        };
        let amount_int = match amount_xfl.to_int(0, true) {
            Ok(v) => v as i64,
            Err(e) => e.code(),
        };

        trace::num(b"exact_amount", exact_amount as i64);
        trace::num(b"amount_int", amount_int);

        // Port note: the C header lists incoming IOU payments under
        // "Accepts", but the code rolls them back: the 48-byte issued amount
        // is read into an 8-byte buffer, so it fails this check or the amount
        // check below. Kept as the code does it.
        if !matches!(amount_len, Ok(8)) {
            nope!(b"IVOIR :: Error: Non-XAH payment rejected.");
        }

        // The multiplication wraps, and int64_t against uint64_t is an
        // unsigned comparison, as in C.
        let exact_amount_drops = exact_amount.wrapping_mul(1_000_000);
        if otxn_drops as u64 != exact_amount_drops {
            nope!(b"IVOIR :: Error: Payment amount doesn't match AMT_IN.");
        }

        // Convert IOU amount to XFL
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
            Err(_) => nope!(b"IVOIR :: Error: Failed to serialize IOU amount."),
        };

        txn[233 + amount_len_out] = 0xE1; // End AmountEntry
        txn[234 + amount_len_out] = 0xF1; // End Amounts array

        let amounts_len = 4 + amount_len_out + 2;

        // Fill transaction fields
        if let Ok(acc) = hook::account() {
            txn[71..91].copy_from_slice(&acc);
        }
        txn[93..113].copy_from_slice(&ftxn_acc);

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
            Err(_) => nope!(b"IVOIR :: Error: Fee calculation failed."),
        };
        txn[26..34].copy_from_slice(&txn::drops_to_amount(fee));

        if etxn::emit(&txn[..total_size]).is_err() {
            nope!(b"IVOIR :: Error: Failed to emit remit.");
        }

        done!(b"IVOIR :: Payment received and IOU remitted successfully.");
    }

    nope!(b"IVOIR :: Error: Transaction type not supported.")
}
