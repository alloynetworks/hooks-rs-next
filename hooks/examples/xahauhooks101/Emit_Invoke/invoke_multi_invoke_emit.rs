//! IMIE :: Invoke Multi Invoke Emit: emits up to three Invoke transactions,
//! each to a destination the hook owner sets at runtime with the DST1, DST2
//! and DST3 parameters of an Invoke transaction. A Payment transaction then
//! emits to every destination currently set.
//!
//! Rust port of Emit_Invoke/invoke_multi_invoke_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment, Invoke (for setting/clearing DST1/2/3 or resetting
//! all by the hook owner).
//! Parameters (all on an Invoke sent by the hook owner, all optional):
//! - `DST1` (20 bytes): first destination account
//! - `DST2` (20 bytes): second destination account
//! - `DST3` (20 bytes): third destination account
//! - `RSET` (any value): if present, clears all destinations
//!
//! Deploy the hook to your account. Only the hook owner can set or clear
//! DST1/2/3 or reset via Invoke. A payment triggers up to three emitted
//! Invoke transactions, one to each destination currently set, and rolls back
//! if no destination is set.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

/// Size of the transaction template in the C original: 118 bytes of fields
/// followed by 116 bytes for EmitDetails.
const C_TXN_SIZE: usize = 234;

// Port note: the C template is 234 bytes, with 116 bytes for EmitDetails,
// which is what the host writes for a hook without a callback, as here. The
// buffer has 22 more zero bytes at the end, so the hook keeps working if a
// cbak is added (the host then writes 138 bytes). The template bytes and all
// offsets are unchanged, and the length that is emitted is the one
// etxn::details reports.
const TXN_SIZE: usize = EMIT_OUT + etxn::DETAILS_SIZE;

// TX BUILDER: offsets into the template (FLAGS_OUT, at 4, is never written)
const DTAG_OUT: usize = 14;
const FLS_OUT: usize = 20;
const LLS_OUT: usize = 26;
const FEE_OUT: usize = 31;
const ACCOUNT_OUT: usize = 76;
const DEST_OUT: usize = 98;
const EMIT_OUT: usize = 118;

// State keys and Invoke parameter names.
const RSET_KEY: &[u8; 4] = b"RSET";
const DST1_KEY: &[u8; 4] = b"DST1";
const DST2_KEY: &[u8; 4] = b"DST2";
const DST3_KEY: &[u8; 4] = b"DST3";

/// `PREPARE_TXN` of the C original: reserves the emissions, then fills in the
/// ledger limits, the account, EmitDetails and the fee. Returns the length of
/// the transaction. Every return value is ignored, as in the original (the
/// reservation fails harmlessly after the first time).
#[inline(always)]
fn prepare_txn(txn: &mut [u8; TXN_SIZE]) -> usize {
    let _ = etxn::reserve(3);
    let fls = match ledger::seq() {
        Ok(seq) => seq,
        Err(e) => e.code() as u32,
    }
    .wrapping_add(1);
    txn[FLS_OUT..FLS_OUT + 4].copy_from_slice(&fls.to_be_bytes());
    txn[LLS_OUT..LLS_OUT + 4].copy_from_slice(&fls.wrapping_add(4).to_be_bytes());
    if let Ok(acc) = hook::account() {
        txn[ACCOUNT_OUT..ACCOUNT_OUT + 20].copy_from_slice(&acc);
    }
    let len = match etxn::details(&mut txn[EMIT_OUT..]) {
        Ok(n) => (EMIT_OUT + n).min(TXN_SIZE),
        Err(_) => C_TXN_SIZE,
    };
    let fee = match etxn::fee_base(&txn[..len]) {
        Ok(fee) => fee,
        Err(e) => e.code() as u64,
    };
    txn[FEE_OUT..FEE_OUT + 8].copy_from_slice(&txn::drops_to_amount(fee));
    trace::trace(b"txn", &txn[..len], true);
    len
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    #[rustfmt::skip]
    let txn = buffer!(TXN_SIZE, [
        /* size, upto, field name          */
        /*    3,    0, tt = Invoke         */ 0x12, 0x00, 0x63,
        /*    5,    3, flags               */ 0x22, 0x00, 0x00, 0x00, 0x00,
        /*    5,    8, sequence            */ 0x24, 0x00, 0x00, 0x00, 0x00,
        /*    5,   13, destinationtag      */ 0x2E, 0x00, 0x00, 0x00, 0x00,
        /*    6,   18, firstledgersequence */ 0x20, 0x1A, 0x00, 0x00, 0x00, 0x00,
        /*    6,   24, lastledgersequence  */ 0x20, 0x1B, 0x00, 0x00, 0x00, 0x00,
        /*    9,   30, fee                 */ 0x68, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xF4,
        /*   35,   39, signingpubkey       */ 0x73, 0x21, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        /*   22,   74, account             */ 0x81, 0x14, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        /*   22,   96, destination         */ 0x83, 0x14, 0x53, 0x2E, 0xD3, 0xB0, 0x7B, 0x2F, 0xB4, 0x3E, 0xA9, 0x7A, 0x71, 0x58, 0x1C, 0x76, 0xE5, 0x65, 0xEB, 0xCC, 0x15, 0x14,
        /*  116,  118, emit details        */
    ]);

    // Log entry for debugging
    trace::msg(b"IMIE :: Invoked Multi Invoke Emit :: Called");

    let otxn_tt = otxn::txn_type();

    // Get the Hook account (this account)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };
    trace::trace(b"hook_acc", &hook_acc, true);

    // Get the originating account (sender of payment or invoke)
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);
    trace::trace(b"otxn_acc", &otxn_acc, true);

    // If this is an Invoke transaction, allow the hook owner to set/clear
    // DST1/2/3 or reset all
    if matches!(otxn_tt, Ok(tt::INVOKE)) {
        if !eq20(&hook_acc, &otxn_acc) {
            rollback(
                b"IMIE :: Error :: Only hook owner can set DST1/2/3 or reset.",
                line!() as i64,
            );
        }
        let mut buf: AccountId = [0; 20];
        if otxn::param(RSET_KEY, &mut buf).is_ok() {
            // RSET present: clear all destinations
            let mut i = 0usize;
            while {
                guard!(20);
                i < 20
            } {
                buf[i] = 0;
                i += 1;
            }
            let _ = state::set(DST1_KEY, &buf);
            let _ = state::set(DST2_KEY, &buf);
            let _ = state::set(DST3_KEY, &buf);
            accept(
                b"IMIE :: Success :: All destinations reset.",
                line!() as i64,
            );
        }
        let mut set_any = false;
        // Port note: the three `Ok(0)` arms below are the original's "clear
        // DSTn if explicitly set to empty" branches (`len == 0`). The host
        // reports an empty parameter as DOESNT_EXIST, not as length 0, so
        // they are not expected to run; if one did, it would not clear the
        // entry but store the 20 bytes `buf` holds at that moment (stale data
        // in C, here zeros or the previous DSTn). Kept as written; a single
        // destination cannot be cleared, only all of them with RSET.
        // DST1
        match otxn::param(DST1_KEY, &mut buf) {
            Ok(20) => {
                let _ = state::set(DST1_KEY, &buf);
                set_any = true;
            }
            Ok(0) => {
                let _ = state::set(DST1_KEY, &buf);
            }
            _ => {}
        }
        // DST2
        match otxn::param(DST2_KEY, &mut buf) {
            Ok(20) => {
                let _ = state::set(DST2_KEY, &buf);
                set_any = true;
            }
            Ok(0) => {
                let _ = state::set(DST2_KEY, &buf);
            }
            _ => {}
        }
        // DST3
        match otxn::param(DST3_KEY, &mut buf) {
            Ok(20) => {
                let _ = state::set(DST3_KEY, &buf);
                set_any = true;
            }
            Ok(0) => {
                let _ = state::set(DST3_KEY, &buf);
            }
            _ => {}
        }
        if !set_any {
            rollback(
                b"IMIE :: Error :: No DST set. At least one required.",
                line!() as i64,
            );
        }
        accept(
            b"IMIE :: Success :: DST1/2/3 updated in state.",
            line!() as i64,
        );
    }

    // Only process Payment transactions
    // Port note: the C header says "incoming payments only", but the original
    // never compares the sender with the hook account, so a payment sent by
    // the hook account (and a payment of any currency) emits too. Kept.
    if !matches!(otxn_tt, Ok(tt::PAYMENT)) {
        accept(
            b"IMIE :: Success :: Not a payment, skipping.",
            line!() as i64,
        );
    }

    // Fetch DST1/2/3 from state, emit to each if set (not all zero)
    let mut dst1_buf: AccountId = [0; 20];
    let mut dst2_buf: AccountId = [0; 20];
    let mut dst3_buf: AccountId = [0; 20];
    let mut emits = 0u32;
    // Set account to the hook account
    txn[ACCOUNT_OUT..ACCOUNT_OUT + 20].copy_from_slice(&hook_acc);
    // Set destination tag to 0
    txn[DTAG_OUT..DTAG_OUT + 4].copy_from_slice(&0u32.to_be_bytes());

    if matches!(state::get(DST1_KEY, &mut dst1_buf), Ok(20)) {
        let mut is_zero = true;
        let mut i = 0usize;
        while {
            guard!(20);
            i < 20
        } {
            if dst1_buf[i] != 0 {
                is_zero = false;
                break;
            }
            i += 1;
        }
        if !is_zero {
            txn[DEST_OUT..DEST_OUT + 20].copy_from_slice(&dst1_buf);
            let len = prepare_txn(txn);
            let emithash1 = match etxn::emit(&txn[..len]) {
                Ok(hash) => hash,
                Err(_) => rollback(b"IMIE :: Error :: Emit 1 failed.", line!() as i64),
            };
            trace::trace(b"emithash1", &emithash1, true);
            emits += 1;
        }
    }
    if matches!(state::get(DST2_KEY, &mut dst2_buf), Ok(20)) {
        let mut is_zero = true;
        let mut i = 0usize;
        while {
            guard!(20);
            i < 20
        } {
            if dst2_buf[i] != 0 {
                is_zero = false;
                break;
            }
            i += 1;
        }
        if !is_zero {
            txn[DEST_OUT..DEST_OUT + 20].copy_from_slice(&dst2_buf);
            let len = prepare_txn(txn);
            let emithash2 = match etxn::emit(&txn[..len]) {
                Ok(hash) => hash,
                Err(_) => rollback(b"IMIE :: Error :: Emit 2 failed.", line!() as i64),
            };
            trace::trace(b"emithash2", &emithash2, true);
            emits += 1;
        }
    }
    if matches!(state::get(DST3_KEY, &mut dst3_buf), Ok(20)) {
        let mut is_zero = true;
        let mut i = 0usize;
        while {
            guard!(20);
            i < 20
        } {
            if dst3_buf[i] != 0 {
                is_zero = false;
                break;
            }
            i += 1;
        }
        if !is_zero {
            txn[DEST_OUT..DEST_OUT + 20].copy_from_slice(&dst3_buf);
            let len = prepare_txn(txn);
            let emithash3 = match etxn::emit(&txn[..len]) {
                Ok(hash) => hash,
                Err(_) => rollback(b"IMIE :: Error :: Emit 3 failed.", line!() as i64),
            };
            trace::trace(b"emithash3", &emithash3, true);
            emits += 1;
        }
    }
    if emits == 0 {
        rollback(b"IMIE :: Error :: No destinations set.", line!() as i64);
    }
    accept(
        b"IMIE :: Success :: Payment received, invokes emitted.",
        line!() as i64,
    )
}
