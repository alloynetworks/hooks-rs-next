//! IIE :: Invoked Invoke Emit: emits a single Invoke transaction to a
//! destination the hook owner sets at runtime. The owner sends an Invoke with
//! the DEST parameter, which is stored in hook state; a Payment transaction
//! then emits to the current DEST.
//!
//! Rust port of Emit_Invoke/invoke_invoke_emit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment, Invoke (for setting DEST by the hook owner).
//! Parameters:
//! - `DEST` (20 bytes, on the Invoke, required for setting): destination
//!   account that receives the emitted Invoke transaction.
//!
//! Deploy the hook to your account. To set DEST, the hook owner sends an
//! Invoke transaction with the `DEST` parameter; only the hook owner can do
//! so. A payment triggers an emitted Invoke transaction to the current DEST
//! and rolls back if DEST is not set in state.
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

/// State key and Invoke parameter name of the destination.
const DEST_KEY: &[u8; 4] = b"DEST";

/// `PREPARE_TXN` of the C original: reserves the emission, then fills in the
/// ledger limits, the account, EmitDetails and the fee. Returns the length of
/// the transaction. Every return value is ignored, as in the original.
#[inline(always)]
fn prepare_txn(txn: &mut [u8; TXN_SIZE]) -> usize {
    let _ = etxn::reserve(1);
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
    trace::msg(b"IIE :: Invoked Invoke Emit :: Called");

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

    // If this is an Invoke transaction, allow the hook owner to set DEST
    if matches!(otxn_tt, Ok(tt::INVOKE)) {
        if !eq20(&hook_acc, &otxn_acc) {
            rollback(
                b"IIE :: Error :: Only hook owner can set DEST.",
                line!() as i64,
            );
        }
        let mut dest_buf: AccountId = [0; 20];
        if !matches!(otxn::param(DEST_KEY, &mut dest_buf), Ok(20)) {
            rollback(
                b"IIE :: Error :: DEST parameter not set or invalid.",
                line!() as i64,
            );
        }
        if state::set(DEST_KEY, &dest_buf).is_err() {
            rollback(
                b"IIE :: Error :: Could not set DEST in state.",
                line!() as i64,
            );
        }
        accept(b"IIE :: Success :: DEST set in state.", line!() as i64);
    }

    // Only process Payment transactions
    // Port note: the C header says "incoming payments only", but the original
    // never compares the sender with the hook account, so a payment sent by
    // the hook account (and a payment of any currency) emits too. Kept.
    if !matches!(otxn_tt, Ok(tt::PAYMENT)) {
        accept(
            b"IIE :: Success :: Not a payment, skipping.",
            line!() as i64,
        );
    }

    // Fetch DEST from state
    let mut dest_buf: AccountId = [0; 20];
    if !matches!(state::get(DEST_KEY, &mut dest_buf), Ok(20)) {
        rollback(b"IIE :: Error :: DEST not set in state.", line!() as i64);
    }

    // Set destination to the runtime parameter from state
    txn[DEST_OUT..DEST_OUT + 20].copy_from_slice(&dest_buf);

    // Set account to the hook account
    txn[ACCOUNT_OUT..ACCOUNT_OUT + 20].copy_from_slice(&hook_acc);

    // Set destination tag to 0
    txn[DTAG_OUT..DTAG_OUT + 4].copy_from_slice(&0u32.to_be_bytes());

    // Prepare transaction (set FLS, LLS, fee, etc.)
    let len = prepare_txn(txn);

    // Emit the invoke transaction
    let emithash = match etxn::emit(&txn[..len]) {
        Ok(hash) => hash,
        Err(_) => rollback(b"IIE :: Error :: Emit failed.", line!() as i64),
    };
    trace::trace(b"emithash", &emithash, true);
    accept(
        b"IIE :: Success :: Payment received, invoke emitted.",
        line!() as i64,
    )
}
