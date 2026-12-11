//! Install URI Remit: mints a URIToken on payments, using a URI set at installation time.
//!
//! Rust port of Remit_URI/install_uri_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment. Install parameter:
//! - `URI` (variable length, at most 511 bytes): the URI of the token to mint
//!
//! A payment makes the hook emit a Remit that mints a URIToken with that URI
//! to the payer; the payment is rolled back if the parameter is missing or
//! the Remit cannot be emitted. Other transaction types are accepted.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

// Tx builder offsets into the Remit template.
/// Length of the template before the URI length byte is counted.
const BYTES_LEN: usize = 238;
const FLS_OUT: usize = 20;
const LLS_OUT: usize = 26;
const DTAG_OUT: usize = 14;
const FEE_OUT: usize = 31;
const HOOK_ACC: usize = 76;
const OTX_ACC: usize = 98;
const URI_OUT: usize = 237;
const EMIT_OUT: usize = 118;

/// Fills in the Remit template and evaluates to the length of the
/// transaction. `$guard` is the bound of the loop that copies the URI.
macro_rules! prepare_remit_txn {
    ($txn:ident, $hook_acc:ident, $dest_acc:ident, $uri:expr, $uri_len:expr, $guard:expr) => {{
        let uri_len: usize = $uri_len;
        let _ = etxn::reserve(1);
        // A SourceTag on the payment becomes the DestinationTag of the Remit.
        // Port note: without a SourceTag the five 0x99 placeholder bytes stay
        // in the buffer, exactly as in the original. On the testnet the
        // emit is accepted and the transaction that lands carries no
        // DestinationTag: the ledger drops those bytes.
        if matches!(
            otxn::field(sf::SourceTag, &mut $txn[DTAG_OUT..DTAG_OUT + 4]),
            Ok(4)
        ) {
            $txn[DTAG_OUT - 1] = 0x2E;
        }
        let fls = match ledger::seq() {
            Ok(seq) => seq,
            Err(e) => e.code() as u32,
        }
        .wrapping_add(1);
        $txn[FLS_OUT..FLS_OUT + 4].copy_from_slice(&fls.to_be_bytes());
        let lls = fls.wrapping_add(4);
        $txn[LLS_OUT..LLS_OUT + 4].copy_from_slice(&lls.to_be_bytes());
        $txn[HOOK_ACC..HOOK_ACC + 20].copy_from_slice(&$hook_acc);
        $txn[OTX_ACC..OTX_ACC + 20].copy_from_slice(&$dest_acc);
        // vlURI: length, data, then the end marker 0xE1, byte by byte.
        // Port note: the length is written as one byte, as in the original,
        // which is only a valid length prefix up to 192 bytes; a longer URI
        // gives a malformed transaction and the emit fails.
        $txn[URI_OUT] = uri_len as u8;
        let mut i = 0usize;
        while {
            guard!($guard);
            i < uri_len
        } {
            if let (Some(dst), Some(src)) = ($txn.get_mut(URI_OUT + 1 + i), $uri.get(i)) {
                *dst = *src;
            }
            i += 1;
        }
        if let Some(end) = $txn.get_mut(URI_OUT + 1 + uri_len) {
            *end = 0xE1;
        }
        let _ = etxn::details(&mut $txn[EMIT_OUT..EMIT_OUT + 116]);
        let len = (BYTES_LEN + uri_len + 1).min(1000);
        let fee = match etxn::fee_base(&$txn[..len]) {
            Ok(fee) => fee as i64,
            Err(e) => e.code(),
        };
        let b = fee.to_be_bytes();
        $txn[FEE_OUT] = 0x40 + (b[0] & 0x3F);
        $txn[FEE_OUT + 1] = b[1];
        $txn[FEE_OUT + 2] = b[2];
        $txn[FEE_OUT + 3] = b[3];
        $txn[FEE_OUT + 4] = b[4];
        $txn[FEE_OUT + 5] = b[5];
        $txn[FEE_OUT + 6] = b[6];
        $txn[FEE_OUT + 7] = b[7];
        len
    }};
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // Remit tx skeleton
    #[rustfmt::skip]
    let txn = buffer!(1000, [
        /* size,upto */
        /*   3,   0 */ 0x12, 0x00, 0x5F,                                     // tt = Remit
        /*   5,   3 */ 0x22, 0x80, 0x00, 0x00, 0x00,                         // flags = tfCanonical
        /*   5,   8 */ 0x24, 0x00, 0x00, 0x00, 0x00,                         // sequence = 0
        /*   5,  13 */ 0x99, 0x99, 0x99, 0x99, 0x99,                         // dtag, flipped
        /*   6,  18 */ 0x20, 0x1A, 0x00, 0x00, 0x00, 0x00,                   // first ledger seq
        /*   6,  24 */ 0x20, 0x1B, 0x00, 0x00, 0x00, 0x00,                   // last ledger seq
        /*   9,  30 */ 0x68, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // fee
        /*  35,  39 */ 0x73, 0x21, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, // pubkey
        /*  22,  74 */ 0x81, 0x14, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,  // srcacc
        /*  22,  96 */ 0x83, 0x14, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,  // dstacc
        /* 116, 118 */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, // emit detail
                       0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                       0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        /*   3, 234 */ 0xE0, 0x5C, 0x75,
        /*   1, 237 */ 0xE1,
        /*   0, 238 */
    ]);

    trace::msg(b"IUR :: Install URI Remit :: Called.");

    // Get Hook account
    let hook_acc: AccountId = hook::account().unwrap_or([0; 20]);

    // Get origin tx account (payer)
    let mut otx_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otx_acc);

    // Only process Payments
    // Port note: the original does not tell incoming from outgoing payments
    // (its header says "incoming"), so a payment sent by the hook account
    // also tries to emit a Remit, addressed to the hook account itself. On
    // the testnet that emit fails and the hook rolls back, so the hook
    // account cannot send payments while this hook is installed.
    if !matches!(otxn::txn_type(), Ok(tt::PAYMENT)) {
        accept(b"IUR :: Not a Payment. Accepting.", line!() as i64);
    }

    // Get URI from install parameters
    let uri = buffer!(512); // Buffer for URI (up to 512 bytes)
    let uri_len = match hook::param(b"URI", &mut uri[..]) {
        Ok(n) if n > 0 => n,
        _ => rollback(
            b"IUR :: Error :: URI parameter not set or invalid.",
            line!() as i64,
        ),
    };

    if uri_len > 511 {
        rollback(
            b"IUR :: Error :: URI too long (max 511 bytes).",
            line!() as i64,
        );
    }

    // Prepare Remit tx
    let len = prepare_remit_txn!(txn, hook_acc, otx_acc, uri, uri_len, 512);

    // Emit the tx
    if etxn::emit(&txn[..len]).is_ok() {
        accept(b"IUR :: Success :: URIToken minted!", line!() as i64);
    }

    rollback(b"IUR :: Error :: Emit failed.", line!() as i64)
}
