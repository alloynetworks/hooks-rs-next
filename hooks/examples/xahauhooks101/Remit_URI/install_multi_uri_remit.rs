//! Install Multi URI Remit: mints up to 5 URITokens on payments, using URIs set at installation time.
//!
//! Rust port of Remit_URI/install_multi_uri_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment. Install parameters:
//! - `URI1` .. `URI5` (variable length, at most 511 bytes each): the URIs of
//!   the tokens to mint; at least one must be set
//!
//! A payment makes the hook emit one Remit per valid URI, each minting a
//! URIToken to the payer; the payment is rolled back if no URI is set or no
//! Remit can be emitted. Other transaction types are accepted.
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
/// transaction (etxn::reserve is called separately). `$guard` is the bound of the loop that copies the URI.
macro_rules! prepare_remit_txn {
    ($txn:ident, $hook_acc:ident, $dest_acc:ident, $uri:expr, $uri_len:expr, $guard:expr) => {{
        let uri_len: usize = $uri_len;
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

    trace::msg(b"IMUR :: Install Multi URI Remit :: Called.");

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
        accept(b"IMUR :: Not a Payment. Accepting.", line!() as i64);
    }

    // Load URI parameters (URI1 through URI5) and count valid ones
    let uri_buffer = buffer!(512);
    let mut valid_uri_count = 0u8;

    // Count valid URIs first
    // Port note: the original's header calls URI1 and URI2 required, but the
    // code (kept here) only needs any one of the five to be valid.
    let mut i = 0u8;
    while {
        guard!(5);
        i < 5
    } {
        let name = [b'U', b'R', b'I', b'1' + i];
        if matches!(hook::param(&name, &mut uri_buffer[..]), Ok(n) if n > 0 && n <= 511) {
            valid_uri_count += 1;
        }
        i += 1;
    }

    // Must have at least 1 valid URI
    if valid_uri_count == 0 {
        rollback(
            b"IMUR :: Error :: At least one URI parameter is required.",
            line!() as i64,
        );
    }

    // Reserve space for ONLY the valid URIs
    let _ = etxn::reserve(valid_uri_count as u32);

    let mut successful_emissions = 0u64;

    // Emit each valid URI using simple loop pattern
    let mut i = 0u8;
    while {
        guard!(5);
        i < 5
    } {
        let name = [b'U', b'R', b'I', b'1' + i];
        // Skip invalid URIs
        if let Ok(uri_len) = hook::param(&name, &mut uri_buffer[..]) {
            if uri_len > 0 && uri_len <= 511 {
                // Prepare and emit the transaction
                // Port note: the loop that copies the URI keeps the original's
                // GUARD(512), which is shared by all five passes: the hook is
                // rolled back with a guard violation once the URIs together
                // (each counted as its length + 1) exceed 513 bytes. The
                // original probably meant 512 per URI.
                let len = prepare_remit_txn!(txn, hook_acc, otx_acc, uri_buffer, uri_len, 512);
                if etxn::emit(&txn[..len]).is_ok() {
                    successful_emissions += 1;
                }
            }
        }
        i += 1;
    }

    // Check results
    if successful_emissions == valid_uri_count as u64 {
        accept(b"IMUR :: Success :: All URITokens minted!", line!() as i64);
    } else if successful_emissions > 0 {
        accept(
            b"IMUR :: Partial Success :: Some URITokens minted!",
            line!() as i64,
        );
    }

    rollback(
        b"IMUR :: Error :: No URITokens could be minted.",
        line!() as i64,
    )
}
