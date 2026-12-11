//! Hardcoded Multi URI Remit: mints two URITokens on payments, using fixed URIs embedded in the code.
//!
//! Rust port of Remit_URI/harcoded_multi_uri_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment.
//! No parameters: change `URI` and `URI2` below before compiling. A payment
//! makes the hook emit two Remits, each minting a URIToken to the payer; the
//! payment is rolled back if neither can be emitted. Other transaction types
//! are accepted.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

// Fixed URI examples
const URI: &[u8] =
    b"ipfs://bafybeifhrrj3pvotihooenwljj4rreskvdb6dahxwq7cskpao73ishk2p4/000002.json";
const URI2: &[u8] =
    b"ipfs://bafybeifhrrj3pvotihooenwljj4rreskvdb6dahxwq7cskpao73ishk2p4/000003.json";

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

    trace::msg(b"HMUR :: Hardcoded Multi URI Remit :: Called.");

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
        accept(b"HMUR :: Not a Payment. Accepting.", line!() as i64);
    }

    // Reserve space for 2 emissions upfront
    let _ = etxn::reserve(2);

    let mut successful_emissions = 0u64;

    // Emit first URI
    let len = prepare_remit_txn!(txn, hook_acc, otx_acc, URI, URI.len(), URI.len());
    if etxn::emit(&txn[..len]).is_ok() {
        successful_emissions += 1;
    }

    // Emit second URI
    let len2 = prepare_remit_txn!(txn, hook_acc, otx_acc, URI2, URI2.len(), URI2.len());
    if etxn::emit(&txn[..len2]).is_ok() {
        successful_emissions += 1;
    }

    // Check results
    if successful_emissions == 2 {
        accept(b"HMUR :: Success :: Both URITokens minted!", line!() as i64);
    } else if successful_emissions == 1 {
        accept(
            b"HMUR :: Partial Success :: 1 of 2 URITokens minted!",
            line!() as i64,
        );
    }

    rollback(
        b"HMUR :: Error :: No URITokens could be minted.",
        line!() as i64,
    )
}
