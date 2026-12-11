//! Invoke Multi URI Remit: mints several sequentially numbered URITokens per payment, configured by Invoke.
//!
//! Rust port of Remit_URI/invoke_multi_uri_remit.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke, Payment. Parameters of an Invoke sent by the hook owner:
//! - `PREFIX` (variable length): the URI prefix (e.g. "ipfs://hash/")
//! - `COUNT` (8 bytes, big-endian u64): number of tokens available to mint
//! - `MINT` (8 bytes, big-endian u64): tokens to mint per payment (1-5, default 1)
//!
//! Each payment mints the next MINT URITokens, `{PREFIX}{000001-999999}.json`,
//! to the payer until COUNT reaches zero. An Invoke from anyone else is
//! rolled back, as is a payment when the hook is not configured, nothing is
//! left to mint or no Remit can be emitted. Other transaction types are
//! accepted.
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

    trace::msg(b"IMUR :: Invoke Multi URI Remit :: Called.");

    // Get Hook account
    let hook_acc: AccountId = hook::account().unwrap_or([0; 20]);

    // Get origin tx account
    let mut otx_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otx_acc);

    // Get tx type
    let txn_type = otxn::txn_type();

    // Check if Hook Account and Transaction Account are the same
    let equal = eq20(&otx_acc, &hook_acc);

    // PREFIX is read from the Invoke parameter or from state.
    let prefix_buffer = buffer!(256);

    // INVOKE TRANSACTION (tt=99) - Only hook owner can configure
    if matches!(txn_type, Ok(tt::INVOKE)) {
        if !equal {
            rollback(
                b"IMUR :: Error :: Only hook owner can configure!",
                line!() as i64,
            );
        }

        trace::msg(b"Processing invoke transaction...");

        // The state keys are PREFIX, COUNT, TOTAL and MINT.

        // Check for PREFIX parameter
        if let Ok(prefix_len) = otxn::param(b"PREFIX", &mut prefix_buffer[..]) {
            if prefix_len > 0 {
                if state::set(b"PREFIX", &prefix_buffer[..prefix_len.min(256)]).is_err() {
                    rollback(
                        b"IMUR :: Error :: Could not set PREFIX state!",
                        line!() as i64,
                    );
                }
            }
        }

        // Check for COUNT parameter
        let mut count_param_buf = [0u8; 8];
        if matches!(otxn::param(b"COUNT", &mut count_param_buf), Ok(8)) {
            // Set COUNT state
            if state::set(b"COUNT", &count_param_buf).is_err() {
                rollback(
                    b"IMUR :: Error :: Could not set COUNT state!",
                    line!() as i64,
                );
            }

            // Also set TOTAL state (for numbering sequence)
            if state::set(b"TOTAL", &count_param_buf).is_err() {
                rollback(
                    b"IMUR :: Error :: Could not set TOTAL state!",
                    line!() as i64,
                );
            }

            trace::msg(b"COUNT and TOTAL states set successfully.");
        }

        // Check for MINT parameter
        let mut mint_param_buf = [0u8; 8];
        if matches!(otxn::param(b"MINT", &mut mint_param_buf), Ok(8)) {
            let mut mint_value = u64::from_be_bytes(mint_param_buf);

            // Cap at 5 maximum
            if mint_value > 5 {
                mint_value = 5;
            }

            // Minimum of 1
            if mint_value < 1 {
                mint_value = 1;
            }
            mint_param_buf = mint_value.to_be_bytes();

            // Set MINT state
            if state::set(b"MINT", &mint_param_buf).is_err() {
                rollback(
                    b"IMUR :: Error :: Could not set MINT state!",
                    line!() as i64,
                );
            }
        }

        accept(
            b"IMUR :: Configuration updated successfully!",
            line!() as i64,
        );
    }

    // PAYMENT TRANSACTION (tt=0) - Mint sequential URIToken
    if matches!(txn_type, Ok(tt::PAYMENT)) {
        // Port note: the original does not tell incoming from outgoing
        // payments (its header says "incoming"), so a payment sent by the hook
        // account also tries to mint, with the Remit addressed to the hook
        // account itself. On the testnet that emit fails and the hook rolls
        // back (the count is not used up), so the hook account cannot send
        // payments while this hook is installed.

        // Check if configuration exists
        let prefix_len = match state::get(b"PREFIX", &mut prefix_buffer[..]) {
            Ok(n) if n > 0 => n.min(256),
            _ => rollback(
                b"IMUR :: Error :: No URI prefix configured! Use invoke to set PREFIX.",
                line!() as i64,
            ),
        };

        let mut count_buf = [0u8; 8];
        if state::get(b"COUNT", &mut count_buf).is_err() {
            rollback(
                b"IMUR :: Error :: No count configured! Use invoke to set COUNT.",
                line!() as i64,
            );
        }

        let mut remaining_count = u64::from_be_bytes(count_buf);
        trace::num(b"remaining_count", remaining_count as i64);

        // Check if any NFTs remain
        if remaining_count == 0 {
            rollback(
                b"IMUR :: Error :: No NFTs remaining to mint!",
                line!() as i64,
            );
        }

        // Get total count for sequence numbering
        let mut total_buf = [0u8; 8];
        if state::get(b"TOTAL", &mut total_buf).is_err() {
            rollback(
                b"IMUR :: Error :: Could not get total count!",
                line!() as i64,
            );
        }

        let total_count = u64::from_be_bytes(total_buf);

        // Get MINT count (default to 1 if not set)
        let mut mint_buf = [0u8; 8];
        let mut mint_count = 1u64; // default
        if state::get(b"MINT", &mut mint_buf).is_ok() {
            mint_count = u64::from_be_bytes(mint_buf);
        }

        // Ensure we don't mint more than available
        if mint_count > remaining_count {
            mint_count = remaining_count;
        }

        trace::num(b"total_count", total_count as i64);
        trace::num(b"remaining_count", remaining_count as i64);
        trace::num(b"mint_count", mint_count as i64);

        trace::msg(b"Minting multiple sequential URITokens...");

        // Reserve space for all emissions
        let _ = etxn::reserve(mint_count as u32);

        let mut successful_emissions = 0u64;

        // Build the full URI: prefix + padded_number + ".json"
        let full_uri = buffer!(300);

        // Copy prefix
        // Port note: the original copies the prefix again on every pass of
        // the mint loop, with loops that have no GUARD (the ledger rejects
        // unguarded loops). The prefix is the same every time, so it is
        // copied once here, with a guard; the URIs come out the same.
        let mut i = 0usize;
        while {
            guard!(256);
            i < prefix_len
        } {
            full_uri[i] = prefix_buffer[i];
            i += 1;
        }

        // Mint the specified number of sequential URITokens
        let mut mint_i = 0u64;
        while {
            guard!(25);
            mint_i < mint_count
        } {
            let current_number = total_count
                .wrapping_sub(remaining_count)
                .wrapping_add(1)
                .wrapping_add(mint_i);

            // Add zero-padded number (6 digits: 000001)
            full_uri[prefix_len] = b'0' + ((current_number / 100000) % 10) as u8;
            full_uri[prefix_len + 1] = b'0' + ((current_number / 10000) % 10) as u8;
            full_uri[prefix_len + 2] = b'0' + ((current_number / 1000) % 10) as u8;
            full_uri[prefix_len + 3] = b'0' + ((current_number / 100) % 10) as u8;
            full_uri[prefix_len + 4] = b'0' + ((current_number / 10) % 10) as u8;
            full_uri[prefix_len + 5] = b'0' + (current_number % 10) as u8;

            // Append ".json"
            full_uri[prefix_len + 6] = b'.';
            full_uri[prefix_len + 7] = b'j';
            full_uri[prefix_len + 8] = b's';
            full_uri[prefix_len + 9] = b'o';
            full_uri[prefix_len + 10] = b'n';

            let final_uri_len = prefix_len + 11;

            trace::num(b"current_number", current_number as i64);
            trace::num(b"final_uri_len", final_uri_len as i64);
            trace::trace(b"full_uri", &full_uri[..], true);

            // Prepare and emit the transaction
            // Port note: the loop that copies the URI keeps the original's
            // GUARD(512), which is shared by all passes of this loop: the hook
            // is rolled back with a guard violation once the URIs minted by
            // one payment together (each counted as its length + 1) exceed
            // 513 bytes, e.g. 5 URIs of 102 bytes. The original probably
            // meant 512 per URI.
            let len = prepare_remit_txn!(txn, hook_acc, otx_acc, full_uri, final_uri_len, 512);

            if etxn::emit(&txn[..len]).is_ok() {
                successful_emissions += 1;
                trace::msg(b"Sequential URIToken minted successfully!");
            } else {
                trace::msg(b"Failed to mint URIToken!");
            }
            mint_i += 1;
        }

        // Update remaining count by successful emissions
        if successful_emissions > 0 {
            remaining_count -= successful_emissions;
            count_buf = remaining_count.to_be_bytes();

            if state::set(b"COUNT", &count_buf).is_err() {
                rollback(
                    b"IMUR :: Error :: Could not update count state!",
                    line!() as i64,
                );
            }

            trace::num(b"successful_emissions", successful_emissions as i64);
            trace::num(b"remaining_count", remaining_count as i64);

            if successful_emissions == mint_count {
                accept(
                    b"IMUR :: Success :: All sequential URITokens minted!",
                    line!() as i64,
                );
            } else {
                accept(
                    b"IMUR :: Partial success :: Some URITokens minted!",
                    line!() as i64,
                );
            }
        }

        rollback(
            b"IMUR :: Error :: No URITokens could be minted!",
            line!() as i64,
        );
    }

    // Accept other transaction types
    accept(b"IMUR :: Transaction accepted.", line!() as i64)
}
