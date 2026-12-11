//! Destination Flag Guard: on an outgoing transaction that has a Destination,
//! reads the AccountRoot flags of that Destination and rolls back if any of
//! the 17 Xahau account flags is set, naming the first flag found.
//!
//! Rust port of Basic_Account_Flags/destination_flag_guard.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment and Invoke (outgoing transactions with a Destination
//! are checked; any other transaction type can be added to HookOn; incoming
//! transactions pass unchecked).
//! No parameters (the 17 flag values are hardcoded). Deploy the hook to the
//! sending account, for example a hot wallet. Each flag check is a separate
//! block with its own constant, test and message: copy one block to reuse
//! that check, and remove the blocks you do not want to block (PasswordSpent
//! and URITokenIssuer are set on many normal accounts). The first match is
//! named, lowest bit first, with rollback code 1 to 17.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // Incoming tx (not sent by the hook account) passes
    // (the original ignores the return value of hook_account)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut sender: AccountId = [0; 20];
    if !matches!(otxn::field(sf::Account, &mut sender), Ok(20)) {
        rollback(b"Could not read sender", line!() as i64);
    }

    if !eq20(&hook_acc, &sender) {
        accept(b"Incoming tx passed", line!() as i64);
    }

    // Outgoing tx with no Destination field passes
    let mut dest: AccountId = [0; 20];
    if !matches!(otxn::field(sf::Destination, &mut dest), Ok(20)) {
        accept(b"No destination", line!() as i64);
    }

    // Load the Destination AccountRoot into slot 1, sfFlags into slot 2
    let kl: Keylet = match util::keylet(&util::KeyletSpec::Account(&dest)) {
        Ok(kl) => kl,
        Err(_) => rollback(b"Could not build destination keylet", line!() as i64),
    };

    // No AccountRoot yet, so no flags to check
    if !matches!(slot::set(&kl, 1), Ok(1)) {
        accept(b"Destination not activated", line!() as i64);
    }

    if !matches!(slot::subfield(1, sf::Flags, 2), Ok(2)) {
        rollback(b"Could not read destination flags", line!() as i64);
    }

    // sfFlags is a 4-byte unsigned integer
    let mut flags_buf = [0u8; 4];
    if slot::get(2, &mut flags_buf).is_err() {
        rollback(b"Could not read destination flags", line!() as i64);
    }
    let flags = u32::from_be_bytes(flags_buf);

    // 1. AllowTrustLineClawback (Xahau value, not the XRPL one)
    const LSF_ALLOW_TRUST_LINE_CLAWBACK: u32 = 0x0000_1000;
    if flags & LSF_ALLOW_TRUST_LINE_CLAWBACK != 0 {
        rollback(b"Destination has AllowTrustLineClawback set", 1);
    }

    // 2. PasswordSpent (free SetRegularKey used)
    const LSF_PASSWORD_SPENT: u32 = 0x0001_0000;
    if flags & LSF_PASSWORD_SPENT != 0 {
        rollback(b"Destination has PasswordSpent set", 2);
    }

    // 3. RequireDestTag
    const LSF_REQUIRE_DEST_TAG: u32 = 0x0002_0000;
    if flags & LSF_REQUIRE_DEST_TAG != 0 {
        rollback(b"Destination has RequireDestTag set", 3);
    }

    // 4. RequireAuth
    const LSF_REQUIRE_AUTH: u32 = 0x0004_0000;
    if flags & LSF_REQUIRE_AUTH != 0 {
        rollback(b"Destination has RequireAuth set", 4);
    }

    // 5. DisallowXRP
    const LSF_DISALLOW_XRP: u32 = 0x0008_0000;
    if flags & LSF_DISALLOW_XRP != 0 {
        rollback(b"Destination has DisallowXRP set", 5);
    }

    // 6. DisableMaster
    const LSF_DISABLE_MASTER: u32 = 0x0010_0000;
    if flags & LSF_DISABLE_MASTER != 0 {
        rollback(b"Destination has DisableMaster set", 6);
    }

    // 7. NoFreeze
    const LSF_NO_FREEZE: u32 = 0x0020_0000;
    if flags & LSF_NO_FREEZE != 0 {
        rollback(b"Destination has NoFreeze set", 7);
    }

    // 8. GlobalFreeze
    const LSF_GLOBAL_FREEZE: u32 = 0x0040_0000;
    if flags & LSF_GLOBAL_FREEZE != 0 {
        rollback(b"Destination has GlobalFreeze set", 8);
    }

    // 9. DefaultRipple
    const LSF_DEFAULT_RIPPLE: u32 = 0x0080_0000;
    if flags & LSF_DEFAULT_RIPPLE != 0 {
        rollback(b"Destination has DefaultRipple set", 9);
    }

    // 10. DepositAuth
    const LSF_DEPOSIT_AUTH: u32 = 0x0100_0000;
    if flags & LSF_DEPOSIT_AUTH != 0 {
        rollback(b"Destination has DepositAuth set", 10);
    }

    // 11. TshCollect
    const LSF_TSH_COLLECT: u32 = 0x0200_0000;
    if flags & LSF_TSH_COLLECT != 0 {
        rollback(b"Destination has TshCollect set", 11);
    }

    // 12. DisallowIncomingNFTokenOffer
    const LSF_DISALLOW_INCOMING_NFTOKEN_OFFER: u32 = 0x0400_0000;
    if flags & LSF_DISALLOW_INCOMING_NFTOKEN_OFFER != 0 {
        rollback(b"Destination has DisallowIncomingNFTokenOffer set", 12);
    }

    // 13. DisallowIncomingCheck
    const LSF_DISALLOW_INCOMING_CHECK: u32 = 0x0800_0000;
    if flags & LSF_DISALLOW_INCOMING_CHECK != 0 {
        rollback(b"Destination has DisallowIncomingCheck set", 13);
    }

    // 14. DisallowIncomingPayChan
    const LSF_DISALLOW_INCOMING_PAY_CHAN: u32 = 0x1000_0000;
    if flags & LSF_DISALLOW_INCOMING_PAY_CHAN != 0 {
        rollback(b"Destination has DisallowIncomingPayChan set", 14);
    }

    // 15. DisallowIncomingTrustline
    const LSF_DISALLOW_INCOMING_TRUSTLINE: u32 = 0x2000_0000;
    if flags & LSF_DISALLOW_INCOMING_TRUSTLINE != 0 {
        rollback(b"Destination has DisallowIncomingTrustline set", 15);
    }

    // 16. URITokenIssuer (destination has minted a URIToken)
    const LSF_URI_TOKEN_ISSUER: u32 = 0x4000_0000;
    if flags & LSF_URI_TOKEN_ISSUER != 0 {
        rollback(b"Destination has URITokenIssuer set", 16);
    }

    // 17. DisallowIncomingRemit (Xahau only)
    const LSF_DISALLOW_INCOMING_REMIT: u32 = 0x8000_0000;
    if flags & LSF_DISALLOW_INCOMING_REMIT != 0 {
        rollback(b"Destination has DisallowIncomingRemit set", 17);
    }

    accept(b"Destination flags clear", line!() as i64)
}
