//! Firewall: rejects incoming payments from accounts on a blacklist kept by
//! the `blacklist` hook on another account.
//!
//! Rust port of the Firewall template of the Xahau Hooks Builder
//! (templates/firewall/firewall.c in github.com/tequdev/hooks-ide-templates).
//!
//! Install on: Payment. Install parameters:
//! - `blaccid`: account running the blacklist hook (20-byte account ID)
//! - `blns`: namespace of the blacklist hook (32 bytes)
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // The firewall filters payments only.
    if !matches!(otxn::txn_type(), Ok(tt::PAYMENT)) {
        accept(b"Firewall: not a payment, passing.", 1);
    }

    let mut sender = Slot::<20>::uninit();
    let Some(sender) = otxn::field_exact(sf::Account, &mut sender) else {
        rollback(b"Firewall: could not read the sender.", 2);
    };

    // Our own outgoing payments are never blocked.
    let me = hook::account().or_rollback(b"Firewall: could not read the hook account.");
    if eq20(sender, &me) {
        accept(b"Firewall: outgoing payment, passing.", 3);
    }

    let mut blacklist_ns: Hash = [0; 32];
    if !matches!(hook::param(b"blns", &mut blacklist_ns), Ok(32)) {
        rollback(b"Firewall: \"blns\" parameter must be 32 bytes.", 4);
    }

    let mut blacklist_accid = Slot::<20>::uninit();
    let Some(blacklist_accid) = hook::param_exact(b"blaccid", &mut blacklist_accid) else {
        rollback(b"Firewall: \"blaccid\" parameter must be 20 bytes.", 5);
    };

    // Same key shape as the blacklist hook: the account ID right-aligned in
    // 32 zero bytes.
    let mut key: Hash = [0; 32];
    key[12..].copy_from_slice(&sender[..]);

    let mut status = [0u8; 1];
    match state::foreign_get(&key, &blacklist_ns, blacklist_accid, &mut status) {
        Err(Error::DOESNT_EXIST) => accept(b"Firewall: sender is not blacklisted, allowing.", 6),
        Ok(1) if status[0] == 1 => rollback(
            b"Firewall: blocking transaction from blacklisted account.",
            7,
        ),
        // The blacklist account is missing, the value is malformed, or any
        // other error.
        other => {
            trace::num(
                b"lookup",
                other.map(|n| n as i64).unwrap_or_else(|e| e.code()),
            );
            rollback(b"Firewall: could not read the blacklist.", 8)
        }
    }
}
