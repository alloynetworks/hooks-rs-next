//! Blacklist: keeps a list of blocked accounts in this account's hook state.
//! Other accounts read it with a foreign state lookup (see `firewall`).
//!
//! Rust port of the blacklist hook of the Firewall template of the Xahau
//! Hooks Builder (templates/firewall/blacklist.c in
//! github.com/tequdev/hooks-ide-templates).
//!
//! The list is managed with Invoke transactions. The transaction signature
//! already proves who the sender is, so the hook only compares the sender
//! with the admin.
//!
//! Install on: Invoke. Install parameter:
//! - `admin` (optional): account allowed to manage the list (20-byte account
//!   ID); defaults to the hook account
//!
//! Invoke parameters:
//! - `acc`: 20-byte account ID
//! - `op`: `01` to block, `00` to unblock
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

    if !matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        accept(b"Blacklist: not an Invoke, passing.", 1);
    }

    let mut sender = Slot::<20>::uninit();
    let Some(sender) = otxn::field_exact(sf::Account, &mut sender) else {
        rollback(b"Blacklist: could not read the sender.", 2);
    };

    // Authorization: the sender must be the admin parameter, or the hook
    // account itself.
    let mut admin: AccountId = [0; 20];
    match hook::param(b"admin", &mut admin) {
        Ok(20) => {}
        Err(Error::DOESNT_EXIST) => {
            admin = hook::account().or_rollback(b"Blacklist: could not read the hook account.")
        }
        _ => rollback(b"Blacklist: \"admin\" parameter must be 20 bytes.", 3),
    }
    if !eq20(sender, &admin) {
        rollback(b"Blacklist: sender is not the admin.", 4);
    }

    // The instruction, taken from the HookParameters of the Invoke.
    let mut acc = Slot::<20>::uninit();
    let Some(acc) = otxn::param_exact(b"acc", &mut acc) else {
        rollback(
            b"Blacklist: \"acc\" parameter must be a 20-byte AccountID.",
            5,
        );
    };

    let mut op = [0u8; 1];
    if !matches!(otxn::param(b"op", &mut op), Ok(1)) {
        rollback(
            b"Blacklist: \"op\" parameter missing (1 byte: 01 block, 00 unblock).",
            6,
        );
    }
    if op[0] > 1 {
        rollback(b"Blacklist: \"op\" must be 01 (block) or 00 (unblock).", 7);
    }

    // State key: the account ID right-aligned in 32 zero bytes (the firewall
    // builds the same key).
    let mut key: Hash = [0; 32];
    key[12..].copy_from_slice(&acc[..]);

    if op[0] == 1 {
        if state::set(&key, &[1]).is_err() {
            rollback(b"Blacklist: could not store the account.", 8);
        }
        accept(b"Blacklist: blocked account.", 9);
    }

    if state::delete(&key).is_err() {
        rollback(b"Blacklist: could not remove the account.", 10);
    }
    accept(b"Blacklist: unblocked account.", 11)
}
