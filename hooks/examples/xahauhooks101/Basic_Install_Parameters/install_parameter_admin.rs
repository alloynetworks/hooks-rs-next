//! Install Parameter Admin Hook: allows only the hook account and a
//! designated admin account to perform Invoke transactions on the hook
//! account. Other transactions pass through unchanged.
//!
//! Rust port of Basic_Install_Parameters/install_parameter_admin.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (any other transaction type passes through).
//! Install parameter:
//! - `A_ACC` (20 bytes): admin account ID that can trigger Invoke
//!   transactions (convert an r-address to an account ID:
//!   https://hooks.services/tools/raddress-to-accountid).
//!
//! Set `A_ACC` during hook installation. An Invoke from the hook account or
//! the admin account is accepted; an Invoke from any other account is
//! rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    // Port note: the original does not compile as published (its closing
    // `_g(1,1)` has no semicolon); this is the hook it evidently describes.
    guard!(1);

    trace::msg(b"BIP :: Basic Install Parameter :: called");

    // Get hook account
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => rollback(
            b"BIP :: Error :: Failed to get hook account.",
            line!() as i64,
        ),
    };

    // Get origin transaction account
    let mut otxn_acc = Slot::<20>::uninit();
    let Some(otxn_acc) = otxn::field_exact(sf::Account, &mut otxn_acc) else {
        rollback(
            b"BIP :: Error :: Failed to get origin account.",
            line!() as i64,
        );
    };

    // Check if the transaction is of type INVOKE
    if !matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        accept(
            b"BIP :: Accepted :: Non-INVOKE transaction passed through.",
            line!() as i64,
        );
    }

    // Get admin account from hook parameter
    let mut admin_acc = Slot::<20>::uninit();
    let Some(admin_acc) = hook::param_exact(b"A_ACC", &mut admin_acc) else {
        rollback(
            b"BIP :: Error :: Misconfigured. Admin account not set as Hook Parameter.",
            line!() as i64,
        );
    };

    // Check if the origin account is either the hook account or the admin account
    if !eq20(otxn_acc, &hook_acc) && !eq20(otxn_acc, admin_acc) {
        rollback(
            b"BIP :: Error :: Invoke from non-authorized account rejected.",
            line!() as i64,
        );
    }

    // Port note: the original uses TRACEVAR on the 20-byte buffer, which
    // traces the buffer's memory address as a number; it probably meant
    // TRACEHEX, so the account ID is traced as hex here.
    trace::trace(b"admin_acc", admin_acc, true);

    // The Invoke transaction is from an authorized account
    accept(
        b"BIP :: Accepted :: Invoke from authorized account accepted.",
        line!() as i64,
    )
}
