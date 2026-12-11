//! Reject All Payments: rejects all incoming and outgoing payments.
//!
//! Rust port of Basic_Native/Reject_Outgoing_Payment/reject_all.c from
//! github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! Parameters: none. Deploy the hook to your account and every incoming and
//! outgoing payment is rejected; nothing is accepted.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // Port note: the original is a verbatim copy of
    // Reject_Incoming_Payment/reject_all.c, so this hook of the "Reject
    // Outgoing Payment" (ROP) set traces and returns "RIP" / "Reject Incoming
    // Payment" texts. It probably meant "ROP"; the texts are kept as they are.
    trace::msg(b"RIP :: Reject Incoming Payment :: Called.");

    // Get the Hook account (the original ignores the return value)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    trace::trace(b"hook_acc", &hook_acc, true);

    // Get the Originating account of the transaction
    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    trace::trace(b"otxn_acc", &otxn_acc, true);

    // Reject all outgoing payments
    if eq20(&hook_acc, &otxn_acc) {
        rollback(b"RIP :: Outgoing payment rejected.", line!() as i64);
    }

    // Reject all Incoming payments
    rollback(b"RIP :: Incoming payment rejected.", line!() as i64)
}
