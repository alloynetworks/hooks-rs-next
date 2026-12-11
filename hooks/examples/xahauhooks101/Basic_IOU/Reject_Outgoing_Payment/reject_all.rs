//! Reject All Payments: rejects all incoming and outgoing payments to the
//! Hook account, regardless of amount or asset type.
//!
//! Rust port of Basic_IOU/Reject_Outgoing_Payment/reject_all.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters; all logic is hardcoded. Accepts nothing: every incoming and
//! every outgoing payment is rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // The trace text says "Incoming" in this copy too, as in the original.
    trace::msg(b"RIP :: Reject Incoming Payment :: Called.");

    // Get the Hook account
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
