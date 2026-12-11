//! Reject Incoming XAH: rejects outgoing payments and incoming XAH payments;
//! accepts incoming IOU payments.
//!
//! Rust port of Basic_IOU/Reject_Incoming_Payment/reject_incoming_xah.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming payments only).
//! No parameters; all logic is hardcoded. Accepts incoming IOU payments.
//! Rejects outgoing payments and incoming XAH payments.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"RII :: Reject Incoming XAH :: Called.");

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
        rollback(b"RII :: Rejected :: Outgoing payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let amount = buffer!(48);

    // Reject incoming XAH payments (a XAH amount is 8 bytes, an IOU is 48)
    if matches!(otxn::field(sf::Amount, amount), Ok(8)) {
        rollback(b"RII :: Rejected :: Incoming XAH payment.", line!() as i64);
    }

    // Accept incoming IOU payments
    accept(b"RII :: Accepted :: Incoming IOU payment.", line!() as i64)
}
