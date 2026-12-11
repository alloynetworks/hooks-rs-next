//! Reject Incoming IOU: rejects outgoing payments and incoming IOU payments;
//! accepts incoming XAH payments.
//!
//! Rust port of Basic_Native/Reject_Incoming_Payment/reject_incoming_iou.c
//! from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! Parameters: none. Deploy the hook to your account: incoming XAH payments
//! are accepted; outgoing payments and incoming IOU payments are rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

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
        rollback(b"RIP Hook :: Rejected :: Outgoing payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let amount = buffer!(48);

    // Reject incoming IOU payments
    if !matches!(otxn::field(sf::Amount, amount), Ok(8)) {
        rollback(b"RIP :: Rejected :: Incoming IOU payment.", line!() as i64);
    }

    // Accept incoming XAH payments
    accept(b"RIP :: Accepted :: Incoming XAH payment.", line!() as i64)
}
