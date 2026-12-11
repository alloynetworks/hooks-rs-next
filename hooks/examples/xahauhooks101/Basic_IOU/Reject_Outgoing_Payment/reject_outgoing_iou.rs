//! Reject Outgoing IOU: rejects incoming payments and outgoing IOU payments;
//! accepts outgoing XAH payments.
//!
//! Rust port of Basic_IOU/Reject_Outgoing_Payment/reject_outgoing_iou.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (outgoing payments only).
//! No parameters; all logic is hardcoded. Accepts outgoing XAH payments.
//! Rejects incoming payments and outgoing IOU payments.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"ROI :: Reject Outgoing IOU :: Called.");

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

    // Reject all incoming payments
    if !eq20(&hook_acc, &otxn_acc) {
        rollback(b"ROI :: Rejected :: Incoming payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let amount = buffer!(48);

    // Reject outgoing IOU payments: anything that is not an 8-byte XAH
    // amount. The two messages below say "Incoming" in the original although
    // the payment is outgoing at this point; they are kept byte for byte.
    if !matches!(otxn::field(sf::Amount, amount), Ok(8)) {
        rollback(b"ROI :: Rejected :: Incoming IOU payment.", line!() as i64);
    }

    // Accept outgoing XAH payments
    accept(b"ROI :: Accepted :: Incoming XAH payment.", line!() as i64)
}
