//! Accept Outgoing IOU Only: accepts only outgoing IOU payments; rejects
//! incoming payments and outgoing XAH payments.
//!
//! Rust port of Basic_IOU/Accept_Outgoing_Payment/accept_outgoing_iou_only.c
//! from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment.
//! No parameters (all logic is hardcoded).
//! Accepts: outgoing IOU payments.
//! Rejects: incoming payments; outgoing XAH payments.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AOI :: Accept Outgoing IOU :: Called.");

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
        rollback(b"AOI :: Incoming payment rejected.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let amount = buffer!(48);

    // Reject outgoing XAH payments (an issued amount is 48 bytes, a native
    // one is 8)
    if !matches!(otxn::field(sf::Amount, amount), Ok(48)) {
        rollback(b"AOI :: Outgoing XAH payment rejected.", line!() as i64);
    }

    // Accept outgoing IOU payments
    accept(b"AOI :: Outgoing IOU payment accepted.", line!() as i64)
}
