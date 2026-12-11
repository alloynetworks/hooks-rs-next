//! Accept Incoming XAH Hook: accepts incoming XAH payments and outgoing
//! payments; rejects incoming IOU payments.
//!
//! Rust port of Basic_Native/Accept_Incoming_Payment/accept_incoming_xah.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters. Deploy the hook to your account; incoming XAH payments and
//! outgoing payments are accepted, incoming IOU payments are rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AIP :: Accept Incoming Payment :: Called.");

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

    // Accept all outgoing payments
    if eq20(&hook_acc, &otxn_acc) {
        // Port note: the original message has a single colon after "AIP"
        // ("AIP : Accepted"), unlike its other messages; kept byte for byte.
        accept(b"AIP : Accepted :: Outgoing payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let amount = buffer!(48);

    // Reject incoming IOU payments (a native amount is 8 bytes)
    if !matches!(otxn::field(sf::Amount, amount), Ok(8)) {
        rollback(b"AIP :: Incoming IOU payment rejected.", line!() as i64);
    }

    // Accept incoming XAH payments
    accept(b"AIP :: Incoming XAH payment accepted.", line!() as i64)
}
