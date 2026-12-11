//! Accept All Payments: accepts all incoming and outgoing payments to the
//! hook account, regardless of amount or asset type.
//!
//! Rust port of Basic_IOU/Accept_Outgoing_Payment/accept_all.c from
//! github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment.
//! No parameters (all logic is hardcoded).
//! Accepts: all incoming payments; all outgoing payments.
//! Rejects: nothing.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // The messages say "AIP" / "Accept Incoming Payment" in the original too.
    trace::msg(b"AIP :: Accept Incoming Payment :: Called.");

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

    // Accept all outgoing payments
    if eq20(&hook_acc, &otxn_acc) {
        accept(b"AIP :: Outgoing payment accepted.", line!() as i64);
    }

    // Accept all Incoming payments
    accept(b"AIP :: Incoming payment accepted.", line!() as i64)
}
