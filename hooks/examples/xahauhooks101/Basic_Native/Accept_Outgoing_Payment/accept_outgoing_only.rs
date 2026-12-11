//! Accept Outgoing Only Hook: accepts outgoing payments and rejects incoming
//! payments.
//!
//! Rust port of Basic_Native/Accept_Outgoing_Payment/accept_outgoing_only.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters. Deploy the hook to your account; outgoing payments are
//! accepted, incoming payments are rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AOP :: Accept Outgoing Payment :: Called.");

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

    // Reject all incoming payments
    if !eq20(&hook_acc, &otxn_acc) {
        rollback(b"AOP :: Incoming payment rejected.", line!() as i64);
    }

    // Accept all outgoing payments
    accept(b"AOP :: Outgoing payment accepted.", line!() as i64)
}
