//! Accept Outgoing Multi Hook: accepts outgoing XAH payments that are a
//! multiple of the fixed XAH amount (10 XAH), incoming payments, and outgoing
//! IOU payments; rejects if the payment is less than the fixed amount or not a
//! multiple.
//!
//! Rust port of Basic_Native/Accept_Outgoing_Payment/accept_outgoing_multi.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (incoming and outgoing payments).
//! No parameters (the fixed amount is hardcoded: 10 XAH). Deploy the hook to
//! your account; outgoing XAH payments must be multiples of 10 XAH.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AOP :: Accept Outgoing Payment :: Called.");

    // Define the fixed cost in XAH and convert to drops (1 XAH = 1,000,000 drops)
    let cost_xah: u64 = 10;
    let cost_drops: u64 = cost_xah * 1_000_000;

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

    // Accept all incoming payments
    if !eq20(&hook_acc, &otxn_acc) {
        accept(b"AOP :: Accepted :: Incoming payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction. With 8 bytes the
    // read only succeeds (returning 8) for a native amount.
    let mut amount_buffer = [0u8; 8];
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer);
    // AMOUNT_TO_DROPS yields -2 for a non-native amount.
    let otxn_drops: i64 = match txn::amount_to_drops(&amount_buffer) {
        Some(drops) => drops as i64,
        None => -2,
    };
    // The whole-XAH value is only traced; as in the original, a failed call
    // just passes its return code along.
    let amount_xfl: i64 = match Xfl::new(-6, otxn_drops) {
        Ok(xfl) => xfl.raw(),
        Err(e) => e.code(),
    };
    let amount_int: i64 = match Xfl::from_raw(amount_xfl).to_int(0, true) {
        Ok(n) => n as i64,
        Err(e) => e.code(),
    };

    trace::num(b"cost_xah", cost_xah as i64);
    trace::num(b"amount_int", amount_int);

    // Check if the payment is in XAH (native currency), amount_len == 8 for XAH
    if !matches!(amount_len, Ok(8)) {
        accept(b"AOP :: Outgoing IOU Accepted.", line!() as i64);
    }

    // The original mixes int64_t with uint64_t below, so the comparison,
    // division and remainder are all unsigned.
    let otxn_drops = otxn_drops as u64;

    // If the payment exactly matches the cost, accept immediately
    if otxn_drops == cost_drops {
        accept(
            b"AOP :: Payment matches the required amount.",
            line!() as i64,
        );
    }

    // Calculate how many times the fixed amount fits into the payment
    let multi_count: u64 = otxn_drops / cost_drops;

    // If the payment is less than the fixed amount, reject
    if multi_count == 0 {
        rollback(
            b"AOP :: Payment is less than the required amount!",
            line!() as i64,
        );
    }

    trace::num(b"multi_count", multi_count as i64);

    // If the payment is not an exact multiple, reject
    if otxn_drops % cost_drops != 0 {
        rollback(
            b"AOP :: Payment amount must be a multiple of the required!",
            line!() as i64,
        );
    }

    // Accept the payment as it meets all criteria.
    // Port note: the original message says "Incoming XAH payment" although
    // this branch is only reached for an outgoing payment (copied from the
    // incoming hook; "Outgoing" was probably meant). Kept byte for byte.
    accept(
        b"AOP :: Incoming XAH payment is a multiple of the required amount.",
        line!() as i64,
    )
}
