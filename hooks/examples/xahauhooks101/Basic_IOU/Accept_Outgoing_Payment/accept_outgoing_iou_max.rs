//! Accept Outgoing IOU Max Amount: accepts outgoing IOU payments at or below
//! 100 IOU; rejects outgoing IOU payments above this threshold. Incoming
//! payments and outgoing XAH payments are always accepted.
//!
//! Rust port of Basic_IOU/Accept_Outgoing_Payment/accept_outgoing_iou_max.c
//! from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment.
//! No parameters (all logic is hardcoded).
//! Accepts: outgoing IOU payments at or below 100 IOU; incoming payments;
//! outgoing XAH payments.
//! Rejects: outgoing IOU payments above 100 IOU.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AOI :: Accept Outgoing IOU :: Called.");

    // Define the maximum allowed amount in IOU
    let max_amount: u64 = 100; // 100 IOU
    let max_drops: u64 = max_amount * 1_000_000;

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

    // Accept all incoming payments
    if !eq20(&hook_acc, &otxn_acc) {
        accept(b"AOI :: Accepted :: Incoming payment.", line!() as i64);
    }

    // Buffer to hold the amount field from the transaction
    let amount_buffer = buffer!(48);

    // Retrieve the amount field from the originating transaction
    let amount_len = otxn::field(sf::Amount, &mut amount_buffer[..]);

    // Accept xah payments
    if !matches!(amount_len, Ok(48)) {
        accept(b"AOI :: Outgoing XAH Accepted.", line!() as i64);
    }

    // Convert IOU amount to drops.
    //
    // The C is `-INT64_FROM_BUF(amount_buffer)`: the macro reads the top bit
    // as a sign and the other 63 bits as the magnitude. An issued amount
    // always has the top bit set, so the negation leaves the magnitude, which
    // is the amount as an XFL.
    let b = &*amount_buffer;
    let raw = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let magnitude = raw & 0x7FFF_FFFF_FFFF_FFFF;
    let amount_xfl = Xfl::from_raw(if raw >> 63 == 1 {
        magnitude as i64
    } else {
        (magnitude as i64).wrapping_neg()
    });
    // float_int's return value is used unchecked, error codes included.
    let amount_drops: i64 = match amount_xfl.to_int(6, true) {
        Ok(v) => v as i64,
        Err(e) => e.code(),
    };
    let amount_int: i64 = match amount_xfl.to_int(0, true) {
        Ok(v) => v as i64,
        Err(e) => e.code(),
    };

    trace::num(b"max_amount", max_amount as i64);
    trace::num(b"amount_int", amount_int);

    // Check if above maximum
    //
    // Port note: the original compares the unchecked int64_t float_int result
    // with a uint64_t limit, so the comparison is unsigned and a float_int
    // error (a negative code, returned when the amount is too large to
    // express with 6 decimals) counts as a huge amount and is rejected here.
    // It probably meant to check for the error first; the outcome is kept.
    if amount_drops as u64 > max_drops {
        rollback(
            b"AOI :: Outgoing payment above maximum amount.",
            line!() as i64,
        );
    }

    // Accept the payment as it is below the maximum threshold
    accept(
        b"AOI :: Outgoing IOU amount below the maximum amount threshold.",
        line!() as i64,
    )
}
