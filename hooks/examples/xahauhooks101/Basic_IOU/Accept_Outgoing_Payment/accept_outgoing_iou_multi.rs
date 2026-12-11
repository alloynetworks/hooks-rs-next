//! Accept Outgoing IOU Multiple: accepts outgoing IOU payments that are
//! multiples of 10 IOU; rejects payments less than 10 IOU or not a multiple.
//! Incoming payments and outgoing XAH payments are always accepted.
//!
//! Rust port of Basic_IOU/Accept_Outgoing_Payment/accept_outgoing_iou_multi.c
//! from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment.
//! No parameters (all logic is hardcoded).
//! Accepts: outgoing IOU payments that are multiples of 10 IOU; incoming
//! payments; outgoing XAH payments.
//! Rejects: outgoing IOU payments less than 10 IOU or not a multiple.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"AOI :: Accept Outgoing IOU:: Called.");

    // Define the fixed cost in IOU and convert to drops (1 IOU unit =
    // 1,000,000 drops for comparison)
    let cost_iou: u64 = 10;
    let cost_drops: u64 = cost_iou * 1_000_000;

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

    // Accept Xah payments
    if !matches!(amount_len, Ok(48)) {
        accept(b"AOI :: Outgoing XAH accepted.", line!() as i64);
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

    trace::num(b"cost_iou", cost_iou as i64);
    trace::num(b"amount_int", amount_int);

    // Port note: the original mixes the unchecked int64_t float_int result
    // with uint64_t values, so everything below is unsigned arithmetic. A
    // float_int error (a negative code, returned when the amount is too large
    // to express with 6 decimals) becomes a huge number that is not a
    // multiple of the cost, so such a payment is rejected as "must be a
    // multiple" even when it is one. It probably meant to check for the error
    // first; the outcome is kept.
    let amount_drops = amount_drops as u64;

    // If the payment exactly matches the cost, accept immediately
    if amount_drops == cost_drops {
        accept(
            b"AOI :: Payment matches the required amount.",
            line!() as i64,
        );
    }

    // Calculate how many times the fixed amount fits into the payment
    let multi_count: u64 = amount_drops / cost_drops;

    // If the payment is less than the fixed amount, reject
    if multi_count == 0 {
        rollback(
            b"AOI :: Payment is less than the required amount!",
            line!() as i64,
        );
    }

    trace::num(b"multi_count", multi_count as i64);

    // If the payment is not an exact multiple, reject
    if amount_drops % cost_drops != 0 {
        rollback(
            b"AOI :: Payment amount must be a multiple of the required!",
            line!() as i64,
        );
    }

    // Accept the payment as it meets all criteria
    accept(
        b"AOI :: Outgoing IOU payment is a multiple of the required amount.",
        line!() as i64,
    )
}
