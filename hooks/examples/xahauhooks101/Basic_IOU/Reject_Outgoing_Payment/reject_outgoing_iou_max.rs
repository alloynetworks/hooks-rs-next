//! Reject Outgoing IOU Max Amount: rejects incoming payments, outgoing IOU
//! payments above 100 IOU, and outgoing XAH payments; accepts outgoing IOU
//! payments at or below 100 IOU.
//!
//! Rust port of Basic_IOU/Reject_Outgoing_Payment/reject_outgoing_iou_max.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (outgoing payments only).
//! No parameters; all logic is hardcoded. Accepts outgoing IOU payments at or
//! below 100 IOU. Rejects incoming payments, outgoing IOU payments above
//! 100 IOU and outgoing XAH payments.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"ROI :: Reject Outgoing IOU :: Called.");

    // Define the maximum allowed amount in IOU
    let max_amount: u64 = 100; // 100 IOU
    let max_drops: u64 = max_amount * 1000000;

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
    let amount_buffer = buffer!(48);

    // Retrieve the amount field from the originating transaction and reject
    // if not IOU (an IOU amount is 48 bytes)
    if !matches!(otxn::field(sf::Amount, amount_buffer), Ok(48)) {
        rollback(b"ROI :: Rejected :: Outgoing XAH payment.", line!() as i64);
    }

    // Convert IOU amount to drops. The first 8 bytes of a serialized IOU
    // amount are its XFL with the top ("not XAH") bit set. As in the C
    // `-INT64_FROM_BUF(amount_buffer)`: clear that bit, and negate the value
    // if the bit was not set.
    let b = &*amount_buffer;
    let low63 = u64::from_be_bytes([b[0] & 0x7F, b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as i64;
    let amount_xfl = Xfl::from_raw(if b[0] & 0x80 != 0 {
        low63
    } else {
        low63.wrapping_neg()
    });
    // float_int(amount_xfl, 6, 1) and float_int(amount_xfl, 0, 1), keeping a
    // host error code as the (negative) value like the C does.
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
    // Port note: the original compares the int64_t result of float_int with a
    // uint64_t, so the comparison is unsigned and a negative float_int error
    // code (for example when the amount is too large to express with 6
    // decimals) counts as a huge amount and is rejected here. Kept; it
    // probably meant to check for the error separately.
    if amount_drops as u64 > max_drops {
        rollback(
            b"ROI :: Rejected :: Outgoing IOU payment above maximum amount.",
            line!() as i64,
        );
    }

    // Accept the payment as it is below the maximum threshold
    accept(
        b"ROI :: Accepted :: Outgoing IOU amount below the maximum amount threshold.",
        line!() as i64,
    )
}
