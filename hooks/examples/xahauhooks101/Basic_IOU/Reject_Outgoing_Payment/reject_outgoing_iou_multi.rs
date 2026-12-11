//! Reject Outgoing IOU Multiple: rejects incoming payments, outgoing IOU
//! payments that are not multiples of 10 IOU, and outgoing XAH payments;
//! accepts outgoing IOU payments that are multiples of 10 IOU (but see the
//! port note on `cost_drops`: the code as written works in multiples of
//! 1 IOU).
//!
//! Rust port of Basic_IOU/Reject_Outgoing_Payment/reject_outgoing_iou_multi.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Payment (outgoing payments only).
//! No parameters; all logic is hardcoded. Accepts outgoing IOU payments that
//! are multiples of the required amount. Rejects incoming payments, outgoing
//! IOU payments that are not such multiples and outgoing XAH payments.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"ROI :: Reject Outgoing IOU :: Called.");

    // Define the fixed cost in IOU and convert to drops (1 IOU unit =
    // 1,000,000 drops for comparison)
    // Port note: the original multiplies by 100000, not 1000000 as its
    // comment and the incoming twin of this hook do, so `cost_drops` is
    // 1,000,000 = 1 IOU and the hook accepts any whole number of IOU rather
    // than multiples of 10 IOU. Kept; it probably meant 10 * 1000000.
    let cost_iou: u64 = 10;
    let cost_drops: u64 = cost_iou * 100000;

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

    // Reject if not IOU (an IOU amount is 48 bytes)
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

    trace::num(b"cost_iou", cost_iou as i64);
    trace::num(b"amount_int", amount_int);

    // Port note: the original mixes the int64_t result of float_int with
    // uint64_t values, so everything below is unsigned arithmetic. A negative
    // float_int error code (for example when the amount is too large to
    // express with 6 decimals) is treated as a huge amount that is not a
    // multiple of the cost, so such a payment is rejected as "must be a
    // multiple" even when it is one. Kept; it probably meant to check for the
    // error separately.
    let amount_drops = amount_drops as u64;

    // If the payment exactly matches the cost, accept immediately
    if amount_drops == cost_drops {
        accept(
            b"ROI :: Accepted :: Payment matches the required amount.",
            line!() as i64,
        );
    }

    // Calculate how many times the fixed amount fits into the payment
    let multi_count: u64 = amount_drops / cost_drops;

    // If the payment is less than the fixed amount, reject
    if multi_count == 0 {
        rollback(
            b"ROI :: Rejected :: Payment is less than the required amount!",
            line!() as i64,
        );
    }

    // If the payment is not an exact multiple, reject
    if amount_drops % cost_drops != 0 {
        rollback(
            b"ROI :: Rejected :: Payment amount must be a multiple of the required!",
            line!() as i64,
        );
    }

    // Accept the payment as it meets all criteria
    accept(
        b"ROI :: Accepted :: Outgoing IOU payment is a multiple of the required amount.",
        line!() as i64,
    )
}
