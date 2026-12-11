//! Carbon: every payment the hook account sends also emits 1% to a
//! beneficiary.
//!
//! Rust port of the Carbon template of the Xahau Hooks Builder
//! (templates/carbon/carbon.c in github.com/tequdev/hooks-ide-templates).
//! The C original fills in a byte template; this port builds the same
//! Payment with `txn::xrp_payment`.
//!
//! Install on: Payment. Install parameter:
//! - `carbon_acc`: the beneficiary (20-byte account ID)
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

/// Called when the emitted payment has been applied (or has failed).
#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    guard!(1);
    trace::trace(b"Carbon: callback called", b"", false);
    accept(b"Carbon: callback", 0)
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);
    trace::trace(b"Carbon: started", b"", false);

    // Only payments are interesting.
    if !matches!(otxn::txn_type(), Ok(tt::PAYMENT)) {
        accept(b"Carbon: not a payment", 0);
    }

    // Hooks run for incoming and outgoing transactions: compare the sender
    // with the hook account.
    let hook_acc = hook::account().or_rollback(b"Carbon: could not read the hook account");
    let mut otxn_acc = Slot::<20>::uninit();
    let Some(otxn_acc) = otxn::field_exact(sf::Account, &mut otxn_acc) else {
        rollback(b"Carbon: sfAccount missing", 1);
    };
    if !eq20(&hook_acc, otxn_acc) {
        accept(b"Carbon: incoming payment", 0);
    }

    // The beneficiary is an install parameter.
    let mut carbon_acc = Slot::<20>::uninit();
    let Some(carbon_acc) = hook::param_exact(b"carbon_acc", &mut carbon_acc) else {
        rollback(b"Carbon: carbon_acc parameter missing or not 20 bytes", 2);
    };

    // sfAmount is 8 bytes for XAH (drops) and 48 bytes for an issued amount.
    let amount = buffer!(48);
    let amount_len = match otxn::field(sf::Amount, amount) {
        Ok(n) => n,
        Err(_) => rollback(b"Carbon: sfAmount missing", 3),
    };

    // Small payments and issued amounts send 1000 drops.
    let mut drops_to_send = 1000u64;
    if amount_len == 8 {
        let native = [
            amount[0], amount[1], amount[2], amount[3], amount[4], amount[5], amount[6], amount[7],
        ];
        if let Some(drops) = txn::amount_to_drops(&native) {
            if drops > 100_000 {
                drops_to_send = drops / 100; // 1%, integer arithmetic only
            }
        }
    }
    trace::num(b"drops_to_send", drops_to_send as i64);

    // Reserve the emit slot, then build the Payment: ledger limits, fee and
    // EmitDetails are filled in by xrp_payment.
    etxn::reserve(1).or_rollback(b"Carbon: could not reserve an emit slot");
    let out = buffer!(txn::XRP_PAYMENT_SIZE);
    let len = match txn::xrp_payment(out, carbon_acc, drops_to_send, None, None) {
        Ok(n) => n.min(txn::XRP_PAYMENT_SIZE),
        Err(_) => rollback(b"Carbon: could not build the payment", 4),
    };
    trace::trace(b"txn", &out[..len], true);

    if let Err(e) = etxn::emit(&out[..len]) {
        trace::num(b"emit_result", e.code());
        rollback(b"Carbon: emit failed", 4);
    }

    // Let the original payment through.
    accept(b"Carbon: emitted 1% to the beneficiary", 0)
}
