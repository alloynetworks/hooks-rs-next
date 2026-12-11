//! Slots: load the hook account root and read its balance; walk the
//! originating transaction through a slot.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);
    let account = hook::account().or_rollback(b"slot: account");
    let kl = util::keylet(&util::KeyletSpec::Account(&account)).or_rollback(b"slot: keylet");

    let root = slot::set(&kl, 0).or_rollback(b"slot: set");
    let bal = slot::subfield(root, sf::Balance, 0).or_rollback(b"slot: balance");
    if !slot::is_native_amount(bal).or_rollback(b"slot: type") {
        rollback(b"slot: balance is not native", 1);
    }
    let balance = slot::float(bal).or_rollback(b"slot: float");
    trace::float(b"balance", balance);
    trace::num(
        b"field code",
        slot::field_code(bal).or_rollback(b"slot: code") as i64,
    );
    trace::num(
        b"root size",
        slot::size(root).or_rollback(b"slot: size") as i64,
    );

    let txn = otxn::slot(0).or_rollback(b"slot: otxn");
    if let Ok(memos) = slot::subfield(txn, sf::Memos, 0) {
        let n = slot::count(memos).or_rollback(b"slot: count");
        trace::num(b"memos", n as i64);
        if n > 0 {
            let first = slot::subarray(memos, 0, 0).or_rollback(b"slot: subarray");
            let buf = buffer!(128);
            let len = slot::get(first, buf).unwrap_or(0);
            trace::trace(b"memo", &buf[..len.min(128)], true);
            slot::clear(first).or_rollback(b"slot: clear");
        }
    }
    accept(b"slot: done", 0)
}
