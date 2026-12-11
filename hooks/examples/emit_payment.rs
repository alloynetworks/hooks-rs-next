//! Emit: send 1 XAH back to whoever triggered the hook.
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
    let mut sender: AccountId = [0; 20];
    otxn::field(sf::Account, &mut sender).or_rollback(b"emit: no sender");
    if eq20(&sender, &hook::account().or_rollback(b"emit: account")) {
        accept(b"emit: outgoing, ignoring", 0);
    }

    etxn::reserve(1).or_rollback(b"emit: reserve");
    trace::num(
        b"burden",
        etxn::burden().or_rollback(b"emit: burden") as i64,
    );
    trace::num(
        b"generation",
        etxn::generation().or_rollback(b"emit: generation") as i64,
    );
    trace::trace(b"nonce", &etxn::nonce().or_rollback(b"emit: nonce"), true);

    let txn = buffer!(txn::XRP_PAYMENT_SIZE);
    let len =
        txn::xrp_payment(txn, &sender, 1_000_000, None, None).or_rollback(b"emit: build failed");
    let hash = etxn::emit(&txn[..len.min(txn::XRP_PAYMENT_SIZE)]).or_rollback(b"emit: failed");
    trace::trace(b"emitted", &hash, true);
    accept(b"emit: done", 0)
}
