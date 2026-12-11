//! Originating transaction: type, id, fields, parameters, burden, generation.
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
    let ty = otxn::txn_type().or_rollback(b"otxn: type");
    if ty != tt::PAYMENT && ty != tt::INVOKE {
        accept(b"otxn: ignoring this transaction type", 0);
    }

    let id = otxn::id(0).or_rollback(b"otxn: id");
    trace::trace(b"txn id", &id, true);

    let mut sender: AccountId = [0; 20];
    otxn::field(sf::Account, &mut sender).or_rollback(b"otxn: account");
    trace::trace(b"sender", &sender, true);

    // Parameters are optional, so a missing one is fine.
    let mut value = [0u8; 32];
    if let Ok(n) = otxn::param(b"memo", &mut value) {
        trace::trace(b"memo param", &value[..n.min(32)], false);
    }

    trace::num(
        b"burden",
        otxn::burden().or_rollback(b"otxn: burden") as i64,
    );
    trace::num(
        b"generation",
        otxn::generation().or_rollback(b"otxn: generation") as i64,
    );

    // Metadata only exists during a weak execution, so do not fail without it.
    if let Ok(meta) = otxn::meta_slot(0) {
        trace::num(b"meta size", slot::size(meta).unwrap_or(0) as i64);
    }
    accept(b"otxn: done", 0)
}
