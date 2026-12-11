//! Ledger: sequence, time, hash, nonce and base fee.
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
    trace::num(b"seq", ledger::seq().or_rollback(b"ledger: seq") as i64);
    trace::num(
        b"last time",
        ledger::last_time().or_rollback(b"ledger: time"),
    );
    trace::num(
        b"fee base",
        ledger::fee_base().or_rollback(b"ledger: fee") as i64,
    );
    trace::trace(
        b"last hash",
        &ledger::last_hash().or_rollback(b"ledger: hash"),
        true,
    );
    trace::trace(
        b"nonce",
        &ledger::nonce().or_rollback(b"ledger: nonce"),
        true,
    );
    accept(b"ledger: done", 0)
}
