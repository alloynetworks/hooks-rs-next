//! Starter: accepts every transaction and leaves a line in the debug stream.
//!
//! Rust port of the Starter template of the Xahau Hooks Builder
//! (templates/starter/starter.c in github.com/tequdev/hooks-ide-templates).
//!
//! Install on: Payment.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    // Every hook starts with the guard: the body runs at most once.
    guard!(1);

    // Trace output shows up in the debug stream of the hook account.
    trace::trace(b"Starter: called", b"", false);

    // accept never returns; the originating transaction is applied. The
    // message and code are recorded in the transaction metadata.
    accept(b"Starter: accepted", 0)
}
