//! The smallest hook: log a line and accept every transaction.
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
    trace::trace(b"accept: called", b"", false);
    accept(b"accept: done", 0)
}
