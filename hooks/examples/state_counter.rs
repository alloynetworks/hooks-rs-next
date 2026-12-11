//! State: count how many times the hook has run, then delete the counter at 10.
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
    let key = b"count";
    let mut buf = [0u8; 8];
    // A missing entry is not an error here: start from zero.
    let count = match state::get(key, &mut buf) {
        Ok(_) => u64::from_be_bytes(buf),
        Err(Error::DOESNT_EXIST) => 0,
        Err(e) => rollback(b"state_counter: read failed", e.code()),
    } + 1;

    if count >= 10 {
        state::delete(key).or_rollback(b"state_counter: delete failed");
    } else {
        state::set(key, &count.to_be_bytes()).or_rollback(b"state_counter: write failed");
    }
    trace::num(b"count", count as i64);
    accept(b"state_counter: done", count as i64)
}
