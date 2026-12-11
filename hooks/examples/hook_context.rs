//! Hook context: account, hash, position, parameters, skipping, re-running.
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
    let me = hook::hash(-1).or_rollback(b"hook: hash");
    trace::trace(b"hook hash", &me, true);
    trace::num(b"position", hook::pos().or_rollback(b"hook: pos") as i64);

    let mut value = [0u8; 32];
    if let Ok(n) = hook::param(b"limit", &mut value) {
        trace::trace(b"limit", &value[..n.min(32)], true);
    }

    // If another hook follows this one, hand it a parameter, then skip it
    // and change our mind.
    if let Ok(next) = hook::hash(hook::pos().unwrap_or(0) as i32 + 1) {
        hook::param_set(b"hello", b"from", &next).or_rollback(b"hook: param_set");
        hook::skip(&next, hook::SKIP_ADD).or_rollback(b"hook: skip");
        hook::skip(&next, hook::SKIP_REMOVE).or_rollback(b"hook: unskip");
    }

    // Ask to run again after the transaction is applied. This fails during
    // that second run, which is fine.
    let _ = hook::again();
    accept(b"hook: done", 0)
}
