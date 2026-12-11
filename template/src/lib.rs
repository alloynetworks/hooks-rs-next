#![no_std]

use hooks_rs_next::prelude::*;

/// Called when a transaction this hook emitted is accepted or fails.
#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

/// Called for every transaction the hook is set to fire on.
#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    // Every hook must call the guard at least once.
    guard!(1);

    trace::trace(b"{{name}}: called", b"", false);
    accept(b"{{name}}: accepted", 0)
}
