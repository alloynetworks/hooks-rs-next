//! Ending execution, and loop guards.

use crate::{len, rp, sys};

/// Accepts the originating transaction and ends the hook.
///
/// `msg` is stored as the hook's return string and `code` as its return code.
#[inline(always)]
pub fn accept(msg: &[u8], code: i64) -> ! {
    unsafe {
        sys::accept(rp(msg), len(msg), code);
        core::hint::unreachable_unchecked()
    }
}

/// Rejects the originating transaction, discards state changes and emitted
/// transactions, and ends the hook.
#[inline(always)]
pub fn rollback(msg: &[u8], code: i64) -> ! {
    unsafe {
        sys::rollback(rp(msg), len(msg), code);
        core::hint::unreachable_unchecked()
    }
}

/// Calls the guard function `_g`.
///
/// `id` must be unique per guard in the hook. `max_iter` is the most times
/// this call may be reached in one execution; exceeding it rolls back with
/// `GUARD_VIOLATION`. Prefer the [`guard!`](crate::guard) macro.
#[inline(always)]
pub fn guard(id: u32, max_iter: u32) -> i32 {
    unsafe { sys::_g(id, max_iter) }
}

/// Guards a loop that runs at most `n` times.
///
/// The guard must be the first thing a loop does on every pass, before its
/// condition is tested, so put it in the condition:
///
/// ```ignore
/// while { guard!(10); i < 10 } {
///     i += 1;
/// }
/// ```
///
/// Also call `guard!(1)` once at the top of `hook` and `cbak`. Use `guard!(n, k)` to distinguish
/// several guards on the same source line.
#[macro_export]
macro_rules! guard {
    ($max:expr) => {
        $crate::control::guard((1u32 << 31) + line!(), ($max) as u32 + 1)
    };
    ($max:expr, $n:expr) => {
        $crate::control::guard(
            (1u32 << 31) + (line!() << 16) + ($n) as u32,
            ($max) as u32 + 1,
        )
    };
}
