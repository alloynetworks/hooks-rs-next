//! Xahau hooks in Rust.
//!
//! Safe `no_std` wrappers around every host function a hook can import.
//! Written from the official C headers and the public Hooks API reference.
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//! use hooks_rs_next::prelude::*;
//!
//! #[no_mangle]
//! pub extern "C" fn cbak(_: u32) -> i64 { 0 }
//!
//! #[no_mangle]
//! pub extern "C" fn hook(_: u32) -> i64 {
//!     guard!(1);
//!     accept(b"ok", 0)
//! }
//! ```
//!
//! Modules mirror the API reference: [`control`], [`util`], [`sto`],
//! [`etxn`], [`float`], [`ledger`], [`hook`], [`slot`], [`state`],
//! [`trace`] and [`otxn`]. Raw imports live in [`sys`].

#![no_std]

pub mod codes;
pub mod control;
pub mod error;
pub mod etxn;
pub mod float;
pub mod hook;
pub mod ledger;
pub mod otxn;
pub mod slot;
pub mod state;
pub mod sto;
pub mod sys;
pub mod trace;
pub mod txn;
pub mod util;

pub use error::{Error, OrRollback, Result};
pub use float::Xfl;

/// A 20-byte account ID.
pub type AccountId = [u8; 20];
/// A 32-byte hash, state key or namespace.
pub type Hash = [u8; 32];
/// A 34-byte serialized keylet.
pub type Keylet = [u8; 34];

/// Everything a typical hook needs.
pub mod prelude {
    pub use crate::codes::{keylet, sf, tt};
    pub use crate::control::{accept, rollback};
    pub use crate::{buffer, guard, hook_account, otxn_account};
    pub use crate::{eq20, eq32};
    pub use crate::{etxn, float, hook, ledger, otxn, slot, state, sto, trace, txn, util};
    pub use crate::{AccountId, Error, Hash, Keylet, OrRollback, Result, Slot, Xfl};
}

#[inline(always)]
pub(crate) fn rp(b: &[u8]) -> u32 {
    b.as_ptr() as u32
}

#[inline(always)]
pub(crate) fn wp(b: &mut [u8]) -> u32 {
    b.as_mut_ptr() as u32
}

#[inline(always)]
pub(crate) fn len(b: &[u8]) -> u32 {
    b.len() as u32
}

#[cfg(all(target_arch = "wasm32", feature = "panic-handler"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    control::rollback(b"panic", -1)
}

/// Compares two account IDs without a loop.
///
/// `==` on byte arrays compiles to a `memcmp` call, which contains an
/// unguarded loop and makes the ledger reject the hook.
#[inline(always)]
pub fn eq20(a: &AccountId, b: &AccountId) -> bool {
    let w = |x: &AccountId, i: usize| {
        u64::from_le_bytes([
            x[i],
            x[i + 1],
            x[i + 2],
            x[i + 3],
            x[i + 4],
            x[i + 5],
            x[i + 6],
            x[i + 7],
        ])
    };
    let t = |x: &AccountId| u32::from_le_bytes([x[16], x[17], x[18], x[19]]);
    (w(a, 0) == w(b, 0)) & (w(a, 8) == w(b, 8)) & (t(a) == t(b))
}

/// Compares two 32-byte values without a loop. See [`eq20`].
#[inline(always)]
pub fn eq32(a: &Hash, b: &Hash) -> bool {
    let w = |x: &Hash, i: usize| {
        u64::from_le_bytes([
            x[i],
            x[i + 1],
            x[i + 2],
            x[i + 3],
            x[i + 4],
            x[i + 5],
            x[i + 6],
            x[i + 7],
        ])
    };
    (w(a, 0) == w(b, 0)) & (w(a, 8) == w(b, 8)) & (w(a, 16) == w(b, 16)) & (w(a, 24) == w(b, 24))
}

/// A scratch buffer of `N` bytes that costs no instructions.
///
/// `let buf = buffer!(1024);` gives a zeroed `&'static mut [u8; 1024]`. A
/// local `[0u8; 1024]` compiles to a `memset` call instead, which contains an
/// unguarded loop.
///
/// `buffer!(265, [0x12, 0x00, 0x00, 0x22])` gives a buffer that starts with
/// the listed bytes and is zero after them: the way to keep a transaction
/// template in the data segment.
///
/// Each use of the macro is one buffer: do not expand it inside a loop
/// expecting a fresh one.
#[macro_export]
macro_rules! buffer {
    ($n:expr) => {{
        static mut BUF: [u8; $n] = [0; $n];
        #[allow(static_mut_refs)]
        unsafe {
            &mut *core::ptr::addr_of_mut!(BUF)
        }
    }};
    ($n:expr, [$($byte:expr),* $(,)?]) => {{
        static mut BUF: [u8; $n] = {
            let head: &[u8] = &[$($byte),*];
            let mut buf = [0u8; $n];
            let mut i = 0;
            while i < head.len() {
                buf[i] = head[i];
                i += 1;
            }
            buf
        };
        #[allow(static_mut_refs)]
        unsafe {
            &mut *core::ptr::addr_of_mut!(BUF)
        }
    }};
}

/// A place on the stack for the host to write a fixed-size value into. It
/// is not zeroed first, and the value is read where the host wrote it: no
/// instructions are spent on either, which is what a C hook's uninitialized
/// `uint8_t buf[20]` costs.
///
/// ```ignore
/// let mut slot = Slot::uninit();
/// let me: &AccountId = hook::account_in(&mut slot);
/// ```
pub type Slot<const N: usize> = core::mem::MaybeUninit<[u8; N]>;

/// Fills `slot` with a host call that cannot fail, so its return code is not
/// looked at. Only for such calls: nothing else initializes the slot.
#[inline(always)]
pub(crate) fn fill<const N: usize>(
    slot: &mut Slot<N>,
    call: impl FnOnce(u32, u32) -> i64,
) -> &[u8; N] {
    let _ = call(slot.as_mut_ptr() as u32, N as u32);
    // The host wrote all N bytes.
    unsafe { slot.assume_init_ref() }
}

/// Fills `slot` with a host call and returns its contents only if the host
/// wrote exactly `N` bytes.
#[inline(always)]
pub(crate) fn fill_exact<const N: usize>(
    slot: &mut Slot<N>,
    call: impl FnOnce(u32, u32) -> i64,
) -> Option<&[u8; N]> {
    if call(slot.as_mut_ptr() as u32, N as u32) == N as i64 {
        Some(unsafe { slot.assume_init_ref() })
    } else {
        None
    }
}

/// Declares `$name: &AccountId` holding the account the hook is installed
/// on. `hook_account!(me);` is short for a [`Slot`] and
/// [`hook::account_in`]: the lightest way to read the account.
#[macro_export]
macro_rules! hook_account {
    ($name:ident) => {
        let mut $name = $crate::Slot::<20>::uninit();
        let $name: &$crate::AccountId = $crate::hook::account_in(&mut $name);
    };
}

/// Declares `$name: &AccountId` holding the account that sent the
/// originating transaction. `otxn_account!(sender);` is short for a
/// [`Slot`] and [`otxn::account_in`].
#[macro_export]
macro_rules! otxn_account {
    ($name:ident) => {
        let mut $name = $crate::Slot::<20>::uninit();
        let $name: &$crate::AccountId = $crate::otxn::account_in(&mut $name);
    };
}

/// Runs a host call that fills a fixed-size output. The buffer is left
/// uninitialized beforehand so that no `memset` is generated.
#[inline(always)]
pub(crate) fn out<const N: usize>(call: impl FnOnce(u32, u32) -> i64) -> Result<[u8; N]> {
    let mut o = core::mem::MaybeUninit::<[u8; N]>::uninit();
    error::check(call(o.as_mut_ptr() as u32, N as u32))?;
    // The host wrote all N bytes: it fails with TOO_SMALL otherwise.
    Ok(unsafe { o.assume_init() })
}
