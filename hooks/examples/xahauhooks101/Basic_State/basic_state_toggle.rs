//! Basic State Toggle Hook: a simple on/off toggle kept in hook state. The
//! toggle controls whether the hook processes payments or skips them. When
//! disabled (0), payments are accepted without action. When enabled (1),
//! payments trigger a trace message.
//!
//! Rust port of Basic_State/basic_state_toggle.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (to set the toggle) and Payment (behaviour depends on
//! the toggle state).
//! Invoke parameter:
//! - `TGL` (1 byte): 0 to disable, 1 to enable the hook.
//!
//! Send an Invoke with `TGL` to enable or disable; only the hook owner can
//! change the toggle, and an invalid `TGL` is rejected. Payments are always
//! accepted.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BST :: Basic State Toggle :: Called");

    // (the original ignores the return values of both calls)
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => [0; 20],
    };

    let mut otxn_acc: AccountId = [0; 20];
    let _ = otxn::field(sf::Account, &mut otxn_acc);

    let txn_type = otxn::txn_type();

    // The parameter name is also the state key
    let toggle_key = b"TGL";

    if matches!(txn_type, Ok(tt::INVOKE)) {
        if !eq20(&hook_acc, &otxn_acc) {
            rollback(
                b"BST :: Error :: Only hook owner can toggle",
                line!() as i64,
            );
        }

        let mut toggle_param = [0u8; 1];
        let toggle_len = otxn::param(toggle_key, &mut toggle_param);

        if !matches!(toggle_len, Ok(1)) {
            rollback(
                b"BST :: Error :: TGL parameter must be 1 byte",
                line!() as i64,
            );
        }

        if toggle_param[0] > 1 {
            rollback(b"BST :: Error :: TGL must be 0 or 1", line!() as i64);
        }

        if state::set(toggle_key, &toggle_param).is_err() {
            rollback(
                b"BST :: Error :: Could not set toggle state",
                line!() as i64,
            );
        }

        trace::msg(b"BST :: Toggle updated");
        accept(b"BST :: Success :: Toggle updated", line!() as i64)
    } else if matches!(txn_type, Ok(tt::PAYMENT)) {
        let mut toggle_state = [0u8; 1];
        let state_result = state::get(toggle_key, &mut toggle_state);

        if state_result.is_err() || toggle_state[0] == 0 {
            accept(b"BST :: Hook disabled, skipping", line!() as i64)
        } else {
            trace::msg(b"BST :: Hook is enabled");
            accept(b"BST :: Success :: Hook enabled", line!() as i64)
        }
    } else {
        accept(
            b"BST :: Transaction type not handled, accepting",
            line!() as i64,
        )
    }
}
