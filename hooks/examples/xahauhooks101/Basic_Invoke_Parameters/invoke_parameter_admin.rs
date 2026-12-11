//! Invoke Parameter Admin Hook: allows only the admin account to perform
//! Invoke transactions on the hook account. The hook owner sets the admin
//! account via Invoke. Other transactions pass through unchanged.
//!
//! Rust port of Basic_Invoke_Parameters/invoke_parameter_admin.c from github.com/Handy4ndy/XahauHooks101
//! (MIT, Copyright (c) 2025 Andy). Original author: @Handy_4ndy.
//!
//! Install on: Invoke (any other transaction type passes through).
//! Invoke parameter:
//! - `A_ACC` (20 bytes): admin account ID to set in state (convert an
//!   r-address to an account ID:
//!   https://hooks.services/tools/raddress-to-accountid).
//!
//! Invoke from the hook owner with `A_ACC` to set the admin account. An
//! Invoke from the admin account is then accepted; an Invoke from any other
//! account is rejected.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    trace::msg(b"BIP :: Basic Invoke Parameters :: called");

    // Get hook account
    let hook_acc: AccountId = match hook::account() {
        Ok(acc) => acc,
        Err(_) => rollback(
            b"BIP :: Error :: Failed to get hook account.",
            line!() as i64,
        ),
    };

    // Get origin transaction account
    let mut otxn_acc = Slot::<20>::uninit();
    let Some(otxn_acc) = otxn::field_exact(sf::Account, &mut otxn_acc) else {
        rollback(
            b"BIP :: Error :: Failed to get origin account.",
            line!() as i64,
        );
    };

    // The parameter name is also the state key
    let a_acc_key = b"A_ACC";

    // Get transaction type
    if matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        // Check if from hook owner and setting A_ACC
        if eq20(&hook_acc, otxn_acc) {
            let mut a_acc_buf: AccountId = [0; 20];
            let a_acc_len = otxn::param(a_acc_key, &mut a_acc_buf);

            // Set the admin account in state
            if matches!(a_acc_len, Ok(20)) {
                if state::set(a_acc_key, &a_acc_buf).is_err() {
                    rollback(
                        b"BIP :: Error :: Could not set admin account in state.",
                        line!() as i64,
                    );
                }

                // Successfully set admin account
                accept(b"BIP :: Success :: Admin account set.", line!() as i64)
            } else {
                // A_ACC parameter not set or invalid
                rollback(
                    b"BIP :: Error :: A_ACC parameter not set or invalid.",
                    line!() as i64,
                )
            }
        } else {
            // Check if from admin account
            let mut admin_acc: AccountId = [0; 20];

            // Get the admin account from state
            if !matches!(state::get(a_acc_key, &mut admin_acc), Ok(20)) {
                rollback(
                    b"BIP :: Error :: Misconfigured. Admin account not set in state.",
                    line!() as i64,
                );
            }

            // Reject if not from admin account
            if !eq20(otxn_acc, &admin_acc) {
                rollback(
                    b"BIP :: Error :: Invoke from non-admin account rejected.",
                    line!() as i64,
                );
            }

            accept(
                b"BIP :: Success :: Invoke from admin account accepted.",
                line!() as i64,
            )
        }
    } else {
        accept(
            b"BIP :: Success :: Non-INVOKE transaction passed through.",
            line!() as i64,
        )
    }
}
