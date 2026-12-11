//! Foreign state: read and write state owned by the sending account,
//! which must have granted this hook access with a HookGrant.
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
    let mut sender: AccountId = [0; 20];
    otxn::field(sf::Account, &mut sender).or_rollback(b"foreign_state: no sender");
    let namespace: Hash = [0; 32];
    let key = b"visits";

    let mut buf = [0u8; 8];
    let visits = match state::foreign_get(key, &namespace, &sender, &mut buf) {
        Ok(_) => u64::from_be_bytes(buf),
        Err(_) => 0,
    } + 1;

    if visits > 100 {
        state::foreign_delete(key, &namespace, &sender)
            .or_rollback(b"foreign_state: delete failed");
    } else {
        state::foreign_set(key, &visits.to_be_bytes(), &namespace, &sender)
            .or_rollback(b"foreign_state: write failed");
    }
    accept(b"foreign_state: done", visits as i64)
}
