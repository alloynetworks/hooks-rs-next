//! Utilities: addresses, hashing, signature checks and keylets.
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
    let account = hook::account().or_rollback(b"util: account");

    let raddr = buffer!(35);
    let n = util::raddr(&account, raddr).or_rollback(b"util: raddr");
    let back = util::accid(&raddr[..n.min(35)]).or_rollback(b"util: accid");
    if !eq20(&back, &account) {
        rollback(b"util: address round trip mismatch", 1);
    }

    let digest = util::sha512h(&account).or_rollback(b"util: sha512h");
    trace::trace(b"sha512h", &digest, true);

    // A signature over the digest by an all-zero key is, of course, invalid.
    let valid = util::verify(&digest, &[0u8; 64], &[0u8; 33]).unwrap_or(false);
    trace::num(b"signature valid", valid as i64);

    let state_kl = util::keylet(&util::KeyletSpec::HookState {
        account: &account,
        key: &digest,
        namespace: &[0; 32],
    })
    .or_rollback(b"util: hook state keylet");
    trace::trace(b"state keylet", &state_kl, true);

    let fees = util::keylet(&util::KeyletSpec::Fees).or_rollback(b"util: fees keylet");
    let fee_slot = slot::set(&fees, 0).or_rollback(b"util: fees slot");
    trace::num(
        b"fees size",
        slot::size(fee_slot).or_rollback(b"util: size") as i64,
    );

    // First ledger object between two keylets.
    let low = util::keylet(&util::KeyletSpec::Account(&[0; 20])).or_rollback(b"util: low");
    let high = util::keylet(&util::KeyletSpec::Account(&[0xFF; 20])).or_rollback(b"util: high");
    if let Ok(found) = ledger::keylet(&low, &high) {
        trace::trace(b"found", &found, true);
    }
    accept(b"util: done", 0)
}
