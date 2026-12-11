//! Serialized objects: inspect and edit the originating transaction bytes.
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
    let txn = otxn::slot(0).or_rollback(b"sto: otxn slot");
    let raw = buffer!(1024);
    let len = slot::get(txn, raw).or_rollback(b"sto: slot").min(1024);
    let sto = &raw[..len];

    if !sto::validate(sto).or_rollback(b"sto: validate") {
        rollback(b"sto: not a valid object", 1);
    }

    let account = sto::subfield(sto, sf::Account).or_rollback(b"sto: subfield");
    trace::trace(b"account", account, true);

    if let Ok(memos) = sto::subfield(sto, sf::Memos) {
        if let Ok(first) = sto::subarray(memos, 0) {
            trace::trace(b"first memo", first, true);
        }
    }

    // Replace the Sequence field (header 0x24 + 4 bytes), then remove it.
    let edited = buffer!(1024);
    let n = sto::emplace(edited, sto, &[0x24, 0, 0, 0, 7], sf::Sequence)
        .or_rollback(b"sto: emplace")
        .min(1024);
    let erased = buffer!(1024);
    let m = sto::erase(erased, &edited[..n], sf::Sequence).or_rollback(b"sto: erase");
    trace::num(b"bytes after erase", m as i64);
    accept(b"sto: done", 0)
}
