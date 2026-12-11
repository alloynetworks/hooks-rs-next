//! XFL arithmetic, comparison and serialization.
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
    let two = Xfl::new(0, 2).or_rollback(b"float: set");
    let half = two.invert().or_rollback(b"float: invert");
    let one = two.multiply(half).or_rollback(b"float: multiply");
    if !one
        .compare(Xfl::one(), float::COMPARE_EQUAL)
        .or_rollback(b"float: compare")
    {
        rollback(b"float: 2 * 1/2 != 1", 1);
    }

    let three = one.sum(two).or_rollback(b"float: sum");
    let third = one.divide(three).or_rollback(b"float: divide");
    let scaled = third
        .mulratio(false, 300, 1)
        .or_rollback(b"float: mulratio");
    let minus = scaled.negate().or_rollback(b"float: negate");
    trace::float(b"-100", minus);

    trace::num(
        b"is negative",
        minus.is_negative().or_rollback(b"float: sign") as i64,
    );
    trace::num(
        b"mantissa",
        minus.mantissa().or_rollback(b"float: mantissa") as i64,
    );
    trace::num(b"exponent", minus.exponent() as i64);
    trace::num(
        b"int",
        minus.to_int(0, true).or_rollback(b"float: int") as i64,
    );
    trace::float(b"log10(100)", scaled.log().or_rollback(b"float: log"));
    trace::float(b"sqrt(100)", scaled.root(2).or_rollback(b"float: root"));

    // Serialize as a bare IOU amount and read it back. Use a number that is
    // exact in decimal: the host does not round-trip every value bit for bit
    // (on testnet 99.99999999999999 comes back as 100).
    let mut buf = [0u8; 8];
    two.to_sto(&mut buf, None, None, float::STO_NO_FIELD)
        .or_rollback(b"float: sto");
    let back = Xfl::from_sto(&buf).or_rollback(b"float: sto_set");
    if back != two {
        rollback(b"float: round trip mismatch", 2);
    }
    accept(b"float: done", 0)
}
