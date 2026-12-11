//! Raw host function imports, exactly as declared in the official C headers
//! (`extern.h` from XRPLF/hook-macros and Xahau/xahaud).
//!
//! Every pointer is a 32-bit offset into the hook's linear memory. Every
//! function returns a negative value from [`crate::Error`] on failure.

#![allow(clippy::too_many_arguments)]

#[link(wasm_import_module = "env")]
extern "C" {
    // Guard
    pub fn _g(guard_id: u32, maxiter: u32) -> i32;

    // Control
    pub fn accept(read_ptr: u32, read_len: u32, error_code: i64) -> i64;
    pub fn rollback(read_ptr: u32, read_len: u32, error_code: i64) -> i64;

    // Utilities
    pub fn util_raddr(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;
    pub fn util_accid(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;
    pub fn util_verify(
        dread_ptr: u32,
        dread_len: u32,
        sread_ptr: u32,
        sread_len: u32,
        kread_ptr: u32,
        kread_len: u32,
    ) -> i64;
    pub fn util_sha512h(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;
    pub fn util_keylet(
        write_ptr: u32,
        write_len: u32,
        keylet_type: u32,
        a: u32,
        b: u32,
        c: u32,
        d: u32,
        e: u32,
        f: u32,
    ) -> i64;

    // Serialized objects
    pub fn sto_validate(tread_ptr: u32, tread_len: u32) -> i64;
    pub fn sto_subfield(read_ptr: u32, read_len: u32, field_id: u32) -> i64;
    pub fn sto_subarray(read_ptr: u32, read_len: u32, array_id: u32) -> i64;
    pub fn sto_emplace(
        write_ptr: u32,
        write_len: u32,
        sread_ptr: u32,
        sread_len: u32,
        fread_ptr: u32,
        fread_len: u32,
        field_id: u32,
    ) -> i64;
    pub fn sto_erase(
        write_ptr: u32,
        write_len: u32,
        read_ptr: u32,
        read_len: u32,
        field_id: u32,
    ) -> i64;

    // Emitted transactions
    pub fn etxn_burden() -> i64;
    pub fn etxn_details(write_ptr: u32, write_len: u32) -> i64;
    pub fn etxn_fee_base(read_ptr: u32, read_len: u32) -> i64;
    pub fn etxn_reserve(count: u32) -> i64;
    pub fn etxn_generation() -> i64;
    pub fn etxn_nonce(write_ptr: u32, write_len: u32) -> i64;
    pub fn emit(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;

    // Floats (XFL)
    pub fn float_set(exponent: i32, mantissa: i64) -> i64;
    pub fn float_multiply(float1: i64, float2: i64) -> i64;
    pub fn float_mulratio(float1: i64, round_up: u32, numerator: u32, denominator: u32) -> i64;
    pub fn float_negate(float1: i64) -> i64;
    pub fn float_compare(float1: i64, float2: i64, mode: u32) -> i64;
    pub fn float_sum(float1: i64, float2: i64) -> i64;
    pub fn float_sto(
        write_ptr: u32,
        write_len: u32,
        cread_ptr: u32,
        cread_len: u32,
        iread_ptr: u32,
        iread_len: u32,
        float1: i64,
        field_code: u32,
    ) -> i64;
    pub fn float_sto_set(read_ptr: u32, read_len: u32) -> i64;
    pub fn float_invert(float1: i64) -> i64;
    pub fn float_divide(float1: i64, float2: i64) -> i64;
    pub fn float_one() -> i64;
    pub fn float_mantissa(float1: i64) -> i64;
    pub fn float_sign(float1: i64) -> i64;
    pub fn float_int(float1: i64, decimal_places: u32, abs: u32) -> i64;
    pub fn float_log(float1: i64) -> i64;
    pub fn float_root(float1: i64, n: u32) -> i64;

    // Ledger
    pub fn fee_base() -> i64;
    pub fn ledger_seq() -> i64;
    pub fn ledger_last_time() -> i64;
    pub fn ledger_last_hash(write_ptr: u32, write_len: u32) -> i64;
    pub fn ledger_nonce(write_ptr: u32, write_len: u32) -> i64;
    pub fn ledger_keylet(
        write_ptr: u32,
        write_len: u32,
        lread_ptr: u32,
        lread_len: u32,
        hread_ptr: u32,
        hread_len: u32,
    ) -> i64;

    // Hook context
    pub fn hook_account(write_ptr: u32, write_len: u32) -> i64;
    pub fn hook_hash(write_ptr: u32, write_len: u32, hook_no: i32) -> i64;
    pub fn hook_param_set(
        read_ptr: u32,
        read_len: u32,
        kread_ptr: u32,
        kread_len: u32,
        hread_ptr: u32,
        hread_len: u32,
    ) -> i64;
    pub fn hook_param(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;
    pub fn hook_again() -> i64;
    pub fn hook_skip(read_ptr: u32, read_len: u32, flags: u32) -> i64;
    pub fn hook_pos() -> i64;

    // Slots
    pub fn slot(write_ptr: u32, write_len: u32, slot: u32) -> i64;
    pub fn slot_clear(slot: u32) -> i64;
    pub fn slot_count(slot: u32) -> i64;
    pub fn slot_set(read_ptr: u32, read_len: u32, slot: u32) -> i64;
    pub fn slot_size(slot: u32) -> i64;
    pub fn slot_subarray(parent_slot: u32, array_id: u32, new_slot: u32) -> i64;
    pub fn slot_subfield(parent_slot: u32, field_id: u32, new_slot: u32) -> i64;
    pub fn slot_type(slot_no: u32, flags: u32) -> i64;
    pub fn slot_float(slot_no: u32) -> i64;
    pub fn xpop_slot(slot_no_tx: u32, slot_no_meta: u32) -> i64;

    // State
    pub fn state_set(read_ptr: u32, read_len: u32, kread_ptr: u32, kread_len: u32) -> i64;
    pub fn state_foreign_set(
        read_ptr: u32,
        read_len: u32,
        kread_ptr: u32,
        kread_len: u32,
        nread_ptr: u32,
        nread_len: u32,
        aread_ptr: u32,
        aread_len: u32,
    ) -> i64;
    pub fn state(write_ptr: u32, write_len: u32, kread_ptr: u32, kread_len: u32) -> i64;
    pub fn state_foreign(
        write_ptr: u32,
        write_len: u32,
        kread_ptr: u32,
        kread_len: u32,
        nread_ptr: u32,
        nread_len: u32,
        aread_ptr: u32,
        aread_len: u32,
    ) -> i64;

    // Trace
    pub fn trace(
        mread_ptr: u32,
        mread_len: u32,
        dread_ptr: u32,
        dread_len: u32,
        as_hex: u32,
    ) -> i64;
    pub fn trace_num(read_ptr: u32, read_len: u32, number: i64) -> i64;
    pub fn trace_float(read_ptr: u32, read_len: u32, float1: i64) -> i64;

    // Originating transaction
    pub fn otxn_burden() -> i64;
    pub fn otxn_field(write_ptr: u32, write_len: u32, field_id: u32) -> i64;
    pub fn otxn_generation() -> i64;
    pub fn otxn_id(write_ptr: u32, write_len: u32, flags: u32) -> i64;
    pub fn otxn_type() -> i64;
    pub fn otxn_slot(slot_no: u32) -> i64;
    pub fn otxn_param(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;
    pub fn meta_slot(slot_no: u32) -> i64;
}

// Declared in the XRPLF/hook-macros header but absent from xahaud's.
#[cfg(feature = "legacy")]
#[link(wasm_import_module = "env")]
extern "C" {
    pub fn float_exponent(float1: i64) -> i64;
    pub fn float_exponent_set(float1: i64, exponent: i32) -> i64;
    pub fn float_mantissa_set(float1: i64, mantissa: i64) -> i64;
    pub fn float_sign_set(float1: i64, negative: u32) -> i64;
    pub fn otxn_field_txt(write_ptr: u32, write_len: u32, field_id: u32) -> i64;
    pub fn slot_id(write_ptr: u32, write_len: u32, slot: u32) -> i64;
    pub fn trace_slot(read_ptr: u32, read_len: u32, slot: u32) -> i64;
}

// Declared only in xahaud's dev-branch header.
#[cfg(feature = "unstable")]
#[link(wasm_import_module = "env")]
extern "C" {
    pub fn prepare(write_ptr: u32, write_len: u32, read_ptr: u32, read_len: u32) -> i64;
    pub fn dice(sides: u32) -> i64;
    pub fn util_random(write_ptr: u32, write_len: u32) -> i64;
}
