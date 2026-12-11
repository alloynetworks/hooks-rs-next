//! Notary: collects signatures for a multi-signed transaction without
//! blocking the account's Sequence number.
//!
//! Rust port of the Notary template of the Xahau Hooks Builder
//! (templates/notary/notary.c in github.com/tequdev/hooks-ide-templates).
//! Original author: Richard Holland.
//!
//! The hook account needs a signer list. A signer sends an Invoke carrying a
//! serialized unsigned transaction in `Blob` to propose it; the other signers
//! send an Invoke with the parameter `id` (the 32-byte id the hook returned)
//! to endorse it. Once the weights reach the quorum the hook emits the
//! transaction.
//!
//! Install on: Invoke.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

/// An Invoke carries the proposal in a Blob field and the proposal is kept in
/// one hook state entry, whose value may be at most 256 bytes.
const MAX_BLOB_SIZE: usize = 256;
/// Working buffers need room for the fields added before emission.
const WORK_SIZE: usize = 512;
/// LastLedgerSequence of a proposal must be at least this far ahead.
const MINIMUM_FUTURE_LEDGER: u32 = 60;
/// Signer weights live under state keys ending in nibble 1..=MAX_SIGNERS, the
/// proposal under nibble F.
const MAX_SIGNERS: u32 = 8;

const HEADER: &[u8; 49] = b"Notary: accepted, waiting for other signers. id: ";
/// The hook result while waiting: the header followed by the id as 64 hex
/// digits. The header is part of the data segment, so it is never copied at
/// run time.
static mut MSG: [u8; 49 + 64] = {
    let mut m = [0u8; 49 + 64];
    let mut i = 0;
    while i < 49 {
        m[i] = HEADER[i];
        i += 1;
    }
    m
};

/// Rolls back with the source line as the code, like `NOPE` in macro.h.
macro_rules! nope {
    ($msg:expr) => {
        rollback($msg, line!() as i64)
    };
}

/// Accepts with the source line as the code, like `DONE` in macro.h.
macro_rules! done {
    ($msg:expr) => {
        accept($msg, line!() as i64)
    };
}

/// Sets the last nibble of a state key.
#[inline(always)]
fn nibble(key: &mut Hash, n: u8) {
    key[31] = (key[31] & 0xF0) + n;
}

/// Deletes the proposal (nibble F) and every recorded signer weight.
#[inline(always)]
fn purge(key: &mut Hash) {
    let mut i = 1u8;
    while {
        guard!(MAX_SIGNERS + 1);
        i as u32 <= MAX_SIGNERS + 1
    } {
        nibble(key, if i as u32 <= MAX_SIGNERS { i } else { 0x0F });
        let _ = state::delete(&key[..]);
        i += 1;
    }
}

/// Reads the 4-byte LastLedgerSequence of a serialized transaction.
#[inline(always)]
fn last_ledger_sequence(txn: &[u8]) -> Option<u32> {
    match sto::subfield(txn, sf::LastLedgerSequence) {
        Ok(&[a, b, c, d]) => Some(u32::from_be_bytes([a, b, c, d])),
        _ => None,
    }
}

/// The transaction being prepared. Every edit writes the result to `oth` and
/// then swaps, so `cur` always holds the latest version.
struct Draft {
    cur: &'static mut [u8; WORK_SIZE],
    oth: &'static mut [u8; WORK_SIZE],
    len: usize,
}

impl Draft {
    #[inline(always)]
    fn bytes(&self) -> &[u8] {
        &self.cur[..self.len.min(WORK_SIZE)]
    }

    #[inline(always)]
    fn took(&mut self, written: usize) {
        self.len = written;
        core::mem::swap(&mut self.cur, &mut self.oth);
    }

    /// Replaces (or inserts) one serialized field.
    #[inline(always)]
    fn emplace(&mut self, field: &[u8], field_id: u32, msg: &[u8], code: i64) {
        match sto::emplace(
            &mut self.oth[..],
            &self.cur[..self.len.min(WORK_SIZE)],
            field,
            field_id,
        ) {
            Ok(n) if n > 0 => self.took(n),
            _ => rollback(msg, code),
        }
    }

    /// Removes a field; a missing field is fine.
    #[inline(always)]
    fn erase(&mut self, field_id: u32) {
        if let Ok(n) = sto::erase(
            &mut self.oth[..],
            &self.cur[..self.len.min(WORK_SIZE)],
            field_id,
        ) {
            if n > 0 {
                self.took(n);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    // This hook only speaks Invoke. Anything else passes untouched.
    if !matches!(otxn::txn_type(), Ok(tt::INVOKE)) {
        done!(b"Notary: not an Invoke, passing");
    }

    // Reserve the one emitted transaction up front (emission happens once a
    // quorum is reached).
    if !matches!(etxn::reserve(1), Ok(1)) {
        nope!(b"Notary: could not reserve an emit slot.");
    }

    let hook_accid = match hook::account() {
        Ok(a) => a,
        Err(_) => nope!(b"Notary: could not read the hook account."),
    };

    let mut sender: AccountId = [0; 20];
    if !matches!(otxn::field(sf::Account, &mut sender), Ok(20)) {
        nope!(b"Notary: could not read the sender account.");
    }

    // Hooks also run for outgoing transactions of the account they are on.
    if eq20(&hook_accid, &sender) {
        done!(b"Notary: outgoing transaction, passing");
    }

    // ---- Which mode? ----------------------------------------------------
    // Mode 1 (propose): sfBlob holds the serialized unsigned transaction.
    // Mode 2 (endorse): parameter "id" holds the id of a proposed transaction.
    let tx_blob = buffer!(WORK_SIZE);
    let mut tx_len;

    // otxn::field returns a Blob with its variable-length prefix (1 byte
    // below 193 bytes of data, 2 bytes above). Read it with room to spare,
    // then strip the prefix.
    let raw = buffer!(MAX_BLOB_SIZE + 3);
    let mut blob: &[u8] = &[];
    match otxn::field(sf::Blob, raw) {
        Ok(raw_len) if raw_len > 0 => {
            let (start, blob_len) = if raw[0] <= 192 {
                (1, raw[0] as usize)
            } else if raw[0] <= 240 {
                (2, 193 + ((raw[0] as usize - 193) << 8) + raw[1] as usize)
            } else {
                (0, 0)
            };
            if blob_len == 0 || blob_len > MAX_BLOB_SIZE || start + blob_len != raw_len {
                nope!(b"Notary: the Blob is malformed or larger than 256 bytes.");
            }
            blob = match raw.get(start..start + blob_len) {
                Some(b) => b,
                None => nope!(b"Notary: the Blob is malformed or larger than 256 bytes."),
            };
        }
        Ok(_) | Err(Error::DOESNT_EXIST) => {}
        Err(_) => nope!(b"Notary: the Blob is malformed or larger than 256 bytes."),
    }

    let mut id: Hash = [0; 32];
    let has_id = match otxn::param(b"id", &mut id) {
        Ok(32) => true,
        Err(Error::DOESNT_EXIST) => false,
        _ => nope!(b"Notary: parameter id must be exactly 32 bytes."),
    };

    if blob.is_empty() && !has_id {
        done!(b"Notary: neither a Blob nor an id, nothing to do");
    }
    if !blob.is_empty() && has_id {
        nope!(b"Notary: send either a Blob or an id, not both.");
    }

    if has_id {
        // Endorsement: the proposal lives in state under the id, with the
        // last nibble set to F.
        nibble(&mut id, 0x0F);
        tx_len = match state::get(&id, &mut tx_blob[..]) {
            Ok(n) => n.min(WORK_SIZE),
            Err(_) => nope!(b"Notary: the id does not match a proposed transaction."),
        };

        // The proposal may have expired in the meantime.
        let now = ledger::seq().unwrap_or(u32::MAX);
        if !matches!(last_ledger_sequence(&tx_blob[..tx_len]), Some(lls) if lls >= now) {
            purge(&mut id);
            done!(b"Notary: proposal expired (LastLedgerSequence passed) and was erased");
        }
    }

    // ---- Is the sender a signer? ------------------------------------------
    // Describe the signer list of the hook account with a keylet, then put
    // that ledger object in a slot.
    let keylet = match util::keylet(&util::KeyletSpec::Signers(&hook_accid)) {
        Ok(k) => k,
        Err(_) => nope!(b"Notary: could not generate the signer list keylet."),
    };
    let slot_no = match slot::set(&keylet, 0) {
        Ok(s) => s,
        Err(_) => nope!(b"Notary: the hook account has no signer list."),
    };

    // Quorum: the total weight needed to emit.
    let quorum_slot = match slot::subfield(slot_no, sf::SignerQuorum, 0) {
        Ok(s) => s,
        Err(_) => nope!(b"Notary: could not find SignerQuorum."),
    };
    let mut num = [0u8; 4];
    if !matches!(slot::get(quorum_slot, &mut num), Ok(4)) {
        nope!(b"Notary: could not read SignerQuorum.");
    }
    let signer_quorum = u32::from_be_bytes(num);

    // Signer entries: reuse the slot, the parent object is no longer needed.
    if slot::subfield(slot_no, sf::SignerEntries, slot_no).is_err() {
        nope!(b"Notary: could not find SignerEntries.");
    }
    let signer_count = match slot::count(slot_no) {
        Ok(n) => n,
        Err(_) => nope!(b"Notary: could not count SignerEntries."),
    };
    if signer_count > MAX_SIGNERS {
        nope!(b"Notary: more signers than this hook supports (8).");
    }

    // Walk the entries; `found` becomes the 1-based index of the sender,
    // `signer_weight` its weight.
    let mut subslot = 0u32;
    let mut found = 0u8;
    let mut signer_weight = [0u8; 2];
    let mut i = 0u32;
    while {
        guard!(MAX_SIGNERS);
        i < signer_count
    } {
        subslot = match slot::subarray(slot_no, i, subslot) {
            Ok(s) => s,
            Err(_) => nope!(b"Notary: could not read a signer entry."),
        };

        let mut signer_account: AccountId = [0; 20];
        match slot::subfield(subslot, sf::Account, 0) {
            Ok(s) if matches!(slot::get(s, &mut signer_account), Ok(20)) => {}
            _ => nope!(b"Notary: could not read a signer account."),
        }

        let mut weight = [0u8; 2];
        match slot::subfield(subslot, sf::SignerWeight, 0) {
            Ok(s) if matches!(slot::get(s, &mut weight), Ok(2)) => {}
            _ => nope!(b"Notary: could not read a signer weight."),
        }

        if eq20(&signer_account, &sender) {
            found = i as u8 + 1;
            signer_weight = weight;
            break;
        }
        i += 1;
    }
    if found == 0 {
        nope!(b"Notary: your account is not on the signer list.");
    }

    // ---- Mode 1: record the proposal --------------------------------------
    if !blob.is_empty() {
        // A transaction must at least have a TransactionType.
        if sto::subfield(blob, sf::TransactionType).is_err() {
            nope!(b"Notary: the Blob is not a serialized transaction.");
        }

        // LastLedgerSequence must leave the other signers time to endorse.
        let earliest = ledger::seq()
            .unwrap_or(u32::MAX)
            .saturating_add(MINIMUM_FUTURE_LEDGER);
        if !matches!(last_ledger_sequence(blob), Some(lls) if lls >= earliest) {
            nope!(b"Notary: LastLedgerSequence must be at least 60 ledgers ahead.");
        }

        // The id of the proposal is the hash of the blob; the state key adds
        // F as last nibble.
        id = match util::sha512h(blob) {
            Ok(h) => h,
            Err(_) => nope!(b"Notary: could not hash the Blob."),
        };
        nibble(&mut id, 0x0F);

        if state::set(&id, blob).is_err() {
            nope!(b"Notary: could not store the proposal in hook state.");
        }
    }
    // Mode 1 now continues as an endorsement of its own proposal.

    // ---- Record this signer's weight --------------------------------------
    nibble(&mut id, found);
    if !matches!(state::set(&id, &signer_weight), Ok(2)) {
        nope!(b"Notary: could not record the signature in hook state.");
    }

    // ---- Quorum? ------------------------------------------------------------
    let mut total = 0u32;
    let mut n = 1u8;
    while {
        guard!(MAX_SIGNERS);
        n as u32 <= MAX_SIGNERS
    } {
        nibble(&mut id, n);
        let mut weight = [0u8; 2];
        if matches!(state::get(&id, &mut weight), Ok(2)) {
            total += u16::from_be_bytes(weight) as u32;
        }
        n += 1;
    }
    nibble(&mut id, 0x0F);

    if total < signer_quorum {
        // Return the id as uppercase hex in the hook result so it can be
        // copied from the log.
        #[allow(static_mut_refs)]
        let msg = unsafe { &mut *core::ptr::addr_of_mut!(MSG) };
        let mut k = 0usize;
        while {
            guard!(32);
            k < 32
        } {
            let hi = id[k] >> 4;
            let lo = id[k] & 0x0F;
            msg[49 + 2 * k] = hi + if hi > 9 { b'A' - 10 } else { b'0' };
            msg[50 + 2 * k] = lo + if lo > 9 { b'A' - 10 } else { b'0' };
            k += 1;
        }
        accept(&msg[..], 0);
    }

    // ---- Quorum reached: prepare the transaction and emit it ---------------
    // Both modes load the proposal from state, so there is one code path from
    // here on.
    tx_len = match state::get(&id, &mut tx_blob[..]) {
        Ok(n) => n.min(WORK_SIZE),
        Err(_) => nope!(b"Notary: the proposal is missing from hook state."),
    };

    let lls_old = match last_ledger_sequence(&tx_blob[..tx_len]) {
        Some(lls) => lls,
        None => nope!(b"Notary: the proposal has no LastLedgerSequence."),
    };
    let now = ledger::seq().unwrap_or(u32::MAX);
    if lls_old < now {
        nope!(b"Notary: the proposal expired before it could be emitted.");
    }

    // Delete everything from state first; a later rollback restores it.
    purge(&mut id);

    let mut draft = Draft {
        cur: tx_blob,
        oth: buffer!(WORK_SIZE),
        len: tx_len,
    };

    // 1. Remove sfSigners and sfTxnSignature if present.
    draft.erase(sf::Signers);
    draft.erase(sf::TxnSignature);

    // 2. A hook-emitted transaction has Sequence 0 and a signing key of 33
    //    zero bytes.
    let field = buffer!(35);
    field[0] = 0x24; // sfSequence header, then 4 zero bytes
    draft.emplace(
        &field[..5],
        sf::Sequence,
        b"Notary: could not set sfSequence.",
        20,
    );
    field[0] = 0x73; // sfSigningPubKey header, then length 33 and 33 zero bytes
    field[1] = 0x21;
    draft.emplace(
        &field[..],
        sf::SigningPubKey,
        b"Notary: could not set sfSigningPubKey.",
        22,
    );

    // 3. The emission window: FirstLedgerSequence is the next ledger,
    //    LastLedgerSequence at most 4 later.
    let fls = now + 1;
    let [a, b, c, d] = fls.to_be_bytes();
    draft.emplace(
        &[0x20, 0x1A, a, b, c, d],
        sf::FirstLedgerSequence,
        b"Notary: could not set sfFirstLedgerSequence.",
        23,
    );

    let lls_new = fls + 4;
    if lls_old > lls_new {
        let [a, b, c, d] = lls_new.to_be_bytes();
        draft.emplace(
            &[0x20, 0x1B, a, b, c, d],
            sf::LastLedgerSequence,
            b"Notary: could not set sfLastLedgerSequence.",
            24,
        );
    }

    // 4. Emit details prove the transaction was emitted by this hook.
    let emitdet = buffer!(etxn::DETAILS_SIZE);
    let details_len = match etxn::details(&mut emitdet[..]) {
        Ok(n) => n.min(etxn::DETAILS_SIZE),
        Err(_) => nope!(b"Notary: could not generate EmitDetails."),
    };
    draft.emplace(
        &emitdet[..details_len],
        sf::EmitDetails,
        b"Notary: could not set sfEmitDetails.",
        25,
    );

    // 5. The fee of an emitted transaction is computed by the hook API from
    //    the final transaction. sfFee is 0x68 followed by the native amount.
    let fee = match etxn::fee_base(draft.bytes()) {
        Ok(f) => f,
        Err(_) => nope!(b"Notary: could not compute the emit fee."),
    };
    let [f0, f1, f2, f3, f4, f5, f6, f7] = txn::drops_to_amount(fee);
    draft.emplace(
        &[0x68, f0, f1, f2, f3, f4, f5, f6, f7],
        sf::Fee,
        b"Notary: could not set sfFee.",
        26,
    );

    if etxn::emit(draft.bytes()).is_err() {
        nope!(
            b"Notary: quorum reached but emission failed, the proposed transaction is malformed."
        );
    }

    done!(b"Notary: emitted multisigned txn")
}
