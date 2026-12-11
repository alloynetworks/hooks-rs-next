//! Utilities: addresses, signatures, hashing and keylets.

use crate::codes::keylet as kt;
use crate::error::check;
use crate::{len, rp, sys, wp, AccountId, Hash, Keylet, Result};

/// Encodes an account ID as an r-address. Returns the number of bytes
/// written; give `out` at least 35 bytes.
#[inline(always)]
pub fn raddr(account: &AccountId, out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::util_raddr(wp(out), len(out), rp(account), 20) }).map(|n| n as usize)
}

/// Decodes an r-address into an account ID.
#[inline(always)]
pub fn accid(raddr: &[u8]) -> Result<AccountId> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::util_accid(p, n, rp(raddr), len(raddr)) },
    )
}

/// Verifies a signature over `data` with a 33-byte public key (secp256k1 or
/// ed25519).
#[inline(always)]
pub fn verify(data: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool> {
    check(unsafe {
        sys::util_verify(
            rp(data),
            len(data),
            rp(signature),
            len(signature),
            rp(public_key),
            len(public_key),
        )
    })
    .map(|v| v == 1)
}

/// SHA-512Half: the first 32 bytes of the SHA-512 digest of `data`.
#[inline(always)]
pub fn sha512h(data: &[u8]) -> Result<Hash> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::util_sha512h(p, n, rp(data), len(data)) },
    )
}

/// Either a 32-bit sequence number or a 32-byte key; several keylets accept
/// both.
#[derive(Clone, Copy)]
pub enum SeqOrKey<'a> {
    Seq(u32),
    Key(&'a Hash),
}

impl SeqOrKey<'_> {
    #[inline(always)]
    fn args(&self) -> (u32, u32) {
        match self {
            SeqOrKey::Seq(s) => (*s, 0),
            SeqOrKey::Key(k) => (rp(*k), 32),
        }
    }
}

/// A typed description of a keylet to compute.
///
/// Types the host supports but this enum does not model (for example
/// `CRON` and `MANIFEST`) can be computed with [`keylet_raw`].
#[derive(Clone, Copy)]
pub enum KeyletSpec<'a> {
    Hook(&'a AccountId),
    HookState {
        account: &'a AccountId,
        key: &'a Hash,
        namespace: &'a Hash,
    },
    HookStateDir {
        account: &'a AccountId,
        namespace: &'a Hash,
    },
    HookDefinition(&'a Hash),
    Account(&'a AccountId),
    Amendments,
    Fees,
    NegativeUnl,
    EmittedDir,
    /// The skip list; `Some(seq)` selects the list covering that ledger.
    Skip(Option<u32>),
    Line {
        high: &'a AccountId,
        low: &'a AccountId,
        currency: &'a [u8; 20],
    },
    Quality {
        keylet: &'a Keylet,
        quality: u64,
    },
    DepositPreauth {
        owner: &'a AccountId,
        authorized: &'a AccountId,
    },
    Unchecked(&'a Hash),
    Child(&'a Hash),
    Emitted(&'a Hash),
    OwnerDir(&'a AccountId),
    Signers(&'a AccountId),
    Page {
        key: &'a Hash,
        index: u64,
    },
    Offer(&'a AccountId, SeqOrKey<'a>),
    Check(&'a AccountId, SeqOrKey<'a>),
    Escrow(&'a AccountId, SeqOrKey<'a>),
    NftOffer(&'a AccountId, SeqOrKey<'a>),
    /// Defined in the headers, but the Xahau testnet (build 2026.10.16)
    /// answers `INVALID_ARGUMENT` for it.
    Ticket(&'a AccountId, SeqOrKey<'a>),
    Paychan {
        source: &'a AccountId,
        destination: &'a AccountId,
        id: SeqOrKey<'a>,
    },
}

/// Computes a serialized keylet.
#[inline(always)]
pub fn keylet(spec: &KeyletSpec) -> Result<Keylet> {
    use KeyletSpec::*;
    let (ty, a, b, c, d, e, f) = match *spec {
        Hook(acc) => (kt::HOOK, rp(acc), 20, 0, 0, 0, 0),
        HookState {
            account,
            key,
            namespace,
        } => (
            kt::HOOK_STATE,
            rp(account),
            20,
            rp(key),
            32,
            rp(namespace),
            32,
        ),
        HookStateDir { account, namespace } => {
            (kt::HOOK_STATE_DIR, rp(account), 20, rp(namespace), 32, 0, 0)
        }
        HookDefinition(h) => (kt::HOOK_DEFINITION, rp(h), 32, 0, 0, 0, 0),
        Account(acc) => (kt::ACCOUNT, rp(acc), 20, 0, 0, 0, 0),
        Amendments => (kt::AMENDMENTS, 0, 0, 0, 0, 0, 0),
        Fees => (kt::FEES, 0, 0, 0, 0, 0, 0),
        NegativeUnl => (kt::NEGATIVE_UNL, 0, 0, 0, 0, 0, 0),
        EmittedDir => (kt::EMITTED_DIR, 0, 0, 0, 0, 0, 0),
        Skip(None) => (kt::SKIP, 0, 0, 0, 0, 0, 0),
        Skip(Some(seq)) => (kt::SKIP, seq, 1, 0, 0, 0, 0),
        Line {
            high,
            low,
            currency,
        } => (kt::LINE, rp(high), 20, rp(low), 20, rp(currency), 20),
        Quality { keylet, quality } => (
            kt::QUALITY,
            rp(keylet),
            34,
            (quality >> 32) as u32,
            quality as u32,
            0,
            0,
        ),
        DepositPreauth { owner, authorized } => {
            (kt::DEPOSIT_PREAUTH, rp(owner), 20, rp(authorized), 20, 0, 0)
        }
        Unchecked(k) => (kt::UNCHECKED, rp(k), 32, 0, 0, 0, 0),
        Child(k) => (kt::CHILD, rp(k), 32, 0, 0, 0, 0),
        Emitted(k) => (kt::EMITTED, rp(k), 32, 0, 0, 0, 0),
        OwnerDir(acc) => (kt::OWNER_DIR, rp(acc), 20, 0, 0, 0, 0),
        Signers(acc) => (kt::SIGNERS, rp(acc), 20, 0, 0, 0, 0),
        Page { key, index } => (
            kt::PAGE,
            rp(key),
            32,
            (index >> 32) as u32,
            index as u32,
            0,
            0,
        ),
        Offer(acc, id) => {
            let (c, d) = id.args();
            (kt::OFFER, rp(acc), 20, c, d, 0, 0)
        }
        Check(acc, id) => {
            let (c, d) = id.args();
            (kt::CHECK, rp(acc), 20, c, d, 0, 0)
        }
        Escrow(acc, id) => {
            let (c, d) = id.args();
            (kt::ESCROW, rp(acc), 20, c, d, 0, 0)
        }
        NftOffer(acc, id) => {
            let (c, d) = id.args();
            (kt::NFT_OFFER, rp(acc), 20, c, d, 0, 0)
        }
        Ticket(acc, id) => {
            let (c, d) = id.args();
            (kt::TICKET, rp(acc), 20, c, d, 0, 0)
        }
        Paychan {
            source,
            destination,
            id,
        } => {
            let (e, f) = id.args();
            (kt::PAYCHAN, rp(source), 20, rp(destination), 20, e, f)
        }
    };
    keylet_raw(ty, a, b, c, d, e, f)
}

/// Computes a keylet from raw `util_keylet` arguments. See the keylet table
/// in the API reference for the meaning of `a`..`f` per type.
#[inline(always)]
pub fn keylet_raw(
    keylet_type: u32,
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    e: u32,
    f: u32,
) -> Result<Keylet> {
    crate::out(
        #[inline(always)]
        |p, n| unsafe { sys::util_keylet(p, n, keylet_type, a, b, c, d, e, f) },
    )
}

/// Fills `out` with random bytes. Returns the number of bytes written.
#[cfg(feature = "unstable")]
#[inline(always)]
pub fn random(out: &mut [u8]) -> Result<usize> {
    check(unsafe { sys::util_random(wp(out), len(out)) }).map(|n| n as usize)
}
