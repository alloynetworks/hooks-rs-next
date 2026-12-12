//! Building transactions to emit, and small byte helpers.

use crate::codes::sf;
use crate::{etxn, hook, ledger, AccountId, Error, Result, Xfl};

/// `tfCanonical`.
pub const TF_CANONICAL: u32 = 0x8000_0000;

/// Buffer size that always fits [`xrp_payment`].
pub const XRP_PAYMENT_SIZE: usize = 270;

/// Buffer size that always fits [`issued_payment`].
pub const ISSUED_PAYMENT_SIZE: usize = 310;

/// Reads the drops from an 8-byte native amount. `None` if the amount is an
/// IOU.
#[inline(always)]
pub fn amount_to_drops(amount: &[u8; 8]) -> Option<u64> {
    if amount[0] & 0x80 != 0 {
        None
    } else {
        Some(u64::from_be_bytes(*amount) & 0x3FFF_FFFF_FFFF_FFFF)
    }
}

/// Encodes drops as an 8-byte native amount.
#[inline(always)]
pub fn drops_to_amount(drops: u64) -> [u8; 8] {
    ((drops & 0x3FFF_FFFF_FFFF_FFFF) | 0x4000_0000_0000_0000).to_be_bytes()
}

/// Writes fields one after another. The caller checks once that the buffer
/// is large enough, so the writes themselves cannot fail: a hook is one
/// function, and every fallible step adds a level of nesting, which the
/// ledger limits.
struct Writer {
    start: *mut u8,
    at: usize,
}

impl Writer {
    #[inline(always)]
    fn put<const N: usize>(&mut self, bytes: [u8; N]) {
        // In bounds: `payment` checked the buffer against the largest layout.
        unsafe { (self.start.add(self.at) as *mut [u8; N]).write_unaligned(bytes) };
        self.at += N;
    }

    /// Writes 33 zero bytes. Volatile stores keep the compiler from merging
    /// them into a `memset` call.
    #[inline(always)]
    fn zeros33(&mut self) {
        unsafe {
            let dst = self.start.add(self.at);
            core::ptr::write_volatile(dst as *mut [u8; 8], [0; 8]);
            core::ptr::write_volatile(dst.add(8) as *mut [u8; 8], [0; 8]);
            core::ptr::write_volatile(dst.add(16) as *mut [u8; 8], [0; 8]);
            core::ptr::write_volatile(dst.add(24) as *mut [u8; 8], [0; 8]);
            core::ptr::write_volatile(dst.add(32), 0);
        }
        self.at += 33;
    }

    #[inline(always)]
    fn u32_field(&mut self, header: u8, value: u32) {
        self.put([header]);
        self.put(value.to_be_bytes());
    }
}

enum Amount<'a> {
    Drops(u64),
    Issued {
        value: Xfl,
        currency: &'a [u8; 20],
        issuer: &'a AccountId,
    },
}

#[inline(always)]
fn payment(
    out: &mut [u8],
    destination: &AccountId,
    amount: Amount,
    destination_tag: Option<u32>,
    source_tag: Option<u32>,
) -> Result<usize> {
    // The largest layout: both tags, and the callback form of EmitDetails.
    let needed = match amount {
        Amount::Drops(_) => XRP_PAYMENT_SIZE,
        Amount::Issued { .. } => ISSUED_PAYMENT_SIZE,
    };
    if out.len() < needed {
        return Err(Error::TOO_SMALL);
    }
    let seq = ledger::seq()?;
    let account = hook::account()?;
    let mut w = Writer {
        start: out.as_mut_ptr(),
        at: 0,
    };

    // TransactionType = Payment
    w.put([0x12, 0x00, 0x00]);
    // Flags
    w.u32_field(0x22, TF_CANONICAL);
    if let Some(tag) = source_tag {
        w.u32_field(0x23, tag);
    }
    // Sequence = 0
    w.u32_field(0x24, 0);
    if let Some(tag) = destination_tag {
        w.u32_field(0x2E, tag);
    }
    // FirstLedgerSequence, LastLedgerSequence
    w.put([0x20, 0x1A]);
    w.put((seq + 1).to_be_bytes());
    w.put([0x20, 0x1B]);
    w.put((seq + 5).to_be_bytes());
    // Amount
    match amount {
        Amount::Drops(drops) => {
            w.put([0x61]);
            w.put(drops_to_amount(drops));
        }
        Amount::Issued {
            value,
            currency,
            issuer,
        } => {
            // The host writes the field header, value, currency and issuer.
            let dst = unsafe { core::slice::from_raw_parts_mut(w.start.add(w.at), 49) };
            value.to_sto(dst, Some(currency), Some(issuer), sf::Amount)?;
            w.at += 49;
        }
    }
    // Fee, filled in below
    w.put([0x68]);
    let fee_at = w.at;
    w.put(drops_to_amount(0));
    // SigningPubKey: 33 zero bytes
    w.put([0x73, 0x21]);
    w.zeros33();
    // Account, Destination
    w.put([0x81, 0x14]);
    w.put(account);
    w.put([0x83, 0x14]);
    w.put(*destination);
    // EmitDetails, written by the host
    let at = w.at;
    let tail = unsafe { core::slice::from_raw_parts_mut(w.start.add(at), etxn::DETAILS_SIZE) };
    let total = at + etxn::details(tail)?;

    let fee = etxn::fee_base(unsafe { core::slice::from_raw_parts(w.start, total) })?;
    w.at = fee_at;
    w.put(drops_to_amount(fee));
    Ok(total)
}

/// Serializes a native-currency Payment from the hook account to
/// `destination`, ready to pass to [`etxn::emit`]. Returns the bytes written.
///
/// Call [`etxn::reserve`] first. The fee is computed with
/// [`etxn::fee_base`]. `out` should be [`XRP_PAYMENT_SIZE`] bytes.
#[inline(always)]
pub fn xrp_payment(
    out: &mut [u8],
    destination: &AccountId,
    drops: u64,
    destination_tag: Option<u32>,
    source_tag: Option<u32>,
) -> Result<usize> {
    payment(
        out,
        destination,
        Amount::Drops(drops),
        destination_tag,
        source_tag,
    )
}

/// Serializes a Payment of an issued currency from the hook account to
/// `destination`, ready to pass to [`etxn::emit`]. Returns the bytes written.
///
/// `currency` is the 20-byte currency code and `issuer` the issuing account
/// (the hook account itself when the hook issues the currency). Call
/// [`etxn::reserve`] first. `out` should be [`ISSUED_PAYMENT_SIZE`] bytes.
#[inline(always)]
pub fn issued_payment(
    out: &mut [u8],
    destination: &AccountId,
    value: Xfl,
    currency: &[u8; 20],
    issuer: &AccountId,
    destination_tag: Option<u32>,
    source_tag: Option<u32>,
) -> Result<usize> {
    payment(
        out,
        destination,
        Amount::Issued {
            value,
            currency,
            issuer,
        },
        destination_tag,
        source_tag,
    )
}

/// Buffer size that fits [`claim_reward`] exactly.
pub const CLAIM_REWARD_SIZE: usize = 251;

/// `rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh`, the account rewards are claimed
/// from.
pub const GENESIS_ACCOUNT: AccountId = [
    0xB5, 0xF7, 0x62, 0x79, 0x8A, 0x53, 0xD5, 0x43, 0xA0, 0x14, 0xCA, 0xF8, 0xB2, 0x97, 0xCF, 0xF8,
    0xF2, 0xF9, 0x37, 0xE8,
];

/// Serializes a ClaimReward for the hook account, ready to pass to
/// [`etxn::emit`]: it opts the account in to rewards, or claims what has
/// accrued. Returns the bytes written.
///
/// Call [`etxn::reserve`] first. `out` should be [`CLAIM_REWARD_SIZE`]
/// bytes.
#[inline(always)]
pub fn claim_reward(out: &mut [u8]) -> Result<usize> {
    if out.len() < CLAIM_REWARD_SIZE {
        return Err(Error::TOO_SMALL);
    }
    let seq = ledger::seq()?;
    let account = hook::account()?;
    let mut w = Writer {
        start: out.as_mut_ptr(),
        at: 0,
    };

    // TransactionType = ClaimReward
    w.put([0x12, 0x00, 0x62]);
    // Flags, Sequence = 0
    w.u32_field(0x22, 0);
    w.u32_field(0x24, 0);
    // FirstLedgerSequence, LastLedgerSequence
    w.put([0x20, 0x1A]);
    w.put((seq + 1).to_be_bytes());
    w.put([0x20, 0x1B]);
    w.put((seq + 5).to_be_bytes());
    // Fee, filled in below
    w.put([0x68]);
    let fee_at = w.at;
    w.put(drops_to_amount(0));
    // SigningPubKey: 33 zero bytes
    w.put([0x73, 0x21]);
    w.zeros33();
    // Account, Issuer
    w.put([0x81, 0x14]);
    w.put(account);
    w.put([0x84, 0x14]);
    w.put(GENESIS_ACCOUNT);
    // EmitDetails, written by the host
    let at = w.at;
    let tail = unsafe { core::slice::from_raw_parts_mut(w.start.add(at), etxn::DETAILS_SIZE) };
    let total = at + etxn::details(tail)?;

    let fee = etxn::fee_base(unsafe { core::slice::from_raw_parts(w.start, total) })?;
    w.at = fee_at;
    w.put(drops_to_amount(fee));
    Ok(total)
}
