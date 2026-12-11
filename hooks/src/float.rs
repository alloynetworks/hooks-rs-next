//! XFL: the ledger's decimal floating point format, packed into an `i64`.

use crate::error::check;
use crate::{len, rp, sys, wp, AccountId, Result};

/// `mode` flags for [`Xfl::compare`]; combine with `|`.
pub const COMPARE_EQUAL: u32 = 1;
pub const COMPARE_LESS: u32 = 2;
pub const COMPARE_GREATER: u32 = 4;

/// `field_code` for [`Xfl::to_sto`]: write an IOU amount with no field
/// header, currency or issuer.
pub const STO_NO_FIELD: u32 = 0xFFFF_FFFF;
/// `field_code` for [`Xfl::to_sto`]: write a native amount with no field
/// header.
pub const STO_NATIVE: u32 = 0;

/// An XFL number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct Xfl(i64);

#[inline(always)]
fn xfl(rc: i64) -> Result<Xfl> {
    check(rc).map(Xfl)
}

impl Xfl {
    /// Canonical zero.
    pub const ZERO: Xfl = Xfl(0);

    /// Wraps a raw XFL value without validating it.
    #[inline(always)]
    pub const fn from_raw(raw: i64) -> Xfl {
        Xfl(raw)
    }

    /// The raw enclosing number.
    #[inline(always)]
    pub const fn raw(self) -> i64 {
        self.0
    }

    /// Builds `mantissa * 10^exponent`.
    #[inline(always)]
    pub fn new(exponent: i32, mantissa: i64) -> Result<Xfl> {
        xfl(unsafe { sys::float_set(exponent, mantissa) })
    }

    /// The number one.
    #[inline(always)]
    pub fn one() -> Xfl {
        Xfl(unsafe { sys::float_one() })
    }

    /// Reads an XFL from a serialized amount (or a bare 8-byte XFL).
    #[inline(always)]
    pub fn from_sto(bytes: &[u8]) -> Result<Xfl> {
        xfl(unsafe { sys::float_sto_set(rp(bytes), len(bytes)) })
    }

    /// `self * other`.
    #[inline(always)]
    pub fn multiply(self, other: Xfl) -> Result<Xfl> {
        xfl(unsafe { sys::float_multiply(self.0, other.0) })
    }

    /// `self * numerator / denominator` without intermediate precision loss.
    #[inline(always)]
    pub fn mulratio(self, round_up: bool, numerator: u32, denominator: u32) -> Result<Xfl> {
        xfl(unsafe { sys::float_mulratio(self.0, round_up as u32, numerator, denominator) })
    }

    /// `-self`.
    #[inline(always)]
    pub fn negate(self) -> Result<Xfl> {
        xfl(unsafe { sys::float_negate(self.0) })
    }

    /// Compares using a combination of the `COMPARE_*` flags.
    #[inline(always)]
    pub fn compare(self, other: Xfl, mode: u32) -> Result<bool> {
        check(unsafe { sys::float_compare(self.0, other.0, mode) }).map(|v| v == 1)
    }

    /// `self + other`.
    #[inline(always)]
    pub fn sum(self, other: Xfl) -> Result<Xfl> {
        xfl(unsafe { sys::float_sum(self.0, other.0) })
    }

    /// `1 / self`.
    #[inline(always)]
    pub fn invert(self) -> Result<Xfl> {
        xfl(unsafe { sys::float_invert(self.0) })
    }

    /// `self / other`.
    #[inline(always)]
    pub fn divide(self, other: Xfl) -> Result<Xfl> {
        xfl(unsafe { sys::float_divide(self.0, other.0) })
    }

    /// Base-10 logarithm.
    #[inline(always)]
    pub fn log(self) -> Result<Xfl> {
        xfl(unsafe { sys::float_log(self.0) })
    }

    /// The `n`th root.
    #[inline(always)]
    pub fn root(self, n: u32) -> Result<Xfl> {
        xfl(unsafe { sys::float_root(self.0, n) })
    }

    /// The mantissa, as reported by the host.
    #[inline(always)]
    pub fn mantissa(self) -> Result<u64> {
        check(unsafe { sys::float_mantissa(self.0) }).map(|v| v as u64)
    }

    /// `true` if the number is negative, as reported by the host.
    #[inline(always)]
    pub fn is_negative(self) -> Result<bool> {
        check(unsafe { sys::float_sign(self.0) }).map(|v| v == 1)
    }

    /// The exponent, decoded locally from bits 54..62 (biased by 97).
    #[inline(always)]
    pub const fn exponent(self) -> i32 {
        if self.0 == 0 {
            0
        } else {
            ((self.0 >> 54) & 0xFF) as i32 - 97
        }
    }

    /// Converts to an integer with `decimal_places` implied decimals.
    /// Negative numbers fail with `CANT_RETURN_NEGATIVE` unless `absolute`.
    #[inline(always)]
    pub fn to_int(self, decimal_places: u32, absolute: bool) -> Result<u64> {
        check(unsafe { sys::float_int(self.0, decimal_places, absolute as u32) }).map(|v| v as u64)
    }

    /// Serializes as an amount into `out` and returns the bytes written.
    ///
    /// `field_code` is the `sf` code to prefix (for example `sf::Amount`),
    /// or [`STO_NO_FIELD`] / [`STO_NATIVE`], in which case `currency` and
    /// `issuer` must be `None`. `currency` is 20 or 3 bytes.
    #[inline(always)]
    pub fn to_sto(
        self,
        out: &mut [u8],
        currency: Option<&[u8]>,
        issuer: Option<&AccountId>,
        field_code: u32,
    ) -> Result<usize> {
        let (cp, cl) = match currency {
            Some(c) => (rp(c), len(c)),
            None => (0, 0),
        };
        let (ip, il) = match issuer {
            Some(i) => (rp(i), 20),
            None => (0, 0),
        };
        check(unsafe { sys::float_sto(wp(out), len(out), cp, cl, ip, il, self.0, field_code) })
            .map(|n| n as usize)
    }
}

#[cfg(feature = "legacy")]
impl Xfl {
    /// The exponent, as reported by the host. A negative exponent cannot be
    /// told apart from an error code, so prefer [`Xfl::exponent`].
    #[inline(always)]
    pub fn exponent_host(self) -> i64 {
        unsafe { sys::float_exponent(self.0) }
    }

    /// Replaces the exponent.
    #[inline(always)]
    pub fn with_exponent(self, exponent: i32) -> Result<Xfl> {
        xfl(unsafe { sys::float_exponent_set(self.0, exponent) })
    }

    /// Replaces the mantissa.
    #[inline(always)]
    pub fn with_mantissa(self, mantissa: i64) -> Result<Xfl> {
        xfl(unsafe { sys::float_mantissa_set(self.0, mantissa) })
    }

    /// Replaces the sign.
    #[inline(always)]
    pub fn with_sign(self, negative: bool) -> Result<Xfl> {
        xfl(unsafe { sys::float_sign_set(self.0, negative as u32) })
    }
}
