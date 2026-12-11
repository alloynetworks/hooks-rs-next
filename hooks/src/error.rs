//! Host error codes (`error.h`).

/// A negative return code from a host function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error(pub i64);

/// Result of a hook API call.
pub type Result<T> = core::result::Result<T, Error>;

macro_rules! codes {
    ($($name:ident = $code:literal),* $(,)?) => {
        impl Error {
            $(pub const $name: Error = Error($code);)*
        }
    };
}

codes! {
    OUT_OF_BOUNDS = -1,
    INTERNAL_ERROR = -2,
    TOO_BIG = -3,
    TOO_SMALL = -4,
    DOESNT_EXIST = -5,
    NO_FREE_SLOTS = -6,
    INVALID_ARGUMENT = -7,
    ALREADY_SET = -8,
    PREREQUISITE_NOT_MET = -9,
    FEE_TOO_LARGE = -10,
    EMISSION_FAILURE = -11,
    TOO_MANY_NONCES = -12,
    TOO_MANY_EMITTED_TXN = -13,
    NOT_IMPLEMENTED = -14,
    INVALID_ACCOUNT = -15,
    GUARD_VIOLATION = -16,
    INVALID_FIELD = -17,
    PARSE_ERROR = -18,
    RC_ROLLBACK = -19,
    RC_ACCEPT = -20,
    NO_SUCH_KEYLET = -21,
    NOT_AN_ARRAY = -22,
    NOT_AN_OBJECT = -23,
    INVALID_FLOAT = -10024,
    DIVISION_BY_ZERO = -25,
    MANTISSA_OVERSIZED = -26,
    MANTISSA_UNDERSIZED = -27,
    EXPONENT_OVERSIZED = -28,
    EXPONENT_UNDERSIZED = -29,
    XFL_OVERFLOW = -30,
    NOT_IOU_AMOUNT = -31,
    NOT_AN_AMOUNT = -32,
    CANT_RETURN_NEGATIVE = -33,
    NOT_AUTHORIZED = -34,
    PREVIOUS_FAILURE_PREVENTS_RETRY = -35,
    TOO_MANY_PARAMS = -36,
    INVALID_TXN = -37,
    RESERVE_INSUFFICIENT = -38,
    COMPLEX_NOT_SUPPORTED = -39,
    DOES_NOT_MATCH = -40,
    INVALID_KEY = -41,
    NOT_A_STRING = -42,
    MEM_OVERLAP = -43,
    TOO_MANY_STATE_MODIFICATIONS = -44,
    TOO_MANY_NAMESPACES = -45,
    TOO_LITTLE_ENTROPY = -46,
}

impl Error {
    /// The raw code returned by the host.
    #[inline(always)]
    pub const fn code(self) -> i64 {
        self.0
    }
}

/// Turns a raw return code into a `Result`.
#[inline(always)]
pub(crate) fn check(rc: i64) -> Result<i64> {
    if rc < 0 {
        Err(Error(rc))
    } else {
        Ok(rc)
    }
}

/// Unwraps a result or rolls the transaction back.
pub trait OrRollback<T> {
    /// Returns the value, or calls `rollback(msg, code)` with the host error
    /// code.
    fn or_rollback(self, msg: &[u8]) -> T;
}

impl<T> OrRollback<T> for Result<T> {
    #[inline(always)]
    fn or_rollback(self, msg: &[u8]) -> T {
        match self {
            Ok(v) => v,
            Err(e) => crate::control::rollback(msg, e.0),
        }
    }
}
