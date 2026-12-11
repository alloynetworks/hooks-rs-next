//! Peggy: an oracle based stable coin.
//!
//! Rust port of the Peggy template of the Xahau Hooks Builder
//! (templates/peggy/peggy.c in github.com/tequdev/hooks-ide-templates).
//! Original author: Richard Holland, 1 Mar 2021. The C original fills in two
//! byte templates; this port builds the same Payments with
//! `txn::issued_payment` and `txn::xrp_payment`.
//!
//! Send XAH to the hook account and receive PUSD (an over-collateralised USD
//! stable coin issued by the hook account). Send PUSD back to redeem the XAH.
//! The USD/XAH price is the limit of a USD trust line between two oracle
//! accounts.
//!
//! Install on: Payment. Install parameters:
//! - `oracle_lo`: low oracle account (20-byte account ID)
//! - `oracle_hi`: high oracle account (20-byte account ID)
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

// A new vault starts at 150% collateralization.
const NEW_COLLATERALIZATION_NUMERATOR: u32 = 2;
const NEW_COLLATERALIZATION_DENOMINATOR: u32 = 3;

// At 120% collateralization a vault may be taken over.
const LIQ_COLLATERALIZATION_NUMERATOR: u32 = 5;
const LIQ_COLLATERALIZATION_DENOMINATOR: u32 = 6;

const CURRENCY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
];

/// Whether account ID `a` sorts after `b` on the ledger, without a loop.
#[inline(always)]
fn account_gt(a: &AccountId, b: &AccountId) -> bool {
    let hi = |x: &AccountId| u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]);
    let mid =
        |x: &AccountId| u64::from_be_bytes([x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]]);
    let lo = |x: &AccountId| u32::from_be_bytes([x[16], x[17], x[18], x[19]]);
    if hi(a) != hi(b) {
        return hi(a) > hi(b);
    }
    if mid(a) != mid(b) {
        return mid(a) > mid(b);
    }
    lo(a) > lo(b)
}

/// The vault key of an owner: { 20 byte account ID | 4 byte tag | 8 zeros }.
#[inline(always)]
fn owner_key(key: &mut Hash, account: &AccountId, tag: u32) {
    key[..20].copy_from_slice(account);
    key[20..24].copy_from_slice(&tag.to_be_bytes());
}

/// Writes the vault { PUSD owed | XAH held } to state. Returns the failure
/// message, if any.
#[inline(always)]
fn store_vault(key: &Hash, pusd: Xfl, xah: Xfl) -> Option<&'static [u8]> {
    let mut vault = [0u8; 16];
    let (a, b) = vault.split_at_mut(8);
    if !matches!(pusd.to_sto(a, None, None, float::STO_NO_FIELD), Ok(8))
        || !matches!(xah.to_sto(b, None, None, float::STO_NO_FIELD), Ok(8))
    {
        return Some(b"Peggy: Internal error writing vault");
    }
    if !matches!(state::set(key, &vault), Ok(16)) {
        return Some(b"Peggy: Could not set state");
    }
    None
}

/// How the hook ends: accept or roll back, with a message and a code.
///
/// The hook body is one labelled block that every outcome breaks out of, so
/// there is a single exit. Calling `accept` and `rollback` at each of the
/// fifty-odd places instead makes the compiled function nest one level
/// deeper per call, and the ledger refuses hooks nested too deeply.
type Outcome<'a> = (bool, &'a [u8], i64);

#[inline(always)]
fn yes(msg: &[u8], code: i64) -> Outcome<'_> {
    (true, msg, code)
}

#[inline(always)]
fn no(msg: &[u8], code: i64) -> Outcome<'_> {
    (false, msg, code)
}

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);

    let (accepted, msg, code): Outcome = 'run: {
        // Only payments are of interest; anything else passes through.
        if !matches!(otxn::txn_type(), Ok(tt::PAYMENT)) {
            break 'run yes(b"Peggy: not a payment", 0);
        }

        // The account the hook is running on and the account that sent the txn.
        let hook_accid = match hook::account() {
            Ok(v) => v,
            Err(e) => break 'run no(b"Peggy: could not read the hook account", e.code()),
        };
        let mut otxn_accid: AccountId = [0; 20];
        if !matches!(otxn::field(sf::Account, &mut otxn_accid), Ok(20)) {
            break 'run no(b"Peggy: sfAccount field missing!!!", 10);
        }

        // The source tag if any; 0xFFFFFFFF means it wasn't provided.
        let mut tag = [0u8; 4];
        let source_tag = match otxn::field(sf::SourceTag, &mut tag) {
            Ok(4) => u32::from_be_bytes(tag),
            _ => 0xFFFF_FFFF,
        };

        if eq20(&hook_accid, &otxn_accid) {
            break 'run yes(b"Peggy: Outgoing transaction", 20);
        }

        // The invoice id, if present, is used for taking over undercollateralized
        // vaults. Format: { 20 byte account ID | 4 byte tag | 8 bytes of 0 }.
        let mut invoice_id: Hash = [0; 32];
        let has_invoice_id = matches!(otxn::field(sf::InvoiceID, &mut invoice_id), Ok(32));

        // Check that a trust line exists between the sender and the hook for USD.
        let line = util::KeyletSpec::Line {
            high: &hook_accid,
            low: &otxn_accid,
            currency: &CURRENCY,
        };
        let keylet = match util::keylet(&line) {
            Ok(v) => v,
            Err(e) => {
                break 'run no(
                    b"Peggy: Internal error, could not generate keylet",
                    e.code(),
                )
            }
        };
        let user_line_slot = match slot::set(&keylet, 0) {
            Ok(s) => s,
            Err(_) => {
                break 'run no(
                    b"Peggy: You must have a trustline set for USD to this account.",
                    10,
                )
            }
        };
        trace::num(b"user_peggy_trustline_slot", user_line_slot as i64);

        // A trust line is a RippleState object with a high and a low account, so
        // compare the two accounts to find the sender's side of the line.
        // (The two accounts differ: the hook account's own payments passed above.)
        let user_limit_field = if account_gt(&hook_accid, &otxn_accid) {
            sf::LowLimit
        } else {
            sf::HighLimit
        };
        let lim_slot = match slot::subfield(user_line_slot, user_limit_field, 0) {
            Ok(s) => s,
            Err(_) => break 'run no(b"Peggy: Could not find the limit on the user trustline", 20),
        };
        let user_trustline_limit = match slot::float(lim_slot) {
            Ok(f) => f,
            Err(_) => break 'run no(b"Peggy: Could not parse user trustline limit", 1),
        };

        let required_limit = match Xfl::new(10, 1) {
            Ok(v) => v,
            Err(e) => break 'run no(b"Peggy: float error", e.code()),
        };
        if !matches!(
            user_trustline_limit.compare(
                required_limit,
                float::COMPARE_EQUAL | float::COMPARE_GREATER
            ),
            Ok(true)
        ) {
            break 'run no(
                b"Peggy: You must set a trustline for USD to peggy for limit of at least 10B",
                1,
            );
        }

        // The sender has the required trust line. Now fetch the price from the
        // trust line between the two oracle accounts.
        let mut oracle_lo: AccountId = [0; 20];
        if !matches!(hook::param(b"oracle_lo", &mut oracle_lo), Ok(20)) {
            break 'run no(b"Peggy: \"oracle_lo\" parameter missing or not 20 bytes", 4);
        }
        let mut oracle_hi: AccountId = [0; 20];
        if !matches!(hook::param(b"oracle_hi", &mut oracle_hi), Ok(20)) {
            break 'run no(b"Peggy: \"oracle_hi\" parameter missing or not 20 bytes", 6);
        }

        let line = util::KeyletSpec::Line {
            high: &oracle_hi,
            low: &oracle_lo,
            currency: &CURRENCY,
        };
        let keylet = match util::keylet(&line) {
            Ok(v) => v,
            Err(e) => {
                break 'run no(
                    b"Peggy: Internal error, could not generate keylet",
                    e.code(),
                )
            }
        };
        let oracle_slot = match slot::set(&keylet, 0) {
            Ok(s) => s,
            Err(_) => break 'run no(b"Peggy: Could not find oracle trustline", 10),
        };
        trace::num(b"slot_no", oracle_slot as i64);

        let lim_slot = match slot::subfield(oracle_slot, sf::LowLimit, 0) {
            Ok(s) => s,
            Err(_) => break 'run no(b"Peggy: Could not find sfLowLimit on oracle trustline", 20),
        };
        let exchange_rate = match slot::float(lim_slot) {
            Ok(f) => f,
            Err(_) => break 'run no(b"Peggy: Could not get exchange rate float", 20),
        };
        trace::float(b"exchange_rate", exchange_rate);

        // Process the amount sent, which is either XAH or PUSD. Put the
        // originating transaction in a slot to examine it.
        let oslot = match otxn::slot(0) {
            Ok(s) => s,
            Err(_) => break 'run no(b"Peggy: Could not slot originating txn.", 1),
        };
        let amt_slot = match slot::subfield(oslot, sf::Amount, 0) {
            Ok(s) => s,
            Err(_) => break 'run no(b"Peggy: Could not slot otxn.sfAmount", 2),
        };
        let amt = match slot::float(amt_slot) {
            Ok(f) => f,
            Err(_) => break 'run no(b"Peggy: Could not parse amount.", 1),
        };
        let is_xrp = match slot::is_native_amount(amt_slot) {
            Ok(native) => native,
            Err(_) => break 'run no(b"Peggy: Could not determine sent amount type", 3),
        };

        // Takeover mode: someone other than the vault owner passes the vault key
        // as invoice id and sends a payment that brings the vault back into a
        // valid state. The vault is then assigned to that person.
        let is_vault_owner = !has_invoice_id;
        let mut vault_key: Hash = [0; 32];
        if is_vault_owner {
            owner_key(&mut vault_key, &otxn_accid, source_tag);
        } else {
            // The first 24 bytes of the invoice id are the vault key.
            let (head, _) = invoice_id.split_at(24);
            vault_key[..24].copy_from_slice(head);
        }

        // Load the vault if it exists.
        let mut vault = [0u8; 16];
        let mut vault_pusd = Xfl::ZERO;
        let mut vault_xrp = Xfl::ZERO;
        let mut vault_exists = false;
        if matches!(state::get(&vault_key, &mut vault), Ok(16)) {
            let (a, b) = vault.split_at(8);
            vault_pusd = match Xfl::from_sto(a) {
                Ok(v) => v,
                Err(e) => break 'run no(b"Peggy: Could not read the vault", e.code()),
            };
            vault_xrp = match Xfl::from_sto(b) {
                Ok(v) => v,
                Err(e) => break 'run no(b"Peggy: Could not read the vault", e.code()),
            };
            vault_exists = true;
        } else if !is_vault_owner {
            break 'run no(
                b"Peggy: You cannot takeover a vault that does not exist!",
                1,
            );
        }

        let math = b"Peggy: float error";

        // Decide whether the vault is liquidatable. Comparing the raw values
        // orders two non-negative floats, as the C original does.
        let required_vault_xrp = match vault_pusd.divide(exchange_rate).and_then(|v| {
            v.mulratio(
                false,
                LIQ_COLLATERALIZATION_DENOMINATOR,
                LIQ_COLLATERALIZATION_NUMERATOR,
            )
        }) {
            Ok(v) => v,
            Err(e) => break 'run no(math, e.code()),
        };
        let can_liq = required_vault_xrp.raw() < vault_xrp.raw();

        if is_xrp {
            // XAH incoming.

            // The new XAH in the vault: add what was just sent.
            vault_xrp = match amt.sum(vault_xrp) {
                Ok(v) => v,
                Err(e) => break 'run no(math, e.code()),
            };

            // The most PUSD that may be out at this collateralization.
            let max_vault_pusd = match vault_xrp.multiply(exchange_rate).and_then(|v| {
                v.mulratio(
                    false,
                    NEW_COLLATERALIZATION_NUMERATOR,
                    NEW_COLLATERALIZATION_DENOMINATOR,
                )
            }) {
                Ok(v) => v,
                Err(e) => break 'run no(math, e.code()),
            };

            // The amount we can send them.
            let pusd_to_send = match vault_pusd.negate().and_then(|neg| max_vault_pusd.sum(neg)) {
                Ok(v) => v,
                Err(_) => break 'run no(b"Peggy: Error computing pusd to send", 1),
            };

            // A negative amount means the vault is undercollateralized.
            if matches!(
                pusd_to_send.compare(Xfl::ZERO, float::COMPARE_LESS),
                Ok(true)
            ) {
                if !is_vault_owner {
                    break 'run no(b"Peggy: Vault is undercollateralized and your deposit would not redeem it.", 1);
                }
                if let Some(msg) = store_vault(&vault_key, vault_pusd, vault_xrp) {
                    break 'run no(msg, 1);
                }
                break 'run yes(
                    b"Peggy: Vault is undercollateralized, absorbing without sending anything.",
                    0,
                );
            }

            if !is_vault_owner && !can_liq {
                break 'run no(
                    b"Peggy: Vault is not sufficiently undercollateralized to take over yet.",
                    2,
                );
            }

            // Execution to here means we will send out PUSD. Update the vault.
            vault_pusd = match vault_pusd.sum(pusd_to_send) {
                Ok(v) => v,
                Err(e) => break 'run no(math, e.code()),
            };

            // A takeover destroys the vault on the old key and recreates it on
            // the key of the new owner.
            if !is_vault_owner {
                if state::delete(&vault_key).is_err() {
                    break 'run no(b"Peggy: Could not destroy old vault.", 1);
                }
                owner_key(&mut vault_key, &otxn_accid, source_tag);
            }
            if let Some(msg) = store_vault(&vault_key, vault_pusd, vault_xrp) {
                break 'run no(msg, 1);
            }

            // Emit the PUSD Payment.
            match etxn::reserve(1) {
                Ok(v) => v,
                Err(e) => break 'run no(b"Peggy: could not reserve an emit slot", e.code()),
            };
            let out = buffer!(txn::ISSUED_PAYMENT_SIZE);
            let len = match txn::issued_payment(
                out,
                &otxn_accid,
                pusd_to_send,
                &CURRENCY,
                &hook_accid,
                Some(source_tag),
                Some(source_tag),
            ) {
                Ok(n) => n.min(txn::ISSUED_PAYMENT_SIZE),
                Err(_) => break 'run no(b"Peggy: Could not write the PUSD amount", 1),
            };
            trace::trace(b"txn_iou", &out[..len], true);
            if etxn::emit(&out[..len]).is_err() {
                break 'run no(b"Peggy: Emitting txn failed", 1);
            }

            break 'run yes(b"Peggy: Sent you PUSD!", 0);
        } else {
            // PUSD incoming.
            if !vault_exists {
                break 'run no(b"Peggy: Can only send PUSD back to an existing vault.", 1);
            }

            let amount = buffer!(48);
            if !matches!(slot::get(amt_slot, &mut amount[..]), Ok(48)) {
                break 'run no(b"Peggy: Could not dump sfAmount", 1);
            }
            let (_, tail) = amount.split_at(8);
            let (currency, issuer) = match (tail.first_chunk::<20>(), tail.last_chunk::<20>()) {
                (Some(c), Some(i)) => (c, i),
                _ => break 'run no(b"Peggy: Could not dump sfAmount", 1),
            };

            // The issuer must be us and the currency must be PUSD.
            if !eq20(issuer, &hook_accid) {
                break 'run no(b"Peggy: A currency we didn't issue was sent to us.", 1);
            }
            if !eq20(currency, &CURRENCY) {
                break 'run no(b"Peggy: A non USD currency was sent to us.", 1);
            }

            trace::float(b"vault_pusd", vault_pusd);

            // The new PUSD owed: subtract what was just sent back.
            vault_pusd = match amt.negate().and_then(|neg| neg.sum(vault_pusd)) {
                Ok(v) => v,
                Err(e) => break 'run no(math, e.code()),
            };

            // The XAH the vault must keep at this collateralization.
            let max_vault_xrp = match vault_pusd.divide(exchange_rate).and_then(|v| {
                v.mulratio(
                    false,
                    NEW_COLLATERALIZATION_DENOMINATOR,
                    NEW_COLLATERALIZATION_NUMERATOR,
                )
            }) {
                Ok(v) => v,
                Err(e) => break 'run no(math, e.code()),
            };

            // The amount we can send them.
            let xrp_to_send = match max_vault_xrp.negate().and_then(|neg| neg.sum(vault_xrp)) {
                Ok(v) => v,
                Err(_) => break 'run no(b"Peggy: Error computing xrp to send", 1),
            };

            // A negative amount means the vault is undercollateralized.
            if matches!(
                xrp_to_send.compare(Xfl::ZERO, float::COMPARE_LESS),
                Ok(true)
            ) {
                if !is_vault_owner {
                    break 'run no(b"Peggy: Vault is undercollateralized and your deposit would not redeem it.", 1);
                }
                if let Some(msg) = store_vault(&vault_key, vault_pusd, vault_xrp) {
                    break 'run no(msg, 1);
                }
                break 'run yes(
                    b"Peggy: Vault is undercollateralized, absorbing without sending anything.",
                    0,
                );
            }

            if !is_vault_owner && !can_liq {
                break 'run no(
                    b"Peggy: Vault is not sufficiently undercollateralized to take over yet.",
                    2,
                );
            }

            // Execution to here means we will send out XAH. A takeover destroys
            // the vault on the old key and recreates it on the new owner's key.
            if !is_vault_owner {
                if state::delete(&vault_key).is_err() {
                    break 'run no(b"Peggy: Could not destroy old vault.", 1);
                }
                owner_key(&mut vault_key, &otxn_accid, source_tag);
            }

            // The vault keeps exactly the XAH its remaining PUSD requires.
            if let Some(msg) = store_vault(&vault_key, vault_pusd, max_vault_xrp) {
                break 'run no(msg, 1);
            }

            // Emit the XAH Payment; the amount is a whole number of drops.
            let drops = match xrp_to_send.to_int(6, false) {
                Ok(d) => d,
                Err(_) => break 'run no(b"Peggy: Could not convert XAH amount to drops", 1),
            };
            match etxn::reserve(1) {
                Ok(v) => v,
                Err(e) => break 'run no(b"Peggy: could not reserve an emit slot", e.code()),
            };
            let out = buffer!(txn::XRP_PAYMENT_SIZE);
            let len =
                match txn::xrp_payment(out, &otxn_accid, drops, Some(source_tag), Some(source_tag))
                {
                    Ok(n) => n.min(txn::XRP_PAYMENT_SIZE),
                    Err(_) => break 'run no(b"Peggy: Could not build the XAH payment", 1),
                };
            trace::trace(b"txn_xah", &out[..len], true);
            if etxn::emit(&out[..len]).is_err() {
                break 'run no(b"Peggy: Emitting txn failed", 1);
            }

            break 'run yes(b"Peggy: Sent you XAH!", 0);
        }
    };
    if accepted {
        accept(msg, code)
    } else {
        rollback(msg, code)
    }
}
