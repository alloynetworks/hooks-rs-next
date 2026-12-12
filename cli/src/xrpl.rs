//! The small part of the ledger's formats needed to deploy a hook: ed25519
//! accounts, addresses, and the binary encoding of a SetHook transaction.

use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signer, SigningKey};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Transaction types by name (`tts.h`).
pub const TRANSACTION_TYPES: &[(&str, u32)] = &[
    ("PAYMENT", 0),
    ("ESCROW_CREATE", 1),
    ("ESCROW_FINISH", 2),
    ("ACCOUNT_SET", 3),
    ("ESCROW_CANCEL", 4),
    ("REGULAR_KEY_SET", 5),
    ("OFFER_CREATE", 7),
    ("OFFER_CANCEL", 8),
    ("TICKET_CREATE", 10),
    ("SIGNER_LIST_SET", 12),
    ("PAYCHAN_CREATE", 13),
    ("PAYCHAN_FUND", 14),
    ("PAYCHAN_CLAIM", 15),
    ("CHECK_CREATE", 16),
    ("CHECK_CASH", 17),
    ("CHECK_CANCEL", 18),
    ("DEPOSIT_PREAUTH", 19),
    ("TRUST_SET", 20),
    ("ACCOUNT_DELETE", 21),
    ("HOOK_SET", 22),
    ("NFTOKEN_MINT", 25),
    ("NFTOKEN_BURN", 26),
    ("NFTOKEN_CREATE_OFFER", 27),
    ("NFTOKEN_CANCEL_OFFER", 28),
    ("NFTOKEN_ACCEPT_OFFER", 29),
    ("CLAWBACK", 30),
    ("AMM_CLAWBACK", 31),
    ("AMM_CREATE", 35),
    ("AMM_DEPOSIT", 36),
    ("AMM_WITHDRAW", 37),
    ("AMM_VOTE", 38),
    ("AMM_BID", 39),
    ("AMM_DELETE", 40),
    ("URITOKEN_MINT", 45),
    ("URITOKEN_BURN", 46),
    ("URITOKEN_BUY", 47),
    ("URITOKEN_CREATE_SELL_OFFER", 48),
    ("URITOKEN_CANCEL_SELL_OFFER", 49),
    ("XCHAIN_CREATE_CLAIM_ID", 50),
    ("XCHAIN_COMMIT", 51),
    ("XCHAIN_CLAIM", 52),
    ("XCHAIN_ACCOUNT_CREATE_COMMIT", 53),
    ("XCHAIN_ADD_CLAIM_ATTESTATION", 54),
    ("XCHAIN_ADD_ACCOUNT_CREATE_ATTESTATION", 55),
    ("XCHAIN_MODIFY_BRIDGE", 56),
    ("XCHAIN_CREATE_BRIDGE", 57),
    ("DID_SET", 58),
    ("DID_DELETE", 59),
    ("ORACLE_SET", 60),
    ("ORACLE_DELETE", 61),
    ("LEDGER_STATE_FIX", 62),
    ("MPTOKEN_ISSUANCE_CREATE", 63),
    ("MPTOKEN_ISSUANCE_DESTROY", 64),
    ("MPTOKEN_ISSUANCE_SET", 65),
    ("MPTOKEN_AUTHORIZE", 66),
    ("CREDENTIAL_CREATE", 67),
    ("CREDENTIAL_ACCEPT", 68),
    ("CREDENTIAL_DELETE", 69),
    ("NFTOKEN_MODIFY", 70),
    ("PERMISSIONED_DOMAIN_SET", 71),
    ("PERMISSIONED_DOMAIN_DELETE", 72),
    ("ENTROPY", 89),
    ("MANIFEST_SET", 91),
    ("CRON", 92),
    ("CRON_SET", 93),
    ("REMARKS_SET", 94),
    ("REMIT", 95),
    ("GENESIS_MINT", 96),
    ("IMPORT", 97),
    ("CLAIM_REWARD", 98),
    ("INVOKE", 99),
    ("AMENDMENT", 100),
    ("FEE", 101),
    ("UNL_MODIFY", 102),
    ("EMIT_FAILURE", 103),
    ("UNL_REPORT", 104),
];

const TT_HOOK_SET: u32 = 22;

/// Builds the 256-bit HookOn value that fires the hook on exactly the given
/// transaction types (names from `tts.h`, any case, or numbers).
///
/// A set bit means "do not fire", except bit 22 (SetHook), which is
/// inverted.
pub fn hook_on(types: &[String]) -> Result<[u8; 32]> {
    let mut bits = [0xFFu8; 32];
    let mut flip = |tt: u32| bits[31 - (tt / 8) as usize] ^= 1 << (tt % 8);
    flip(TT_HOOK_SET);
    for name in types {
        let wanted = name.trim().to_uppercase().replace('-', "_");
        let tt = match wanted.parse::<u32>() {
            Ok(n) if n < 256 => n,
            Ok(n) => bail!("transaction type {n} is out of range"),
            Err(_) => TRANSACTION_TYPES
                .iter()
                .find(|(n, _)| n.replace('_', "") == wanted.replace('_', ""))
                .map(|(_, tt)| *tt)
                .ok_or_else(|| anyhow!("unknown transaction type `{name}`"))?,
        };
        flip(tt);
    }
    Ok(bits)
}

/// An ed25519 account.
#[derive(Clone)]
pub struct Account {
    key: SigningKey,
}

impl Account {
    pub fn generate() -> Result<Account> {
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).map_err(|e| anyhow!("no randomness: {e}"))?;
        Ok(Account {
            key: SigningKey::from_bytes(&secret),
        })
    }

    pub fn from_secret_hex(hex_secret: &str) -> Result<Account> {
        let bytes: [u8; 32] = hex::decode(hex_secret)?
            .try_into()
            .map_err(|_| anyhow!("secret must be 32 bytes of hex"))?;
        Ok(Account {
            key: SigningKey::from_bytes(&bytes),
        })
    }

    pub fn secret_hex(&self) -> String {
        hex::encode_upper(self.key.to_bytes())
    }

    /// The 33-byte public key: 0xED followed by the ed25519 key.
    pub fn public_key(&self) -> [u8; 33] {
        let mut out = [0xEDu8; 33];
        out[1..].copy_from_slice(&self.key.verifying_key().to_bytes());
        out
    }

    pub fn account_id(&self) -> [u8; 20] {
        Ripemd160::digest(Sha256::digest(self.public_key())).into()
    }

    pub fn address(&self) -> String {
        encode_address(&self.account_id())
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }
}

/// Base58Check with the ledger's alphabet and the account prefix 0x00.
pub fn encode_address(account_id: &[u8; 20]) -> String {
    let mut payload = vec![0u8];
    payload.extend_from_slice(account_id);
    let checksum = Sha256::digest(Sha256::digest(&payload));
    payload.extend_from_slice(&checksum[..4]);
    bs58::encode(payload)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .into_string()
}

fn field_id(out: &mut Vec<u8>, ty: u8, field: u8) {
    match (ty < 16, field < 16) {
        (true, true) => out.push(ty << 4 | field),
        (true, false) => out.extend([ty << 4, field]),
        (false, true) => out.extend([field, ty]),
        (false, false) => out.extend([0, ty, field]),
    }
}

fn vl(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let n = data.len();
    match n {
        0..=192 => out.push(n as u8),
        193..=12480 => {
            let n = n - 193;
            out.extend([193 + (n >> 8) as u8, n as u8]);
        }
        12481..=918744 => {
            let n = n - 12481;
            out.extend([241 + (n >> 16) as u8, (n >> 8) as u8, n as u8]);
        }
        _ => bail!("blob of {n} bytes is too long to serialize"),
    }
    out.extend_from_slice(data);
    Ok(())
}

/// Everything that goes into a SetHook transaction installing one hook.
pub struct SetHook<'a> {
    pub network_id: u32,
    pub sequence: u32,
    pub last_ledger_sequence: u32,
    pub fee_drops: u64,
    pub hook_on: [u8; 32],
    pub namespace: [u8; 32],
    pub wasm: &'a [u8],
    /// Position in the account's hook chain; earlier positions are left alone.
    pub position: usize,
    /// Install-time hook parameters as (name, value).
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
    /// Grants: (hook hash, account) pairs allowed to write this hook's state.
    pub grants: Vec<([u8; 32], [u8; 20])>,
    /// Remove the hook at `position` instead of installing one.
    pub delete: bool,
    /// Install the hook whose code is already on the ledger under this
    /// hash, instead of sending `wasm`.
    pub hash: Option<[u8; 32]>,
    /// Install with `hsfCOLLECT`: the hook may run on transactions that
    /// only touch the account, such as its Cron. The account also needs
    /// its own collect flag (AccountSet flag 11).
    pub collect: bool,
}

const HSF_OVERRIDE: u32 = 1;
const HSF_COLLECT: u32 = 4;

impl SetHook<'_> {
    /// Canonical binary form: fields ordered by type code, then field code.
    fn serialize(
        &self,
        id: &[u8; 20],
        key: Option<&[u8; 33]>,
        signature: Option<&[u8]>,
        for_fee: bool,
    ) -> Result<Vec<u8>> {
        let mut o = Vec::with_capacity(self.wasm.len() + 256);
        field_id(&mut o, 1, 2); // TransactionType
        o.extend((TT_HOOK_SET as u16).to_be_bytes());
        if self.network_id > 1024 {
            field_id(&mut o, 2, 1); // NetworkID
            o.extend(self.network_id.to_be_bytes());
        }
        field_id(&mut o, 2, 4); // Sequence
        o.extend(self.sequence.to_be_bytes());
        field_id(&mut o, 2, 27); // LastLedgerSequence
        o.extend(self.last_ledger_sequence.to_be_bytes());
        field_id(&mut o, 6, 8); // Fee
        let fee = if for_fee { 0 } else { self.fee_drops };
        o.extend((fee | 0x4000_0000_0000_0000).to_be_bytes());
        field_id(&mut o, 7, 3); // SigningPubKey
        match key {
            Some(key) if !for_fee => vl(&mut o, key)?,
            // Empty for a fee quote, and for a wallet that fills it in.
            _ => vl(&mut o, &[])?,
        }
        if let Some(sig) = signature {
            field_id(&mut o, 7, 4); // TxnSignature
            vl(&mut o, sig)?;
        }
        field_id(&mut o, 8, 1); // Account
        vl(&mut o, id)?;

        field_id(&mut o, 15, 11); // Hooks
        for _ in 0..self.position {
            // An empty Hook object leaves that position unchanged.
            field_id(&mut o, 14, 14);
            o.push(0xE1);
        }
        field_id(&mut o, 14, 14); // Hook
        if self.delete {
            // Deleting is an override with empty code and nothing else.
            field_id(&mut o, 2, 2);
            o.extend(HSF_OVERRIDE.to_be_bytes());
            field_id(&mut o, 7, 11);
            vl(&mut o, &[])?;
            o.extend([0xE1, 0xF1]);
            return Ok(o);
        }
        if self.hash.is_none() {
            field_id(&mut o, 1, 20); // HookApiVersion
            o.extend(0u16.to_be_bytes());
        }
        field_id(&mut o, 2, 2); // Flags
        let flags = HSF_OVERRIDE | if self.collect { HSF_COLLECT } else { 0 };
        o.extend(flags.to_be_bytes());
        field_id(&mut o, 5, 20); // HookOn
        o.extend(self.hook_on);
        if let Some(hash) = &self.hash {
            field_id(&mut o, 5, 31); // HookHash
            o.extend(hash);
        }
        field_id(&mut o, 5, 32); // HookNamespace
        o.extend(self.namespace);
        if self.hash.is_none() {
            field_id(&mut o, 7, 11); // CreateCode
            vl(&mut o, self.wasm)?;
        }
        if !self.params.is_empty() {
            field_id(&mut o, 15, 19); // HookParameters
            for (name, value) in &self.params {
                field_id(&mut o, 14, 23); // HookParameter
                field_id(&mut o, 7, 24); // HookParameterName
                vl(&mut o, name)?;
                field_id(&mut o, 7, 25); // HookParameterValue
                vl(&mut o, value)?;
                o.push(0xE1);
            }
            o.push(0xF1);
        }
        if !self.grants.is_empty() {
            field_id(&mut o, 15, 20); // HookGrants
            for (hook_hash, account_id) in &self.grants {
                field_id(&mut o, 14, 24); // HookGrant
                field_id(&mut o, 5, 31); // HookHash
                o.extend(hook_hash);
                field_id(&mut o, 8, 5); // Authorize
                vl(&mut o, account_id)?;
                o.push(0xE1);
            }
            o.push(0xF1);
        }
        o.push(0xE1); // end of Hook
        o.push(0xF1); // end of Hooks
        Ok(o)
    }

    /// The blob to send to the `fee` RPC: zero fee, empty signing key.
    pub fn fee_blob(&self, id: &[u8; 20]) -> Result<String> {
        Ok(hex::encode_upper(self.serialize(id, None, None, true)?))
    }

    /// The transaction without a signature, for someone else to sign, and
    /// where in it the signature goes. With the signer's public key it is
    /// ready to sign as bytes; without, a wallet fills the key in.
    pub fn unsigned(&self, id: &[u8; 20], key: Option<&[u8; 33]>) -> Result<(Vec<u8>, usize)> {
        let plain = self.serialize(id, key, None, false)?;
        let probe = self.serialize(id, key, Some(&[0]), false)?;
        let at = plain
            .iter()
            .zip(&probe)
            .position(|(a, b)| a != b)
            .unwrap_or(plain.len());
        Ok((plain, at))
    }

    /// The signed transaction, hex-encoded for `submit`.
    pub fn signed_blob(&self, account: &Account) -> Result<String> {
        let (id, key) = (account.account_id(), account.public_key());
        let mut message = vec![0x53, 0x54, 0x58, 0x00];
        message.extend(self.serialize(&id, Some(&key), None, false)?);
        let signature = account.sign(&message);
        Ok(hex::encode_upper(self.serialize(
            &id,
            Some(&key),
            Some(&signature),
            false,
        )?))
    }
}

/// What a signer signs: the prefix for a single signature, then the
/// transaction carrying the signer's public key.
pub fn signing_bytes(unsigned: &[u8]) -> Vec<u8> {
    let mut message = vec![0x53, 0x54, 0x58, 0x00];
    message.extend(unsigned);
    message
}

/// Puts a signature made elsewhere into an unsigned transaction, at the
/// place [`SetHook::unsigned`] or [`SimpleTx::unsigned`] gave.
pub fn attach_signature(unsigned: &[u8], at: usize, signature: &[u8]) -> Result<Vec<u8>> {
    if at > unsigned.len() || signature.is_empty() {
        bail!("no signature, or no place for it");
    }
    let mut out = unsigned[..at].to_vec();
    field_id(&mut out, 7, 4); // TxnSignature
    vl(&mut out, signature)?;
    out.extend(&unsigned[at..]);
    Ok(out)
}

/// The account a public key belongs to, unless the account uses a regular
/// key.
pub fn account_of(public_key: &[u8; 33]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(public_key)).into()
}

/// Decodes an r-address, verifying its checksum.
pub fn decode_address(address: &str) -> Result<[u8; 20]> {
    let raw = bs58::decode(address.trim())
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .into_vec()
        .map_err(|_| anyhow!("`{address}` is not a valid address"))?;
    if raw.len() != 25 || raw[0] != 0 {
        bail!("`{address}` is not an account address");
    }
    let checksum = Sha256::digest(Sha256::digest(&raw[..21]));
    if raw[21..] != checksum[..4] {
        bail!("`{address}` has a bad checksum");
    }
    Ok(raw[1..21].try_into().unwrap())
}

/// An amount of the native currency or of an issued one.
#[derive(Clone, Debug, PartialEq)]
pub enum Amount {
    Drops(u64),
    Issued {
        value: [u8; 8],
        currency: [u8; 20],
        issuer: [u8; 20],
    },
}

impl Amount {
    fn write(&self, o: &mut Vec<u8>) {
        match self {
            Amount::Drops(drops) => o.extend((drops | 0x4000_0000_0000_0000).to_be_bytes()),
            Amount::Issued {
                value,
                currency,
                issuer,
            } => {
                o.extend(value);
                o.extend(currency);
                o.extend(issuer);
            }
        }
    }
}

/// Encodes a non-negative decimal such as `12.5` as the 8-byte value of an
/// issued amount.
pub fn issued_value(text: &str) -> Result<[u8; 8]> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = format!("{whole}{fraction}");
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("`{text}` is not a non-negative decimal number");
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(0x8000_0000_0000_0000u64.to_be_bytes());
    }
    if digits.len() > 16 {
        bail!("`{text}` has more than 16 significant digits");
    }
    let mut mantissa: u64 = digits.parse()?;
    let mut exponent = -(fraction.len() as i32);
    while mantissa < 1_000_000_000_000_000 {
        mantissa *= 10;
        exponent -= 1;
    }
    while mantissa >= 10_000_000_000_000_000 {
        if mantissa % 10 != 0 {
            bail!("`{text}` has more than 16 significant digits");
        }
        mantissa /= 10;
        exponent += 1;
    }
    if !(-96..=80).contains(&exponent) {
        bail!("`{text}` is out of range for an issued amount");
    }
    let bits = 0xC000_0000_0000_0000u64 | (((exponent + 97) as u64) << 54) | mantissa;
    Ok(bits.to_be_bytes())
}

/// A currency code: three characters such as `USD`, a longer name such as
/// `EURQ`, or 40 hex digits.
///
/// The ledger has two forms. A three-character code sits in bytes 12 to 14
/// of 20 zero bytes. Any other code is 20 arbitrary bytes, and by convention
/// a name longer than three characters is its ASCII text followed by zeros,
/// so `EURQ` is `4555525100000000000000000000000000000000`.
pub fn currency_code(text: &str) -> Result<[u8; 20]> {
    let mut out = [0u8; 20];
    let printable = text.bytes().all(|b| b.is_ascii_graphic());
    if text.len() == 3 && printable && text != "XAH" && text != "XRP" {
        out[12..15].copy_from_slice(text.as_bytes());
    } else if text.len() == 40 {
        out.copy_from_slice(
            &hex::decode(text).map_err(|_| anyhow::anyhow!("the currency is not hex"))?,
        );
    } else if (4..=20).contains(&text.len()) && printable {
        out[..text.len()].copy_from_slice(text.as_bytes());
    } else {
        bail!(
            "`{text}` is not a currency code: use three characters, a name of up to 20, or 40 hex digits"
        );
    }
    Ok(out)
}

/// `rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh`, the account rewards come from.
pub const GENESIS_ACCOUNT: [u8; 20] = [
    0xB5, 0xF7, 0x62, 0x79, 0x8A, 0x53, 0xD5, 0x43, 0xA0, 0x14, 0xCA, 0xF8, 0xB2, 0x97, 0xCF, 0xF8,
    0xF2, 0xF9, 0x37, 0xE8,
];

/// The transactions the CLI and the web interface can send.
pub enum Kind {
    Payment {
        destination: [u8; 20],
        amount: Amount,
        source_tag: Option<u32>,
        destination_tag: Option<u32>,
        invoice_id: Option<[u8; 32]>,
        /// The data of a single memo.
        memo: Option<Vec<u8>>,
    },
    Invoke {
        destination: Option<[u8; 20]>,
        blob: Option<Vec<u8>>,
    },
    /// Sets the limit of a trust line; the issuer is in the amount.
    /// With `no_ripple` the line does not ripple on this account's side,
    /// which an account without DefaultRipple needs before a line at zero
    /// can be removed from the ledger.
    TrustSet { limit: Amount, no_ripple: bool },
    /// Sets or clears one account flag (`asf` numbers).
    AccountSet {
        set_flag: Option<u32>,
        clear_flag: Option<u32>,
    },
    /// Schedules the account's Cron: a transaction the ledger raises on the
    /// account at `start_time` (seconds since 2000, 0 for now) and then
    /// `repeat_count` more times, `delay_seconds` apart. `unset` removes it.
    CronSet {
        start_time: Option<u32>,
        repeat_count: Option<u32>,
        delay_seconds: Option<u32>,
        unset: bool,
    },
    /// Opts the account in to rewards or claims them; `opt_out` leaves.
    ClaimReward { opt_out: bool },
    /// Replaces the signer list of the account.
    SignerListSet {
        quorum: u32,
        signers: Vec<([u8; 20], u16)>,
    },
}

pub struct SimpleTx {
    pub network_id: u32,
    pub sequence: u32,
    pub last_ledger_sequence: u32,
    pub fee_drops: u64,
    pub kind: Kind,
    /// Hook parameters as (name, value).
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
}

impl SimpleTx {
    fn serialize(
        &self,
        id: &[u8; 20],
        key: Option<&[u8; 33]>,
        signature: Option<&[u8]>,
        for_fee: bool,
    ) -> Result<Vec<u8>> {
        // Fields go out in canonical order: by type code, then field code.
        let tt: u16 = match &self.kind {
            Kind::Payment { .. } => 0,
            Kind::AccountSet { .. } => 3,
            Kind::CronSet { .. } => 93,
            Kind::ClaimReward { .. } => 98,
            Kind::SignerListSet { .. } => 12,
            Kind::TrustSet { .. } => 20,
            Kind::Invoke { .. } => 99,
        };
        let mut o = Vec::with_capacity(256);
        field_id(&mut o, 1, 2); // TransactionType
        o.extend(tt.to_be_bytes());
        if self.network_id > 1024 {
            field_id(&mut o, 2, 1); // NetworkID
            o.extend(self.network_id.to_be_bytes());
        }
        let flags: Option<u32> = match &self.kind {
            Kind::TrustSet {
                no_ripple: true, ..
            } => Some(0x0002_0000), // tfSetNoRipple
            Kind::CronSet { unset: true, .. } => Some(1), // tfCronUnset
            Kind::ClaimReward { opt_out: true } => Some(1), // tfOptOut
            _ => None,
        };
        if let Some(flags) = flags {
            field_id(&mut o, 2, 2); // Flags
            o.extend(flags.to_be_bytes());
        }
        if let Kind::Payment {
            source_tag: Some(tag),
            ..
        } = &self.kind
        {
            field_id(&mut o, 2, 3); // SourceTag
            o.extend(tag.to_be_bytes());
        }
        field_id(&mut o, 2, 4); // Sequence
        o.extend(self.sequence.to_be_bytes());
        if let Kind::Payment {
            destination_tag: Some(tag),
            ..
        } = &self.kind
        {
            field_id(&mut o, 2, 14); // DestinationTag
            o.extend(tag.to_be_bytes());
        }
        field_id(&mut o, 2, 27); // LastLedgerSequence
        o.extend(self.last_ledger_sequence.to_be_bytes());
        if let Kind::AccountSet {
            set_flag,
            clear_flag,
        } = &self.kind
        {
            if let Some(flag) = set_flag {
                field_id(&mut o, 2, 33); // SetFlag
                o.extend(flag.to_be_bytes());
            }
            if let Some(flag) = clear_flag {
                field_id(&mut o, 2, 34); // ClearFlag
                o.extend(flag.to_be_bytes());
            }
        }
        if let Kind::SignerListSet { quorum, .. } = &self.kind {
            field_id(&mut o, 2, 35); // SignerQuorum
            o.extend(quorum.to_be_bytes());
        }
        if let Kind::CronSet {
            start_time,
            repeat_count,
            delay_seconds,
            ..
        } = &self.kind
        {
            for (code, value) in [(93, start_time), (94, repeat_count), (95, delay_seconds)] {
                if let Some(value) = value {
                    field_id(&mut o, 2, code); // StartTime, RepeatCount, DelaySeconds
                    o.extend(value.to_be_bytes());
                }
            }
        }
        if let Kind::Payment {
            invoice_id: Some(id),
            ..
        } = &self.kind
        {
            field_id(&mut o, 5, 17); // InvoiceID
            o.extend(id);
        }
        if let Kind::Payment { amount, .. } = &self.kind {
            field_id(&mut o, 6, 1); // Amount
            amount.write(&mut o);
        }
        if let Kind::TrustSet { limit, .. } = &self.kind {
            field_id(&mut o, 6, 3); // LimitAmount
            limit.write(&mut o);
        }
        field_id(&mut o, 6, 8); // Fee
        let fee = if for_fee { 0 } else { self.fee_drops };
        o.extend((fee | 0x4000_0000_0000_0000).to_be_bytes());
        field_id(&mut o, 7, 3); // SigningPubKey
        match key {
            Some(key) if !for_fee => vl(&mut o, key)?,
            // Empty for a fee quote, and for a wallet that fills it in.
            _ => vl(&mut o, &[])?,
        }
        if let Some(sig) = signature {
            field_id(&mut o, 7, 4); // TxnSignature
            vl(&mut o, sig)?;
        }
        if let Kind::Invoke {
            blob: Some(blob), ..
        } = &self.kind
        {
            field_id(&mut o, 7, 26); // Blob
            vl(&mut o, blob)?;
        }
        field_id(&mut o, 8, 1); // Account
        vl(&mut o, id)?;
        let destination = match &self.kind {
            Kind::Payment { destination, .. } => Some(destination),
            Kind::Invoke { destination, .. } => destination.as_ref(),
            _ => None,
        };
        if let Some(destination) = destination {
            field_id(&mut o, 8, 3); // Destination
            vl(&mut o, destination)?;
        }
        if let Kind::ClaimReward { opt_out: false } = &self.kind {
            // Rewards are claimed from the genesis account.
            field_id(&mut o, 8, 4); // Issuer
            vl(&mut o, &GENESIS_ACCOUNT)?;
        }
        if let Kind::SignerListSet { signers, .. } = &self.kind {
            if !signers.is_empty() {
                field_id(&mut o, 15, 4); // SignerEntries
                for (signer, weight) in signers {
                    field_id(&mut o, 14, 11); // SignerEntry
                    field_id(&mut o, 1, 3); // SignerWeight
                    o.extend(weight.to_be_bytes());
                    field_id(&mut o, 8, 1); // Account
                    vl(&mut o, signer)?;
                    o.push(0xE1);
                }
                o.push(0xF1);
            }
        }
        if let Kind::Payment {
            memo: Some(memo), ..
        } = &self.kind
        {
            field_id(&mut o, 15, 9); // Memos
            field_id(&mut o, 14, 10); // Memo
            field_id(&mut o, 7, 13); // MemoData
            vl(&mut o, memo)?;
            o.push(0xE1);
            o.push(0xF1);
        }
        if !self.params.is_empty() {
            field_id(&mut o, 15, 19); // HookParameters
            for (name, value) in &self.params {
                field_id(&mut o, 14, 23); // HookParameter
                field_id(&mut o, 7, 24); // HookParameterName
                vl(&mut o, name)?;
                field_id(&mut o, 7, 25); // HookParameterValue
                vl(&mut o, value)?;
                o.push(0xE1);
            }
            o.push(0xF1);
        }
        Ok(o)
    }

    /// The blob to send to the `fee` RPC: zero fee, empty signing key.
    pub fn fee_blob(&self, id: &[u8; 20]) -> Result<String> {
        Ok(hex::encode_upper(self.serialize(id, None, None, true)?))
    }

    /// The transaction without a signature, for someone else to sign, and
    /// where in it the signature goes. With the signer's public key it is
    /// ready to sign as bytes; without, a wallet fills the key in.
    pub fn unsigned(&self, id: &[u8; 20], key: Option<&[u8; 33]>) -> Result<(Vec<u8>, usize)> {
        let plain = self.serialize(id, key, None, false)?;
        let probe = self.serialize(id, key, Some(&[0]), false)?;
        let at = plain
            .iter()
            .zip(&probe)
            .position(|(a, b)| a != b)
            .unwrap_or(plain.len());
        Ok((plain, at))
    }

    /// The signed transaction, hex-encoded for `submit`.
    pub fn signed_blob(&self, account: &Account) -> Result<String> {
        let (id, key) = (account.account_id(), account.public_key());
        let mut message = vec![0x53, 0x54, 0x58, 0x00];
        message.extend(self.serialize(&id, Some(&key), None, false)?);
        let signature = account.sign(&message);
        Ok(hex::encode_upper(self.serialize(
            &id,
            Some(&key),
            Some(&signature),
            false,
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_ids() {
        let enc = |t, f| {
            let mut v = Vec::new();
            field_id(&mut v, t, f);
            v
        };
        assert_eq!(enc(1, 2), [0x12]);
        assert_eq!(enc(2, 27), [0x20, 0x1B]);
        assert_eq!(enc(7, 11), [0x7B]);
        assert_eq!(enc(5, 32), [0x50, 0x20]);
        assert_eq!(enc(15, 11), [0xFB]);
        assert_eq!(enc(14, 14), [0xEE]);
        assert_eq!(enc(16, 1), [0x01, 0x10]);
        assert_eq!(enc(16, 16), [0x00, 0x10, 0x10]);
    }

    #[test]
    fn vl_lengths() {
        let enc = |n: usize| {
            let mut v = Vec::new();
            vl(&mut v, &vec![0; n]).unwrap();
            v[..v.len() - n].to_vec()
        };
        assert_eq!(enc(0), [0]);
        assert_eq!(enc(192), [192]);
        assert_eq!(enc(193), [193, 0]);
        assert_eq!(enc(12480), [240, 255]);
        assert_eq!(enc(12481), [241, 0, 0]);
    }

    #[test]
    fn hook_on_values() {
        // Fires on nothing: every bit set except bit 22.
        let none = hook_on(&[]).unwrap();
        assert_eq!(hex::encode(none), format!("{}bfffff", "f".repeat(58)));
        // Payment is bit 0.
        let payment = hook_on(&["payment".into()]).unwrap();
        assert_eq!(hex::encode(payment), format!("{}bffffe", "f".repeat(58)));
        // SetHook is the inverted bit.
        let set_hook = hook_on(&["HOOK_SET".into()]).unwrap();
        assert_eq!(hex::encode(set_hook), "f".repeat(64));
        assert!(hook_on(&["nonsense".into()]).is_err());
    }

    #[test]
    fn address_round_trip() {
        let account = Account::from_secret_hex(&"22".repeat(32)).unwrap();
        assert_eq!(
            decode_address(&account.address()).unwrap(),
            account.account_id()
        );
        assert!(decode_address("rrrrrrrrrrrrrrrrrrrrrhoLvTq").is_err());
    }

    #[test]
    fn payment_layout() {
        let account = Account::from_secret_hex(&"11".repeat(32)).unwrap();
        let tx = SimpleTx {
            network_id: 21338,
            sequence: 1,
            last_ledger_sequence: 9,
            fee_drops: 12,
            kind: Kind::Payment {
                destination: [7; 20],
                amount: Amount::Drops(1_000_000),
                source_tag: None,
                destination_tag: None,
                invoice_id: None,
                memo: None,
            },
            params: Vec::new(),
        };
        let blob = hex::decode(tx.signed_blob(&account).unwrap()).unwrap();
        assert_eq!(blob[..3], [0x12u8, 0x00, 0x00]);
        // Amount: 0x61 then 1 XAH in drops with the native bit set.
        let amount = blob
            .windows(9)
            .position(|w| w == [0x61, 0x40, 0, 0, 0, 0, 0x0F, 0x42, 0x40]);
        assert!(amount.is_some());
        // Destination is the last field.
        assert_eq!(blob[blob.len() - 22..blob.len() - 20], [0x83u8, 0x14]);
        assert_eq!(blob[blob.len() - 20..], [7u8; 20]);

        // A memo follows it: Memos, Memo, MemoData, then the two end marks.
        let mut tx = tx;
        if let Kind::Payment { memo, .. } = &mut tx.kind {
            *memo = Some(b"hi".to_vec());
        }
        let blob = hex::decode(tx.signed_blob(&account).unwrap()).unwrap();
        assert_eq!(
            blob[blob.len() - 7..],
            [0xF9u8, 0xEA, 0x7D, 0x02, b'h', b'i', 0xE1, 0xF1][1..]
        );
        assert_eq!(blob[blob.len() - 8], 0xF9);
    }

    #[test]
    fn issued_values() {
        // 1 = mantissa 1e15, exponent -15.
        assert_eq!(
            hex::encode_upper(issued_value("1").unwrap()),
            "D4838D7EA4C68000"
        );
        assert_eq!(issued_value("1.0").unwrap(), issued_value("1").unwrap());
        assert_eq!(issued_value("0").unwrap(), [0x80, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            hex::encode_upper(issued_value("10000000000").unwrap()),
            "D7038D7EA4C68000"
        );
        assert!(issued_value("-1").is_err());
        assert_eq!(currency_code("USD").unwrap()[12..15], *b"USD");
        assert_eq!(
            hex::encode_upper(currency_code("EURQ").unwrap()),
            "4555525100000000000000000000000000000000"
        );
        assert_eq!(
            currency_code("4555525100000000000000000000000000000000").unwrap(),
            currency_code("EURQ").unwrap()
        );
        assert!(currency_code("XAH").is_err());
        assert!(currency_code("EU").is_err());
        assert!(currency_code("EUR Q").is_err());
    }

    #[test]
    fn signer_list_and_trust_layout() {
        let account = Account::from_secret_hex(&"11".repeat(32)).unwrap();
        let mut tx = SimpleTx {
            network_id: 0,
            sequence: 1,
            last_ledger_sequence: 9,
            fee_drops: 12,
            kind: Kind::SignerListSet {
                quorum: 2,
                signers: vec![([7; 20], 1), ([8; 20], 1)],
            },
            params: Vec::new(),
        };
        let blob = hex::decode(tx.signed_blob(&account).unwrap()).unwrap();
        assert_eq!(blob[..3], [0x12u8, 0x00, 0x0C]);
        // SignerEntries is last: two entries of weight 1, then the array end.
        let mut tail = vec![0xF4];
        for id in [7u8, 8] {
            tail.extend([0xEB, 0x13, 0x00, 0x01, 0x81, 0x14]);
            tail.extend([id; 20]);
            tail.push(0xE1);
        }
        tail.push(0xF1);
        assert_eq!(blob[blob.len() - tail.len()..], tail[..]);

        tx.kind = Kind::TrustSet {
            limit: Amount::Issued {
                value: issued_value("1").unwrap(),
                currency: currency_code("USD").unwrap(),
                issuer: [9; 20],
            },
            no_ripple: true,
        };
        let blob = hex::decode(tx.signed_blob(&account).unwrap()).unwrap();
        assert_eq!(blob[..3], [0x12u8, 0x00, 0x14]);
        let limit = blob
            .windows(9)
            .position(|w| w == [0x63, 0xD4, 0x83, 0x8D, 0x7E, 0xA4, 0xC6, 0x80, 0x00]);
        assert!(limit.is_some());
        // Flags, with tfSetNoRipple.
        assert!(blob.windows(5).any(|w| w == [0x22, 0x00, 0x02, 0x00, 0x00]));
    }

    #[test]
    fn address_of_zero_account() {
        // The well-known "ACCOUNT_ZERO" address.
        assert_eq!(encode_address(&[0; 20]), "rrrrrrrrrrrrrrrrrrrrrhoLvTp");
    }

    #[test]
    fn signed_blob_contains_signature_and_code() {
        let account = Account::from_secret_hex(&"11".repeat(32)).unwrap();
        let tx = SetHook {
            network_id: 21338,
            sequence: 7,
            last_ledger_sequence: 100,
            fee_drops: 1000,
            hook_on: hook_on(&["INVOKE".into()]).unwrap(),
            namespace: [0xAB; 32],
            wasm: &[0, 0x61, 0x73, 0x6D],
            position: 0,
            params: Vec::new(),
            grants: Vec::new(),
            delete: false,
            hash: None,
            collect: false,
        };
        let blob = hex::decode(tx.signed_blob(&account).unwrap()).unwrap();
        assert_eq!(blob[..3], [0x12u8, 0x00, 0x16]);
        assert_eq!(blob[3..8], [0x21u8, 0x00, 0x00, 0x53, 0x5A]);
        assert_eq!(
            blob[blob.len() - 8..],
            [0x7Bu8, 4, 0, 0x61, 0x73, 0x6D, 0xE1, 0xF1]
        );
        let fee = hex::decode(tx.fee_blob(&account.account_id()).unwrap()).unwrap();
        // 64-byte signature + header, and the 33-byte key, are absent.
        assert_eq!(blob.len() - fee.len(), 66 + 33);
    }

    #[test]
    fn unsigned_install_by_hash() {
        let account = Account::from_secret_hex(&"11".repeat(32)).unwrap();
        let tx = SetHook {
            network_id: 21338,
            sequence: 7,
            last_ledger_sequence: 100,
            fee_drops: 1000,
            hook_on: hook_on(&["PAYMENT".into()]).unwrap(),
            namespace: [0xAB; 32],
            wasm: &[],
            position: 0,
            params: Vec::new(),
            grants: Vec::new(),
            delete: false,
            hash: Some([0xCD; 32]),
            collect: false,
        };
        let id = account.account_id();
        let (blob, _) = tx.unsigned(&id, None).unwrap();
        let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
        // HookHash is there; code, signing key and signature are not.
        let mut hash = vec![0x50, 0x1F];
        hash.extend([0xCD; 32]);
        assert!(has(&hash));
        assert!(has(&[0x73, 0x00, 0x81, 0x14]));
        assert!(!has(&account.public_key()));

        // Signed elsewhere: the bytes to sign, signed with the key, and the
        // signature put back give exactly what signing here gives.
        let key = account.public_key();
        let (unsigned, at) = tx.unsigned(&id, Some(&key)).unwrap();
        let signature = account.sign(&signing_bytes(&unsigned));
        let assembled = attach_signature(&unsigned, at, &signature).unwrap();
        assert_eq!(
            hex::encode_upper(assembled),
            tx.signed_blob(&account).unwrap()
        );
        assert_eq!(account_of(&key), id);
    }
}
