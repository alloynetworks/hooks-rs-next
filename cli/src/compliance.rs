//! The compliance builder: a rule set (a policy), a simulator for it, a
//! generator that turns it into a hook, and a generator of test cases.
//!
//! The simulator and the hook generator sit side by side so that each rule
//! has one definition of what it means. A rule that fails rolls the
//! transaction back with the rule's tag as the return code and a message
//! starting `R<tag>:`; the simulator predicts both, which is how a run on a
//! ledger is checked against it.
//!
//! State kept by the generated hook, in its namespace:
//!
//! - list entry: key `L`, list tag, 10 zero bytes, account ID; value `01`.
//! - volume counter: key `V`, rule tag, 10 zero bytes, then the counterparty
//!   or 20 zero bytes; value: period (u32), count (u32), total drops (u64),
//!   all big-endian.
//! - freeze switch: key `F`, rule tag, 30 zero bytes; value `01` while on.
//! - approval: key `A`, rule tag, 10 zero bytes, the counterparty; value:
//!   the approved amount in drops (u64, big-endian). Used up by the payment.
//!
//! Lists are maintained with an Invoke sent by the hook's own account with
//! the parameters `COP` (`01` add, anything else remove), `CLIST` (the list
//! tag) and `CACC` (the account ID). A freeze switch is set the same way
//! with `CFRZ` (`01` on, anything else off) and `CLIST` (the rule's tag).
//! An approval is an Invoke sent by the rule's approver with `CAPR` (the
//! rule's tag), `CACC` (the counterparty) and `CAMT` (drops, u64 big-endian;
//! zero withdraws the approval).

use crate::{hex_or_text, rpc, xrpl};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const TT_PAYMENT: u32 = 0;
const TT_INVOKE: u32 = 99;
const TT_HOOK_SET: u32 = 22;
const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
const PASSED: &str = "Compliance: all rules passed";
const NOT_A_PARTY: &str = "Compliance: not a party to this payment";
const LIST_UPDATED: &str = "Compliance: list updated";
const LIST_NEEDS: &str = "Compliance: a list update needs CLIST and CACC";
const LIST_FAILED: &str = "Compliance: could not update the list";
const VOLUME_FAILED: &str = "Compliance: could not record the volume";
const FREEZE_UPDATED: &str = "Compliance: freeze switch updated";
const FREEZE_NEEDS: &str = "Compliance: a freeze update needs CLIST";
const FREEZE_FAILED: &str = "Compliance: could not update the freeze switch";
const APPROVAL_RECORDED: &str = "Compliance: approval recorded";
const NOT_APPROVER: &str = "Compliance: not the approver for this rule";
const APPROVAL_NEEDS: &str = "Compliance: an approval needs CACC and CAMT";
const APPROVAL_FAILED: &str = "Compliance: could not record the approval";
/// The most rules a policy may hold. The node's limits on nesting and on
/// the instruction count are checked on the compiled hook as well.
const MAX_RULES: usize = 24;

type AccountId = [u8; 20];

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    In,
    Out,
    Both,
}

#[derive(Clone, PartialEq)]
enum Asset {
    Xah,
    Issued {
        currency: AccountId,
        issuer: AccountId,
    },
}

#[derive(Clone, PartialEq)]
enum Field {
    DestinationTag,
    SourceTag,
    InvoiceId,
    Memo,
    Param(Vec<u8>),
}

#[derive(Clone)]
enum Kind {
    /// The counterparty must be on the list.
    AllowList { entries: Vec<AccountId> },
    /// The counterparty must not be on the list.
    DenyList { entries: Vec<AccountId> },
    /// Limits per payment in one asset: drops, or XFL for an issued asset.
    AmountLimit {
        asset: Asset,
        min: Option<u64>,
        max: Option<u64>,
    },
    /// Limits per period: a number of payments and a total in drops.
    VolumeLimit {
        period: u64,
        per_counterparty: bool,
        max_total: Option<u64>,
        max_count: Option<u32>,
    },
    /// Payments must be in one of these assets.
    AssetLimit { allowed: Vec<Asset> },
    /// Transactions must be of one of these types.
    TypeLimit { allowed: Vec<u32> },
    /// A field must be present, optionally only from an XAH amount upwards.
    RequiredField { field: Field, above: Option<u64> },
    /// Partial payments are refused.
    NoPartial,
    /// Payments are refused while the rule's switch is on. `frozen` is how
    /// the policy wants the switch; the switch itself is hook state.
    Freeze { frozen: bool },
    /// Payments in one asset from an amount upwards need an approval,
    /// recorded beforehand by the approver and used up by the payment.
    /// Amounts are drops, or XFL for an issued asset.
    Approval {
        approver: AccountId,
        asset: Asset,
        above: u64,
    },
    /// Transactions of these types are refused.
    TypeBlock { blocked: Vec<u32> },
    /// A payment must not spend one currency to deliver another.
    NoCross,
}

#[derive(Clone)]
struct Rule {
    tag: u8,
    direction: Direction,
    kind: Kind,
}

pub struct Policy {
    name: String,
    rules: Vec<Rule>,
}

#[derive(Clone)]
enum Amount {
    Xah(u64),
    Issued {
        value: u64,
        currency: AccountId,
        issuer: AccountId,
    },
}

#[derive(Clone)]
pub struct Tx {
    tt: u32,
    account: AccountId,
    destination: Option<AccountId>,
    amount: Option<Amount>,
    destination_tag: Option<u32>,
    source_tag: Option<u32>,
    invoice_id: Option<String>,
    /// The data of the first memo, if the transaction carries memos.
    memo: Option<Vec<u8>>,
    /// The currency of `SendMax`, if present: 20 zero bytes for XAH.
    send_max: Option<AccountId>,
    flags: u32,
    params: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Clone, Copy, Default)]
struct Counter {
    period: u32,
    count: u32,
    total: u64,
}

#[derive(Default, Clone)]
pub struct SimState {
    lists: BTreeMap<u8, BTreeSet<AccountId>>,
    counters: BTreeMap<(u8, AccountId), Counter>,
    /// The freeze rules whose switch is on.
    frozen: BTreeSet<u8>,
    /// Open approvals: rule tag and counterparty to drops, or to an XFL.
    approvals: BTreeMap<(u8, AccountId), u64>,
}

pub struct Outcome {
    accept: bool,
    code: i64,
    message: String,
    /// Per rule: tag, `pass`, `fail` or `skip`, and why.
    rules: Vec<(u8, &'static str, String)>,
}

// ---------------------------------------------------------------- parsing

fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn address(v: &Value, what: &str) -> Result<AccountId> {
    let s = text_of(v).ok_or_else(|| anyhow!("{what} is missing"))?;
    xrpl::decode_address(&s).with_context(|| format!("{what} `{s}` is not an address"))
}

/// A decimal amount of XAH as drops.
pub fn drops(text: &str) -> Result<u64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let ok = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if (whole.is_empty() && fraction.is_empty()) || !ok(whole) || !ok(fraction) {
        bail!("`{text}` is not a non-negative decimal number");
    }
    if fraction.len() > 6 {
        bail!("`{text}` has more than 6 decimal places");
    }
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse()? };
    let fraction: u64 = format!("{fraction:0<6}").parse()?;
    whole
        .checked_mul(1_000_000)
        .and_then(|d| d.checked_add(fraction))
        .filter(|d| *d <= 100_000_000_000_000_000)
        .ok_or_else(|| anyhow!("`{text}` is too large"))
}

fn xah_text(drops: u64) -> String {
    let s = format!("{}.{:06}", drops / 1_000_000, drops % 1_000_000);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// A decimal as a canonical positive XFL. Canonical XFLs of positive
/// numbers order as integers, which the generated hook relies on.
fn xfl(text: &str) -> Result<u64> {
    Ok(u64::from_be_bytes(xrpl::issued_value(text)?) & 0x7FFF_FFFF_FFFF_FFFF)
}

fn xfl_parts(raw: u64) -> (u64, i32) {
    (raw & ((1 << 54) - 1), ((raw >> 54) & 0xFF) as i32 - 97)
}

fn xfl_from_parts(mantissa: u64, exponent: i32) -> u64 {
    (1 << 62) | (((exponent + 97) as u64) << 54) | mantissa
}

fn xfl_text(raw: u64) -> String {
    if raw == 0 {
        return "0".into();
    }
    let (mantissa, exponent) = xfl_parts(raw);
    let digits = mantissa.to_string();
    let s = if exponent >= 0 {
        format!("{digits}{}", "0".repeat(exponent as usize))
    } else {
        let point = digits.len() as i32 + exponent;
        if point > 0 {
            format!(
                "{}.{}",
                &digits[..point as usize],
                &digits[point as usize..]
            )
        } else {
            format!("0.{}{digits}", "0".repeat((-point) as usize))
        }
    };
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

/// Whether a stored approval is an XFL. The XFL of a positive number has
/// bit 62 set, which no amount of drops reaches.
fn is_xfl(raw: u64) -> bool {
    raw >> 62 == 1
}

fn approved_text(raw: u64) -> String {
    if is_xfl(raw) {
        xfl_text(raw)
    } else {
        xah_text(raw)
    }
}

fn asset_label(a: &Asset) -> String {
    match a {
        Asset::Xah => "XAH".to_string(),
        Asset::Issued { currency, issuer } => format!(
            "{} issued by {}",
            currency_text(currency),
            xrpl::encode_address(issuer)
        ),
    }
}

fn currency_text(code: &AccountId) -> String {
    let standard = code[..12].iter().all(|b| *b == 0)
        && code[15..].iter().all(|b| *b == 0)
        && code[12..15].iter().all(|b| b.is_ascii_graphic());
    if standard {
        String::from_utf8_lossy(&code[12..15]).into()
    } else {
        hex::encode_upper(code)
    }
}

fn asset(v: &Value) -> Result<Asset> {
    match text_of(&v["currency"]).as_deref() {
        None | Some("XAH") => Ok(Asset::Xah),
        Some(code) => Ok(Asset::Issued {
            currency: xrpl::currency_code(code)?,
            issuer: address(&v["issuer"], "the issuer")?,
        }),
    }
}

/// A transaction type by number, by its name in this tool (`URITOKEN_BUY`)
/// or by its name on the ledger (`URITokenBuy`).
pub fn type_code(name: &str) -> Result<u32> {
    let wanted = name.trim().to_uppercase().replace(['_', '-', ' '], "");
    if let Ok(n) = wanted.parse::<u32>() {
        return Ok(n);
    }
    let alias = match wanted.as_str() {
        "PAYMENTCHANNELCREATE" => Some(13),
        "PAYMENTCHANNELFUND" => Some(14),
        "PAYMENTCHANNELCLAIM" => Some(15),
        "SETREGULARKEY" => Some(5),
        "SETHOOK" => Some(22),
        _ => None,
    };
    alias
        .or_else(|| {
            xrpl::TRANSACTION_TYPES
                .iter()
                .find(|(n, _)| n.replace('_', "") == wanted)
                .map(|(_, tt)| *tt)
        })
        .ok_or_else(|| anyhow!("unknown transaction type `{name}`"))
}

fn type_name(tt: u32) -> String {
    xrpl::TRANSACTION_TYPES
        .iter()
        .find(|(_, code)| *code == tt)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| format!("TYPE_{tt}"))
}

impl Policy {
    pub fn parse(v: &Value) -> Result<Policy> {
        let list = v["rules"].as_array().context("the policy has no rules")?;
        if list.is_empty() {
            bail!("the policy has no rules: add at least one");
        }
        if list.len() > MAX_RULES {
            bail!("a policy holds at most {MAX_RULES} rules");
        }
        let mut rules = Vec::new();
        let mut tags = BTreeSet::new();
        for r in list {
            let tag = r["tag"]
                .as_u64()
                .filter(|t| (1..=250).contains(t))
                .context("every rule needs a tag from 1 to 250")? as u8;
            if !tags.insert(tag) {
                bail!("two rules share the tag {tag}");
            }
            let rule = Self::rule(tag, r).with_context(|| format!("rule R{tag}"))?;
            rules.push(rule);
        }
        Ok(Policy {
            name: text_of(&v["name"]).unwrap_or_else(|| "Untitled policy".into()),
            rules,
        })
    }

    fn rule(tag: u8, r: &Value) -> Result<Rule> {
        let direction = match r["direction"].as_str().unwrap_or("both") {
            "in" => Direction::In,
            "out" => Direction::Out,
            "both" => Direction::Both,
            other => bail!("unknown direction `{other}`"),
        };
        let entries = || -> Result<Vec<AccountId>> {
            r["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| address(e, "a list entry"))
                .collect()
        };
        let kind = match r["kind"].as_str().unwrap_or("") {
            "allow_list" => Kind::AllowList {
                entries: entries()?,
            },
            "deny_list" => Kind::DenyList {
                entries: entries()?,
            },
            "amount_limit" => {
                let asset = asset(&r["asset"])?;
                let bound = |key: &str| -> Result<Option<u64>> {
                    match text_of(&r[key]) {
                        None => Ok(None),
                        Some(t) if asset == Asset::Xah => Ok(Some(drops(&t)?)),
                        Some(t) => Ok(Some(xfl(&t)?)),
                    }
                };
                let (min, max) = (bound("min")?, bound("max")?);
                if min.is_none() && max.is_none() {
                    bail!("set a minimum, a maximum or both");
                }
                if matches!((min, max), (Some(a), Some(b)) if a > b) {
                    bail!("the minimum is above the maximum");
                }
                Kind::AmountLimit { asset, min, max }
            }
            "volume_limit" => {
                let period = match r["period"].as_str().unwrap_or("day") {
                    "hour" => 3_600,
                    "day" => 86_400,
                    "week" => 604_800,
                    other => bail!("unknown period `{other}`"),
                };
                let max_total = text_of(&r["max_total"]).map(|t| drops(&t)).transpose()?;
                let max_count = text_of(&r["max_count"])
                    .map(|t| t.parse::<u32>().context("the count is a whole number"))
                    .transpose()?;
                if max_total.is_none() && max_count.is_none() {
                    bail!("set a total, a count or both");
                }
                Kind::VolumeLimit {
                    period,
                    per_counterparty: r["scope"].as_str() == Some("counterparty"),
                    max_total,
                    max_count,
                }
            }
            "asset_limit" => {
                let allowed: Vec<Asset> = r["allowed"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(asset)
                    .collect::<Result<_>>()?;
                if allowed.is_empty() || allowed.len() > 6 {
                    bail!("list one to six allowed assets");
                }
                Kind::AssetLimit { allowed }
            }
            "type_limit" => {
                let allowed: Vec<u32> = r["allowed"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|t| type_code(&text_of(t).unwrap_or_default()))
                    .collect::<Result<_>>()?;
                if allowed.is_empty() {
                    bail!("allow at least one transaction type");
                }
                if allowed.iter().any(|t| *t >= 128) {
                    bail!("transaction types above 127 are not supported");
                }
                Kind::TypeLimit { allowed }
            }
            "required_field" => {
                let field = match r["field"].as_str().unwrap_or("") {
                    "destination_tag" => Field::DestinationTag,
                    "source_tag" => Field::SourceTag,
                    "invoice_id" => Field::InvoiceId,
                    "memo" => Field::Memo,
                    "param" => {
                        let name = text_of(&r["param"]).context("name the parameter")?;
                        let name = hex_or_text(&name)?;
                        if name.is_empty() || name.len() > 32 {
                            bail!("a parameter name is 1 to 32 bytes");
                        }
                        Field::Param(name)
                    }
                    other => bail!("unknown field `{other}`"),
                };
                let above = text_of(&r["above"]).map(|t| drops(&t)).transpose()?;
                Kind::RequiredField { field, above }
            }
            "no_partial" => Kind::NoPartial,
            "freeze" => Kind::Freeze {
                frozen: r["frozen"] == true,
            },
            "approval" => {
                let asset = asset(&r["asset"])?;
                let above = text_of(&r["above"])
                    .map(|t| match asset {
                        Asset::Xah => drops(&t),
                        _ => xfl(&t),
                    })
                    .transpose()?
                    .filter(|d| *d > 0)
                    .context("set the amount from which an approval is needed")?;
                Kind::Approval {
                    approver: address(&r["approver"], "the approver")?,
                    asset,
                    above,
                }
            }
            "type_block" => {
                let blocked: Vec<u32> = r["blocked"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|t| type_code(&text_of(t).unwrap_or_default()))
                    .collect::<Result<_>>()?;
                if blocked.is_empty() {
                    bail!("block at least one transaction type");
                }
                if blocked.contains(&TT_HOOK_SET) {
                    bail!(
                        "SetHook cannot be blocked: the policy could never be changed or removed"
                    );
                }
                if let Some(t) = blocked.iter().find(|t| type_name(**t).starts_with("TYPE_")) {
                    bail!("unknown transaction type {t}");
                }
                Kind::TypeBlock { blocked }
            }
            "no_cross" => Kind::NoCross,
            other => bail!("unknown rule kind `{other}`"),
        };
        Ok(Rule {
            tag,
            direction,
            kind,
        })
    }

    fn has_lists(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.kind, Kind::AllowList { .. } | Kind::DenyList { .. }))
    }

    fn has_type_limit(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.kind, Kind::TypeLimit { .. }))
    }

    fn has_freeze(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.kind, Kind::Freeze { .. }))
    }

    /// The approval rules: tag and approver.
    fn approvers(&self) -> Vec<(u8, AccountId)> {
        self.rules
            .iter()
            .filter_map(|r| match &r.kind {
                Kind::Approval { approver, .. } => Some((r.tag, *approver)),
                _ => None,
            })
            .collect()
    }

    /// The transaction types the hook must fire on, by number. A type limit
    /// can only refuse a type the hook fires on, so it fires on every type;
    /// SetHook is left out so that the hook can always be replaced or
    /// removed. Lists, switches and approvals are kept by Invoke.
    fn hook_types(&self) -> BTreeSet<u32> {
        if self.has_type_limit() {
            return xrpl::TRANSACTION_TYPES
                .iter()
                .map(|(_, tt)| *tt)
                .filter(|tt| *tt != TT_HOOK_SET)
                .collect();
        }
        let mut types = BTreeSet::from([TT_PAYMENT]);
        if self.has_lists() || self.has_freeze() || !self.approvers().is_empty() {
            types.insert(TT_INVOKE);
        }
        for r in &self.rules {
            if let Kind::TypeBlock { blocked } = &r.kind {
                types.extend(blocked);
            }
        }
        types
    }

    /// The transaction types the hook must fire on, by name.
    pub fn hook_on(&self) -> Vec<String> {
        let types = self.hook_types();
        // Payment and Invoke first, as people read them.
        let first = [TT_PAYMENT, TT_INVOKE];
        first
            .iter()
            .filter(|tt| types.contains(tt))
            .chain(types.iter().filter(|tt| !first.contains(tt)))
            .map(|tt| type_name(*tt))
            .collect()
    }

    /// Whether the policy's hook runs on a transaction of this type.
    fn fires_on(&self, tt: u32) -> bool {
        self.hook_types().contains(&tt)
    }

    /// The state as the policy wants it: the lists with their addresses and
    /// the freeze switches that are on.
    pub fn lists(&self) -> SimState {
        let mut state = SimState::default();
        for r in &self.rules {
            match &r.kind {
                Kind::AllowList { entries } | Kind::DenyList { entries } => {
                    state.lists.insert(r.tag, entries.iter().copied().collect());
                }
                Kind::Freeze { frozen: true } => {
                    state.frozen.insert(r.tag);
                }
                _ => {}
            }
        }
        state
    }

    /// Makes `stand_in` the issuer of every issued asset in the policy, so
    /// that a test run can send payments in them: the real issuer's key is
    /// not at hand, and a hook only compares the issuer's bytes. Returns the
    /// issuers replaced, or `None`, leaving the policy as it was, if two
    /// assets of the policy would become one.
    pub fn stand_in(&mut self, stand_in: &AccountId) -> Option<Vec<String>> {
        let mut rules = self.rules.clone();
        let (mut before, mut after) = (BTreeSet::new(), BTreeSet::new());
        let mut replaced = BTreeSet::new();
        let mut swap = |a: &mut Asset| {
            if let Asset::Issued { currency, issuer } = a {
                before.insert((*currency, *issuer));
                if issuer != stand_in {
                    replaced.insert(xrpl::encode_address(issuer));
                    *issuer = *stand_in;
                }
                after.insert((*currency, *issuer));
            }
        };
        for r in &mut rules {
            match &mut r.kind {
                Kind::AmountLimit { asset, .. } | Kind::Approval { asset, .. } => swap(asset),
                Kind::AssetLimit { allowed } => allowed.iter_mut().for_each(&mut swap),
                _ => {}
            }
        }
        if after.len() != before.len() {
            return None;
        }
        self.rules = rules;
        Some(replaced.into_iter().collect())
    }

    /// Every freeze switch as the policy wants it: tag to on or off.
    pub fn switches(&self) -> Value {
        let map: serde_json::Map<String, Value> = self
            .rules
            .iter()
            .filter_map(|r| match r.kind {
                Kind::Freeze { frozen } => Some((r.tag.to_string(), json!(frozen))),
                _ => None,
            })
            .collect();
        Value::Object(map)
    }
}

impl Tx {
    pub fn parse(v: &Value) -> Result<Tx> {
        let tt = type_code(&text_of(&v["type"]).unwrap_or_else(|| "Payment".into()))?;
        let amount = match text_of(&v["amount"]) {
            None => None,
            Some(value) => Some(match text_of(&v["currency"]).as_deref() {
                None | Some("XAH") => Amount::Xah(drops(&value)?),
                Some(code) => Amount::Issued {
                    value: xfl(&value)?,
                    currency: xrpl::currency_code(code)?,
                    issuer: address(&v["issuer"], "the issuer")?,
                },
            }),
        };
        let tag = |key: &str| -> Result<Option<u32>> {
            text_of(&v[key])
                .map(|t| {
                    t.parse::<u32>()
                        .with_context(|| format!("`{key}` is a number up to 4294967295"))
                })
                .transpose()
        };
        let invoice_id = text_of(&v["invoice_id"]);
        if let Some(id) = &invoice_id {
            if hex::decode(id).map(|b| b.len()).unwrap_or(0) != 32 {
                bail!("the invoice ID is 64 hex digits");
            }
        }
        let memo = match &v["memo"] {
            Value::String(m) if !m.is_empty() => Some(hex_or_text(m)?),
            _ => None,
        };
        if memo.as_ref().is_some_and(|m| m.len() > 512) {
            bail!("a memo is at most 512 bytes here");
        }
        let send_max = match text_of(&v["send_max_currency"]).as_deref() {
            None => None,
            Some("XAH") => Some([0; 20]),
            Some(code) => Some(xrpl::currency_code(code)?),
        };
        let mut params = BTreeMap::new();
        for p in v["params"].as_array().into_iter().flatten() {
            let (Some(name), Some(value)) = (text_of(&p["name"]), text_of(&p["value"])) else {
                continue;
            };
            params.insert(hex_or_text(&name)?, hex_or_text(&value)?);
        }
        Ok(Tx {
            tt,
            account: address(&v["account"], "the sending account")?,
            destination: match text_of(&v["destination"]) {
                Some(_) => Some(address(&v["destination"], "the destination")?),
                None => None,
            },
            amount,
            destination_tag: tag("destination_tag")?,
            source_tag: tag("source_tag")?,
            invoice_id,
            memo,
            send_max,
            flags: v["flags"].as_u64().unwrap_or(0) as u32,
            params,
        })
    }

    pub fn to_json(&self) -> Value {
        let (amount, currency, issuer) = match &self.amount {
            None => (Value::Null, Value::Null, Value::Null),
            Some(Amount::Xah(d)) => (json!(xah_text(*d)), json!("XAH"), Value::Null),
            Some(Amount::Issued {
                value,
                currency,
                issuer,
            }) => (
                json!(xfl_text(*value)),
                json!(currency_text(currency)),
                json!(xrpl::encode_address(issuer)),
            ),
        };
        let printable = |b: &[u8]| !b.is_empty() && b.iter().all(|c| c.is_ascii_alphanumeric());
        json!({
            "type": type_name(self.tt),
            "account": xrpl::encode_address(&self.account),
            "destination": self.destination.as_ref().map(xrpl::encode_address),
            "amount": amount,
            "currency": currency,
            "issuer": issuer,
            "destination_tag": self.destination_tag,
            "source_tag": self.source_tag,
            "invoice_id": self.invoice_id,
            "memo": self.memo.as_ref().map(|m| format!("0x{}", hex::encode_upper(m))),
            "send_max_currency": self.send_max.as_ref().map(|c| {
                if *c == [0; 20] { "XAH".to_string() } else { currency_text(c) }
            }),
            "flags": self.flags,
            "params": self.params.iter().map(|(name, value)| json!({
                "name": if printable(name) {
                    String::from_utf8_lossy(name).to_string()
                } else {
                    format!("0x{}", hex::encode_upper(name))
                },
                "value": format!("0x{}", hex::encode_upper(value)),
            })).collect::<Vec<_>>(),
        })
    }
}

impl SimState {
    pub fn parse(v: &Value) -> Result<SimState> {
        let mut state = SimState::default();
        for (tag, entries) in v["lists"].as_object().into_iter().flatten() {
            let tag: u8 = tag.parse().context("a list is named by its rule tag")?;
            let set = entries
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| address(e, "a list entry"))
                .collect::<Result<_>>()?;
            state.lists.insert(tag, set);
        }
        for c in v["counters"].as_array().into_iter().flatten() {
            let tag = c["tag"].as_u64().context("a counter needs a tag")? as u8;
            let account = match text_of(&c["account"]) {
                Some(_) => address(&c["account"], "a counter's account")?,
                None => [0; 20],
            };
            let total = text_of(&c["total"]).unwrap_or_else(|| "0".into());
            state.counters.insert(
                (tag, account),
                Counter {
                    period: c["period"].as_u64().unwrap_or(0) as u32,
                    count: c["count"].as_u64().unwrap_or(0) as u32,
                    total: drops(&total)?,
                },
            );
        }
        for tag in v["frozen"].as_array().into_iter().flatten() {
            let tag = tag
                .as_u64()
                .context("a freeze switch is named by its rule tag")?;
            state.frozen.insert(tag as u8);
        }
        for a in v["approvals"].as_array().into_iter().flatten() {
            let tag = a["tag"].as_u64().context("an approval needs a tag")? as u8;
            let amount = text_of(&a["amount"]).unwrap_or_else(|| "0".into());
            state.approvals.insert(
                (tag, address(&a["account"], "an approval's account")?),
                if a["issued"] == true {
                    xfl(&amount)?
                } else {
                    drops(&amount)?
                },
            );
        }
        Ok(state)
    }

    pub fn to_json(&self) -> Value {
        let lists: serde_json::Map<String, Value> = self
            .lists
            .iter()
            .map(|(tag, set)| {
                let entries: Vec<String> = set.iter().map(xrpl::encode_address).collect();
                (tag.to_string(), json!(entries))
            })
            .collect();
        let counters: Vec<Value> = self
            .counters
            .iter()
            .map(|((tag, account), c)| {
                json!({
                    "tag": tag,
                    "account": if *account == [0; 20] {
                        String::new()
                    } else {
                        xrpl::encode_address(account)
                    },
                    "period": c.period,
                    "count": c.count,
                    "total": xah_text(c.total),
                })
            })
            .collect();
        let approvals: Vec<Value> = self
            .approvals
            .iter()
            .map(|((tag, account), amount)| {
                json!({
                    "tag": tag,
                    "account": xrpl::encode_address(account),
                    "amount": approved_text(*amount),
                    "issued": is_xfl(*amount),
                })
            })
            .collect();
        json!({
            "lists": lists,
            "counters": counters,
            "frozen": self.frozen,
            "approvals": approvals,
        })
    }
}

impl Outcome {
    pub fn to_json(&self) -> Value {
        json!({
            "verdict": if self.accept { "accept" } else { "rollback" },
            "code": self.code,
            "message": self.message,
            "rules": self.rules.iter().map(|(tag, outcome, detail)| json!({
                "tag": tag, "outcome": outcome, "detail": detail,
            })).collect::<Vec<_>>(),
        })
    }
}

// -------------------------------------------------------------- simulator

fn fail_message(tag: u8, reason: &str) -> String {
    format!("R{tag}: {reason}")
}

const NOT_ALLOW_LISTED: &str = "counterparty is not on the allow list";
const DENY_LISTED: &str = "counterparty is on the deny list";
const BELOW_MIN: &str = "amount is below the minimum";
const ABOVE_MAX: &str = "amount is above the maximum";
const COUNT_USED: &str = "transaction count for the period is used up";
const VOLUME_USED: &str = "volume for the period is used up";
const ASSET_REFUSED: &str = "asset is not allowed";
const TYPE_REFUSED: &str = "transaction type is not allowed";
const PARTIAL_REFUSED: &str = "partial payments are not allowed";
const FROZEN: &str = "payments are frozen";
const NEEDS_APPROVAL: &str = "payment needs an approval";
const ABOVE_APPROVED: &str = "payment is above the approved amount";
const TYPE_BLOCKED: &str = "transaction type is blocked";
const CROSS_REFUSED: &str = "cross-currency payments are not allowed";

fn missing(field: &Field) -> &'static str {
    match field {
        Field::DestinationTag => "a destination tag is required",
        Field::SourceTag => "a source tag is required",
        Field::InvoiceId => "an invoice ID is required",
        Field::Memo => "a memo is required",
        Field::Param(_) => "a required parameter is missing",
    }
}

fn counter_now(state: &SimState, key: &(u8, AccountId), period: u32) -> Counter {
    match state.counters.get(key) {
        Some(c) if c.period == period => *c,
        _ => Counter {
            period,
            count: 0,
            total: 0,
        },
    }
}

/// What the generated hook does with `tx` when installed on `me`, at ledger
/// time `time` (seconds since 2000). Every rule is evaluated so that the
/// caller can show all of them; the first failure in order decides, as in
/// the hook. State changes only when the transaction is accepted.
pub fn evaluate(
    policy: &Policy,
    me: &AccountId,
    tx: &Tx,
    state: &mut SimState,
    time: u64,
) -> Outcome {
    let done = |accept: bool, code: i64, message: &str| Outcome {
        accept,
        code,
        message: message.to_string(),
        rules: Vec::new(),
    };
    let outgoing = tx.account == *me;

    let exact = |name: &[u8], n: usize| tx.params.get(name).filter(|v| v.len() == n);
    if policy.has_lists() && tx.tt == TT_INVOKE && outgoing {
        if let Some(op) = exact(b"COP", 1) {
            let (Some(list), Some(account)) = (exact(b"CLIST", 1), exact(b"CACC", 20)) else {
                return done(false, 1001, LIST_NEEDS);
            };
            let account: AccountId = account.as_slice().try_into().unwrap();
            let set = state.lists.entry(list[0]).or_default();
            if op[0] == 1 {
                set.insert(account);
            } else {
                set.remove(&account);
            }
            return done(true, 0, LIST_UPDATED);
        }
    }
    if policy.has_freeze() && tx.tt == TT_INVOKE && outgoing {
        if let Some(on) = exact(b"CFRZ", 1) {
            let Some(rule) = exact(b"CLIST", 1) else {
                return done(false, 1004, FREEZE_NEEDS);
            };
            if on[0] == 1 {
                state.frozen.insert(rule[0]);
            } else {
                state.frozen.remove(&rule[0]);
            }
            return done(true, 0, FREEZE_UPDATED);
        }
    }
    let approvers = policy.approvers();
    if !approvers.is_empty() && tx.tt == TT_INVOKE {
        if let Some(rule) = exact(b"CAPR", 1) {
            if !approvers.contains(&(rule[0], tx.account)) {
                return done(false, 1006, NOT_APPROVER);
            }
            let (Some(account), Some(amount)) = (exact(b"CACC", 20), exact(b"CAMT", 8)) else {
                return done(false, 1007, APPROVAL_NEEDS);
            };
            let key = (rule[0], account.as_slice().try_into().unwrap());
            match u64::from_be_bytes(amount.as_slice().try_into().unwrap()) {
                0 => state.approvals.remove(&key),
                drops => state.approvals.insert(key, drops),
            };
            return done(true, 0, APPROVAL_RECORDED);
        }
    }

    let payment = tx.tt == TT_PAYMENT;
    let destination = tx.destination.unwrap_or([0; 20]);
    if payment && !outgoing && destination != *me {
        return done(true, 0, NOT_A_PARTY);
    }
    let party = if outgoing { destination } else { tx.account };
    let amount = if payment { tx.amount.as_ref() } else { None };
    let xah_drops = match amount {
        Some(Amount::Xah(d)) => Some(*d),
        _ => None,
    };
    let asset_of = |a: &Amount| match a {
        Amount::Xah(_) => Asset::Xah,
        Amount::Issued {
            currency, issuer, ..
        } => Asset::Issued {
            currency: *currency,
            issuer: *issuer,
        },
    };

    let currency_of = |a: &Amount| match a {
        Amount::Xah(_) => [0; 20],
        Amount::Issued { currency, .. } => *currency,
    };

    let mut rules = Vec::new();
    let mut writes = Vec::new();
    let mut used = Vec::new();
    let mut first: Option<(i64, String)> = None;
    for rule in &policy.rules {
        let applies = match rule.direction {
            Direction::Both => true,
            Direction::In => !outgoing,
            Direction::Out => outgoing,
        };
        let skip = |why: &str| ("skip", why.to_string());
        let pass = |why: &str| ("pass", why.to_string());
        let fail = |why: &str| ("fail", why.to_string());
        let payment_only = !matches!(rule.kind, Kind::TypeLimit { .. } | Kind::TypeBlock { .. });
        let (outcome, detail) = if !applies {
            skip(if outgoing {
                "applies to incoming only"
            } else {
                "applies to outgoing only"
            })
        } else if payment_only && !payment {
            skip("not a payment")
        } else {
            match &rule.kind {
                Kind::AllowList { .. } => {
                    if state
                        .lists
                        .get(&rule.tag)
                        .is_some_and(|l| l.contains(&party))
                    {
                        pass("counterparty is on the allow list")
                    } else {
                        fail(NOT_ALLOW_LISTED)
                    }
                }
                Kind::DenyList { .. } => {
                    if state
                        .lists
                        .get(&rule.tag)
                        .is_some_and(|l| l.contains(&party))
                    {
                        fail(DENY_LISTED)
                    } else {
                        pass("counterparty is not on the deny list")
                    }
                }
                Kind::AmountLimit { asset, min, max } => match amount {
                    Some(a) if asset_of(a) == *asset => {
                        let value = match a {
                            Amount::Xah(d) => *d,
                            Amount::Issued { value, .. } => *value,
                        };
                        if min.is_some_and(|m| value < m) {
                            fail(BELOW_MIN)
                        } else if max.is_some_and(|m| value > m) {
                            fail(ABOVE_MAX)
                        } else {
                            pass("amount is within the limits")
                        }
                    }
                    _ => skip("payment is in another asset"),
                },
                Kind::VolumeLimit {
                    period,
                    per_counterparty,
                    max_total,
                    max_count,
                } => {
                    let key = (rule.tag, if *per_counterparty { party } else { [0; 20] });
                    let now = (time / period) as u32;
                    let mut c = counter_now(state, &key, now);
                    c.count = c.count.saturating_add(1);
                    c.total = c.total.saturating_add(xah_drops.unwrap_or(0));
                    if max_count.is_some_and(|m| c.count > m) {
                        fail(COUNT_USED)
                    } else if max_total.is_some_and(|m| c.total > m) {
                        fail(VOLUME_USED)
                    } else {
                        writes.push((key, c));
                        pass(&format!(
                            "{} in the period, {} XAH in total",
                            c.count,
                            xah_text(c.total)
                        ))
                    }
                }
                Kind::AssetLimit { allowed } => match amount {
                    Some(a) if allowed.contains(&asset_of(a)) => pass("asset is allowed"),
                    _ => fail(ASSET_REFUSED),
                },
                Kind::TypeLimit { allowed } => {
                    if allowed.contains(&tx.tt) {
                        pass("transaction type is allowed")
                    } else {
                        fail(TYPE_REFUSED)
                    }
                }
                Kind::RequiredField { field, above } => {
                    let due = match above {
                        None => true,
                        Some(threshold) => xah_drops.is_some_and(|d| d >= *threshold),
                    };
                    let present = match field {
                        Field::DestinationTag => tx.destination_tag.is_some(),
                        Field::SourceTag => tx.source_tag.is_some(),
                        Field::InvoiceId => tx.invoice_id.is_some(),
                        Field::Memo => tx.memo.is_some(),
                        Field::Param(name) => tx.params.contains_key(name),
                    };
                    if !due {
                        skip("amount is below the threshold")
                    } else if present {
                        pass("field is present")
                    } else {
                        fail(missing(field))
                    }
                }
                Kind::NoPartial => {
                    if tx.flags & TF_PARTIAL_PAYMENT != 0 {
                        fail(PARTIAL_REFUSED)
                    } else {
                        pass("not a partial payment")
                    }
                }
                Kind::Freeze { .. } => {
                    if state.frozen.contains(&rule.tag) {
                        fail(FROZEN)
                    } else {
                        pass("the freeze switch is off")
                    }
                }
                Kind::Approval { asset, above, .. } => match amount {
                    Some(a) if asset_of(a) == *asset => {
                        let value = match a {
                            Amount::Xah(d) => *d,
                            Amount::Issued { value, .. } => *value,
                        };
                        if value < *above {
                            skip("amount is below the approval threshold")
                        } else {
                            match state.approvals.get(&(rule.tag, party)) {
                                None => fail(NEEDS_APPROVAL),
                                Some(approved) if value > *approved => fail(ABOVE_APPROVED),
                                Some(_) => {
                                    used.push((rule.tag, party));
                                    pass("the payment was approved")
                                }
                            }
                        }
                    }
                    _ => skip("payment is in another asset"),
                },
                Kind::TypeBlock { blocked } => {
                    if blocked.contains(&tx.tt) {
                        fail(TYPE_BLOCKED)
                    } else {
                        pass("transaction type is not blocked")
                    }
                }
                Kind::NoCross => {
                    let delivered = amount.map(currency_of);
                    if tx.send_max.is_some() && tx.send_max != delivered {
                        fail(CROSS_REFUSED)
                    } else {
                        pass("spends the currency it delivers")
                    }
                }
            }
        };
        if outcome == "fail" && first.is_none() {
            first = Some((rule.tag as i64, fail_message(rule.tag, &detail)));
        }
        rules.push((rule.tag, outcome, detail));
    }
    match first {
        Some((code, message)) => Outcome {
            accept: false,
            code,
            message,
            rules,
        },
        None => {
            state.counters.extend(writes);
            for key in used {
                state.approvals.remove(&key);
            }
            Outcome {
                accept: true,
                code: 0,
                message: PASSED.into(),
                rules,
            }
        }
    }
}

// -------------------------------------------------------------- generator

fn bytes(b: &[u8]) -> String {
    let items: Vec<String> = b.iter().map(|x| format!("0x{x:02X}")).collect();
    format!("[{}]", items.join(", "))
}

fn describe(rule: &Rule) -> String {
    let direction = match rule.direction {
        Direction::In => "incoming",
        Direction::Out => "outgoing",
        Direction::Both => "incoming and outgoing",
    };
    let asset_text = |a: &Asset| match a {
        Asset::Xah => "XAH".to_string(),
        Asset::Issued { currency, issuer } => format!(
            "{} issued by {}",
            currency_text(currency),
            xrpl::encode_address(issuer)
        ),
    };
    let what = match &rule.kind {
        Kind::AllowList { .. } => "the counterparty must be on the allow list".to_string(),
        Kind::DenyList { .. } => "the counterparty must not be on the deny list".to_string(),
        Kind::AmountLimit { asset, min, max } => {
            let show = |v: u64| match asset {
                Asset::Xah => xah_text(v),
                _ => xfl_text(v),
            };
            format!(
                "a payment in {} is{}{}",
                asset_text(asset),
                min.map(|m| format!(" at least {}", show(m)))
                    .unwrap_or_default(),
                max.map(|m| format!(" at most {}", show(m)))
                    .unwrap_or_default(),
            )
        }
        Kind::VolumeLimit {
            period,
            per_counterparty,
            max_total,
            max_count,
        } => format!(
            "per {}{}:{}{}",
            match period {
                3_600 => "hour",
                86_400 => "day",
                _ => "week",
            },
            if *per_counterparty {
                " and counterparty"
            } else {
                ""
            },
            max_count
                .map(|m| format!(" at most {m} payments"))
                .unwrap_or_default(),
            max_total
                .map(|m| format!(" at most {} XAH", xah_text(m)))
                .unwrap_or_default(),
        ),
        Kind::AssetLimit { allowed } => format!(
            "payments only in {}",
            allowed
                .iter()
                .map(asset_text)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Kind::TypeLimit { allowed } => format!(
            "transactions only of type {}",
            allowed
                .iter()
                .map(|t| type_name(*t))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Kind::RequiredField { field, above } => format!(
            "{}{}",
            missing(field),
            above
                .map(|a| format!(" from {} XAH", xah_text(a)))
                .unwrap_or_default()
        ),
        Kind::NoPartial => "no partial payments".to_string(),
        Kind::Freeze { .. } => "no payments while the freeze switch is on".to_string(),
        Kind::Approval {
            approver,
            asset,
            above,
        } => format!(
            "a payment from {} {} needs an approval by {}",
            approved_text(*above),
            asset_label(asset),
            xrpl::encode_address(approver)
        ),
        Kind::TypeBlock { blocked } => format!(
            "no transactions of type {}",
            blocked
                .iter()
                .map(|t| type_name(*t))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Kind::NoCross => "no cross-currency payments".to_string(),
    };
    format!("R{} ({direction}): {what}", rule.tag)
}

/// The Rust source of the hook that enforces `policy`.
pub fn source(policy: &Policy) -> String {
    let mut s = String::new();
    let name: String = policy
        .name
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let _ = writeln!(s, "//! Compliance policy: {name}");
    let _ = writeln!(s, "//!");
    let _ = writeln!(
        s,
        "//! Generated by the compliance builder. Do not edit: change the policy\n//! and generate again. A rule that fails rolls the transaction back with\n//! the rule's number as the return code."
    );
    let _ = writeln!(s, "//!");
    for rule in &policy.rules {
        let _ = writeln!(s, "//! - {}", describe(rule));
    }
    s.push_str(
        "#![no_std]\n#![allow(unused)]\n\nuse hooks_rs_next::prelude::*;\n\n\
         #[no_mangle]\npub extern \"C\" fn hook(_: u32) -> i64 {\n    guard!(1);\n\n    \
         hook_account!(me);\n    otxn_account!(sender);\n    \
         let tt = otxn::txn_type().unwrap_or(u32::MAX);\n    let outgoing = eq20(me, sender);\n",
    );
    if policy.has_lists() {
        let _ = write!(
            s,
            r#"
    // List maintenance: an Invoke from this account with COP, CLIST and CACC.
    if tt == tt::INVOKE && outgoing {{
        let mut op = Slot::<1>::uninit();
        if let Some(op) = otxn::param_exact(b"COP", &mut op) {{
            let mut list = Slot::<1>::uninit();
            let mut account = Slot::<20>::uninit();
            let list = otxn::param_exact(b"CLIST", &mut list);
            let account = otxn::param_exact(b"CACC", &mut account);
            let (Some(list), Some(account)) = (list, account) else {{
                rollback(b"{LIST_NEEDS}", 1001)
            }};
            let mut key = [0u8; 32];
            key[0] = b'L';
            key[1] = list[0];
            key[12..].copy_from_slice(account);
            if op[0] == 1 {{
                if state::set(&key, &[1]).is_err() {{
                    rollback(b"{LIST_FAILED}", 1002)
                }}
            }} else {{
                let _ = state::delete(&key);
            }}
            accept(b"{LIST_UPDATED}", 0)
        }}
    }}
"#
        );
    }
    if policy.has_freeze() {
        let _ = write!(
            s,
            r#"
    // Freeze switches: an Invoke from this account with CFRZ and CLIST.
    if tt == tt::INVOKE && outgoing {{
        let mut on = Slot::<1>::uninit();
        if let Some(on) = otxn::param_exact(b"CFRZ", &mut on) {{
            let mut rule = Slot::<1>::uninit();
            let Some(rule) = otxn::param_exact(b"CLIST", &mut rule) else {{
                rollback(b"{FREEZE_NEEDS}", 1004)
            }};
            let mut key = [0u8; 32];
            key[0] = b'F';
            key[1] = rule[0];
            if on[0] == 1 {{
                if state::set(&key, &[1]).is_err() {{
                    rollback(b"{FREEZE_FAILED}", 1005)
                }}
            }} else {{
                let _ = state::delete(&key);
            }}
            accept(b"{FREEZE_UPDATED}", 0)
        }}
    }}
"#
        );
    }
    let approvers = policy.approvers();
    if !approvers.is_empty() {
        let is_approver = approvers
            .iter()
            .map(|(tag, approver)| {
                format!("(rule[0] == {tag} && eq20(sender, &{}))", bytes(approver))
            })
            .collect::<Vec<_>>()
            .join("\n                || ");
        let _ = write!(
            s,
            r#"
    // Approvals: an Invoke from a rule's approver with CAPR, CACC and CAMT.
    if tt == tt::INVOKE {{
        let mut rule = Slot::<1>::uninit();
        if let Some(rule) = otxn::param_exact(b"CAPR", &mut rule) {{
            let approver = {is_approver};
            if !approver {{
                rollback(b"{NOT_APPROVER}", 1006)
            }}
            let mut account = Slot::<20>::uninit();
            let mut approved = Slot::<8>::uninit();
            let account = otxn::param_exact(b"CACC", &mut account);
            let approved = otxn::param_exact(b"CAMT", &mut approved);
            let (Some(account), Some(approved)) = (account, approved) else {{
                rollback(b"{APPROVAL_NEEDS}", 1007)
            }};
            let mut key = [0u8; 32];
            key[0] = b'A';
            key[1] = rule[0];
            key[12..].copy_from_slice(account);
            if u64::from_be_bytes(*approved) == 0 {{
                let _ = state::delete(&key);
            }} else if state::set(&key, approved).is_err() {{
                rollback(b"{APPROVAL_FAILED}", 1008)
            }}
            accept(b"{APPROVAL_RECORDED}", 0)
        }}
    }}
"#
        );
    }
    let _ = write!(
        s,
        r#"
    let payment = tt == tt::PAYMENT;
    let mut destination = [0u8; 20];
    let amount = buffer!(48);
    let mut amount_len = 0usize;
    if payment {{
        let _ = otxn::field(sf::Destination, &mut destination);
        if !outgoing && !eq20(&destination, me) {{
            accept(b"{NOT_A_PARTY}", 0)
        }}
        amount_len = otxn::field(sf::Amount, &mut amount[..]).unwrap_or(0);
    }}
    // The other side of the payment.
    let party: &AccountId = if outgoing {{ &destination }} else {{ sender }};
    let xah = amount_len == 8;
    let issued = amount_len == 48;
    let head = u64::from_be_bytes([
        amount[0], amount[1], amount[2], amount[3], amount[4], amount[5], amount[6], amount[7],
    ]);
    // Drops for XAH; for an issued amount, its value as an XFL. Positive
    // XFLs order as integers.
    let value = head & if xah {{ 0x3FFF_FFFF_FFFF_FFFF }} else {{ 0x7FFF_FFFF_FFFF_FFFF }};
    let currency: &AccountId = unsafe {{ &*(amount.as_ptr().add(8) as *const AccountId) }};
    let issuer: &AccountId = unsafe {{ &*(amount.as_ptr().add(28) as *const AccountId) }};

    let (code, message): (i64, &[u8]) = 'run: {{
"#
    );
    for rule in &policy.rules {
        let tag = rule.tag;
        let stop =
            |reason: &str| format!("break 'run ({tag}, b\"{}\");", fail_message(tag, reason));
        let payment_only = !matches!(rule.kind, Kind::TypeLimit { .. } | Kind::TypeBlock { .. });
        let mut guard = Vec::new();
        if payment_only {
            guard.push("payment");
        }
        match rule.direction {
            Direction::In => guard.push("!outgoing"),
            Direction::Out => guard.push("outgoing"),
            Direction::Both => {}
        }
        let guard = if guard.is_empty() {
            "true".to_string()
        } else {
            guard.join(" && ")
        };
        let is_asset = |a: &Asset| match a {
            Asset::Xah => "xah".to_string(),
            Asset::Issued { currency, issuer } => format!(
                "(issued && eq20(currency, &{}) && eq20(issuer, &{}))",
                bytes(currency),
                bytes(issuer)
            ),
        };
        let list_key = format!(
            "let mut key = [0u8; 32];\n            key[0] = b'L';\n            key[1] = {tag};\n            key[12..].copy_from_slice(party);\n            let mut flag = [0u8; 1];\n            let listed = state::get(&key, &mut flag).is_ok();"
        );
        let body = match &rule.kind {
            Kind::AllowList { .. } => format!(
                "{list_key}\n            if !listed {{\n                {}\n            }}",
                stop(NOT_ALLOW_LISTED)
            ),
            Kind::DenyList { .. } => format!(
                "{list_key}\n            if listed {{\n                {}\n            }}",
                stop(DENY_LISTED)
            ),
            Kind::AmountLimit { asset, min, max } => {
                let mut b = format!("if {} {{\n", is_asset(asset));
                if let Some(min) = min {
                    let _ = writeln!(
                        b,
                        "                if value < {min} {{\n                    {}\n                }}",
                        stop(BELOW_MIN)
                    );
                }
                if let Some(max) = max {
                    let _ = writeln!(
                        b,
                        "                if value > {max} {{\n                    {}\n                }}",
                        stop(ABOVE_MAX)
                    );
                }
                b.push_str("            }");
                b
            }
            Kind::VolumeLimit {
                period,
                per_counterparty,
                max_total,
                max_count,
            } => {
                let mut b = format!(
                    "let mut key = [0u8; 32];\n            key[0] = b'V';\n            key[1] = {tag};\n"
                );
                if *per_counterparty {
                    b.push_str("            key[12..].copy_from_slice(party);\n");
                }
                let _ = write!(
                    b,
                    "            let mut record = [0u8; 16];\n            \
                     let _ = state::get(&key, &mut record);\n            \
                     let period = (ledger::last_time().unwrap_or(0) as u64 / {period}) as u32;\n            \
                     let mut count = u32::from_be_bytes([record[4], record[5], record[6], record[7]]);\n            \
                     let mut total = u64::from_be_bytes([\n                \
                     record[8], record[9], record[10], record[11], record[12], record[13], record[14],\n                \
                     record[15],\n            ]);\n            \
                     if u32::from_be_bytes([record[0], record[1], record[2], record[3]]) != period {{\n                \
                     count = 0;\n                total = 0;\n            }}\n            \
                     count = count.saturating_add(1);\n            \
                     if xah {{\n                total = total.saturating_add(value);\n            }}\n"
                );
                if let Some(max) = max_count {
                    let _ = writeln!(
                        b,
                        "            if count > {max} {{\n                {}\n            }}",
                        stop(COUNT_USED)
                    );
                }
                if let Some(max) = max_total {
                    let _ = writeln!(
                        b,
                        "            if total > {max} {{\n                {}\n            }}",
                        stop(VOLUME_USED)
                    );
                }
                let _ = write!(
                    b,
                    "            record[..4].copy_from_slice(&period.to_be_bytes());\n            \
                     record[4..8].copy_from_slice(&count.to_be_bytes());\n            \
                     record[8..].copy_from_slice(&total.to_be_bytes());\n            \
                     if state::set(&key, &record).is_err() {{\n                \
                     break 'run (1003, b\"{VOLUME_FAILED}\");\n            }}"
                );
                b
            }
            Kind::AssetLimit { allowed } => format!(
                "if !({}) {{\n                {}\n            }}",
                allowed
                    .iter()
                    .map(is_asset)
                    .collect::<Vec<_>>()
                    .join(" || "),
                stop(ASSET_REFUSED)
            ),
            Kind::TypeLimit { allowed } => {
                let mask = |base: u32| -> u64 {
                    allowed
                        .iter()
                        .filter(|t| (base..base + 64).contains(*t))
                        .fold(0, |m, t| m | 1 << (t - base))
                };
                format!(
                    "let allowed = (tt < 64 && ({:#X}u64 >> tt) & 1 == 1)\n                \
                     || (tt >= 64 && tt < 128 && ({:#X}u64 >> (tt - 64)) & 1 == 1);\n            \
                     if !allowed {{\n                {}\n            }}",
                    mask(0),
                    mask(64),
                    stop(TYPE_REFUSED)
                )
            }
            Kind::RequiredField { field, above } => {
                let read = match field {
                    Field::DestinationTag => {
                        "let mut field = [0u8; 4];\n                let present = matches!(otxn::field(sf::DestinationTag, &mut field), Ok(4));".to_string()
                    }
                    Field::SourceTag => {
                        "let mut field = [0u8; 4];\n                let present = matches!(otxn::field(sf::SourceTag, &mut field), Ok(4));".to_string()
                    }
                    Field::InvoiceId => {
                        "let mut field = [0u8; 32];\n                let present = matches!(otxn::field(sf::InvoiceID, &mut field), Ok(32));".to_string()
                    }
                    // The buffer need not hold the memos: any answer other
                    // than "does not exist" means the field is there.
                    Field::Memo => {
                        "let mut field = [0u8; 1];\n                let present = otxn::field(sf::Memos, &mut field) != Err(Error::DOESNT_EXIST);".to_string()
                    }
                    Field::Param(name) => format!(
                        "let field = buffer!(256);\n                let present = otxn::param(&{}, &mut field[..]).is_ok();",
                        bytes(name)
                    ),
                };
                let due = match above {
                    Some(threshold) => format!("xah && value >= {threshold}"),
                    None => "true".to_string(),
                };
                format!(
                    "if {due} {{\n                {read}\n                if !present {{\n                    {}\n                }}\n            }}",
                    stop(missing(field))
                )
            }
            Kind::NoPartial => format!(
                "let mut flags = [0u8; 4];\n            \
                 let _ = otxn::field(sf::Flags, &mut flags);\n            \
                 if u32::from_be_bytes(flags) & {TF_PARTIAL_PAYMENT:#010X} != 0 {{\n                {}\n            }}",
                stop(PARTIAL_REFUSED)
            ),
            Kind::Freeze { .. } => format!(
                "let mut key = [0u8; 32];\n            key[0] = b'F';\n            key[1] = {tag};\n            \
                 let mut flag = [0u8; 1];\n            \
                 if state::get(&key, &mut flag).is_ok() {{\n                {}\n            }}",
                stop(FROZEN)
            ),
            Kind::Approval { asset, above, .. } => format!(
                "if {} && value >= {above} {{\n                \
                 let mut key = [0u8; 32];\n                key[0] = b'A';\n                key[1] = {tag};\n                \
                 key[12..].copy_from_slice(party);\n                \
                 let mut approved = [0u8; 8];\n                \
                 if state::get(&key, &mut approved).is_err() {{\n                    {}\n                }}\n                \
                 if value > u64::from_be_bytes(approved) {{\n                    {}\n                }}\n                \
                 // An approval covers one payment.\n                \
                 let _ = state::delete(&key);\n            }}",
                is_asset(asset),
                stop(NEEDS_APPROVAL),
                stop(ABOVE_APPROVED)
            ),
            Kind::TypeBlock { blocked } => {
                let mask = |base: u32| -> u64 {
                    blocked
                        .iter()
                        .filter(|t| (base..base + 64).contains(*t))
                        .fold(0, |m, t| m | 1 << (t - base))
                };
                format!(
                    "let blocked = (tt < 64 && ({:#X}u64 >> tt) & 1 == 1)\n                \
                     || (tt >= 64 && tt < 128 && ({:#X}u64 >> (tt - 64)) & 1 == 1);\n            \
                     if blocked {{\n                {}\n            }}",
                    mask(0),
                    mask(64),
                    stop(TYPE_BLOCKED)
                )
            }
            // SendMax in the currency of the amount only covers transfer
            // fees; in any other currency the payment converts.
            Kind::NoCross => format!(
                "let spent = buffer!(48);\n            \
                 let spent_len = otxn::field(sf::SendMax, &mut spent[..]).unwrap_or(0);\n            \
                 let spent_currency: &AccountId = unsafe {{ &*(spent.as_ptr().add(8) as *const AccountId) }};\n            \
                 if (spent_len == 8 && !xah)\n                \
                 || (spent_len == 48 && (xah || !eq20(spent_currency, currency)))\n            {{\n                {}\n            }}",
                stop(CROSS_REFUSED)
            ),
        };
        let _ = write!(
            s,
            "        // {}\n        if {guard} {{\n            {body}\n        }}\n",
            describe(rule)
        );
    }
    let _ = write!(
        s,
        "        (0, b\"{PASSED}\")\n    }};\n    if code == 0 {{\n        accept(message, 0)\n    }}\n    rollback(message, code)\n}}\n"
    );
    s
}

// ------------------------------------------------------------- test cases

struct Case {
    label: String,
    target: Option<u8>,
    /// Membership of the counterparty in each list before the transaction.
    setup: Vec<(u8, bool)>,
    /// The freeze rule whose switch is on for this transaction.
    frozen: Option<u8>,
    /// The approval rule whose approval is withheld.
    unapproved: Option<u8>,
    tx: Tx,
    /// Why the case cannot be sent on a test ledger by this tool.
    local_only: Option<&'static str>,
}

const ISSUED_ONLY_LOCAL: &str = "issued-currency payments are simulated only";
const TYPE_ONLY_LOCAL: &str = "this tool cannot send that transaction type";
const PARTIAL_ONLY_LOCAL: &str = "the ledger refuses a partial XAH payment before hooks run";
const LARGE_ONLY_LOCAL: &str = "the amount is more than a test account holds";
const CROSS_ONLY_LOCAL: &str = "cross-currency payments are simulated only";
const APPROVER_ONLY_LOCAL: &str = "the approver is not one of the two test accounts";

/// An Invoke that maintains the hook's state.
fn invoke(from: &AccountId, to: Option<&AccountId>, params: &[(&[u8], Vec<u8>)]) -> Tx {
    Tx {
        tt: TT_INVOKE,
        account: *from,
        destination: to.copied(),
        amount: None,
        destination_tag: None,
        source_tag: None,
        invoice_id: None,
        memo: None,
        send_max: None,
        flags: 0,
        params: params
            .iter()
            .map(|(name, value)| (name.to_vec(), value.clone()))
            .collect(),
    }
}

/// Test transactions that exercise every rule of the policy, with what the
/// simulator predicts for each, run in order from empty state. With
/// `ledger_only`, only the cases this tool can send on a test ledger.
pub fn cases(
    policy: &Policy,
    me: &AccountId,
    counterparty: &AccountId,
    time: u64,
    ledger_only: bool,
    issued_on_ledger: bool,
) -> Value {
    let applies = |rule: &Rule, out: bool| match rule.direction {
        Direction::Both => true,
        Direction::In => !out,
        Direction::Out => out,
    };
    let baseline = |out: bool| -> Case {
        let rules: Vec<&Rule> = policy.rules.iter().filter(|r| applies(r, out)).collect();
        // An asset every asset rule accepts: XAH if possible.
        let mut asset = Asset::Xah;
        for rule in &rules {
            if let Kind::AssetLimit { allowed } = &rule.kind {
                if !allowed.contains(&asset) {
                    asset = allowed[0].clone();
                }
            }
        }
        let (mut low, mut high) = match asset {
            Asset::Xah => (1_000_000, u64::MAX),
            _ => (xfl("1").unwrap(), u64::MAX),
        };
        let mut bounded = false;
        for rule in &rules {
            if let Kind::AmountLimit { asset: a, min, max } = &rule.kind {
                if *a == asset {
                    if let Some(min) = min {
                        low = if bounded { low.max(*min) } else { *min };
                        bounded = true;
                    }
                    high = high.min(max.unwrap_or(u64::MAX));
                }
            }
        }
        let value = low.min(high).max(1);
        let mut tx = Tx {
            tt: TT_PAYMENT,
            account: if out { *me } else { *counterparty },
            destination: Some(if out { *counterparty } else { *me }),
            amount: Some(match &asset {
                Asset::Xah => Amount::Xah(value),
                Asset::Issued { currency, issuer } => Amount::Issued {
                    value,
                    currency: *currency,
                    issuer: *issuer,
                },
            }),
            destination_tag: None,
            source_tag: None,
            invoice_id: None,
            memo: None,
            send_max: None,
            flags: 0,
            params: BTreeMap::new(),
        };
        for rule in &rules {
            if let Kind::RequiredField { field, .. } = &rule.kind {
                match field {
                    Field::DestinationTag => tx.destination_tag = Some(1),
                    Field::SourceTag => tx.source_tag = Some(1),
                    Field::InvoiceId => tx.invoice_id = Some(format!("{:064X}", 1)),
                    Field::Memo => tx.memo = Some(b"test".to_vec()),
                    Field::Param(name) => {
                        tx.params.insert(name.clone(), vec![1]);
                    }
                }
            }
        }
        let setup = policy
            .rules
            .iter()
            .filter_map(|r| match r.kind {
                Kind::AllowList { .. } => Some((r.tag, true)),
                Kind::DenyList { .. } => Some((r.tag, false)),
                _ => None,
            })
            .collect();
        Case {
            label: format!(
                "Compliant {} payment",
                if out { "outgoing" } else { "incoming" }
            ),
            target: None,
            setup,
            frozen: None,
            unapproved: None,
            local_only: match asset {
                Asset::Xah => None,
                _ => Some(ISSUED_ONLY_LOCAL),
            },
            tx,
        }
    };
    let mut list: Vec<Case> = Vec::new();
    for out in [false, true] {
        if policy.rules.iter().any(|r| applies(r, out)) {
            list.push(baseline(out));
        }
    }
    for rule in &policy.rules {
        let out = rule.direction == Direction::Out;
        let tag = rule.tag;
        let mut case = baseline(out);
        case.target = Some(tag);
        let mut push = |mut case: Case, label: &str| {
            case.label = format!("R{tag}: {label}");
            list.push(case);
        };
        match &rule.kind {
            Kind::AllowList { .. } => {
                for entry in &mut case.setup {
                    if entry.0 == tag {
                        entry.1 = false;
                    }
                }
                push(case, "counterparty not on the allow list");
            }
            Kind::DenyList { .. } => {
                for entry in &mut case.setup {
                    if entry.0 == tag {
                        entry.1 = true;
                    }
                }
                push(case, "counterparty on the deny list");
            }
            Kind::AmountLimit { asset, min, max } => {
                let amount = |value: u64| match asset {
                    Asset::Xah => Amount::Xah(value),
                    Asset::Issued { currency, issuer } => Amount::Issued {
                        value,
                        currency: *currency,
                        issuer: *issuer,
                    },
                };
                let local = match asset {
                    Asset::Xah => None,
                    _ => Some(ISSUED_ONLY_LOCAL),
                };
                // One step below or above, in drops or in the last digit.
                let step = |value: u64, up: bool| match asset {
                    Asset::Xah => Some(if up {
                        value.checked_add(1)?
                    } else {
                        value.checked_sub(1)?
                    })
                    .filter(|v| *v > 0),
                    _ => {
                        let (m, e) = xfl_parts(value);
                        if value == 0 {
                            None
                        } else if up {
                            Some(if m + 1 < 10_000_000_000_000_000 {
                                xfl_from_parts(m + 1, e)
                            } else {
                                xfl_from_parts(1_000_000_000_000_000, e + 1)
                            })
                        } else {
                            Some(if m > 1_000_000_000_000_000 {
                                xfl_from_parts(m - 1, e)
                            } else {
                                xfl_from_parts(9_999_999_999_999_999, e - 1)
                            })
                        }
                    }
                };
                if let Some(value) = min.and_then(|m| step(m, false)) {
                    let mut c = baseline(out);
                    c.target = Some(tag);
                    c.tx.amount = Some(amount(value));
                    c.local_only = local;
                    push(c, "amount just below the minimum");
                }
                if let Some(value) = max.and_then(|m| step(m, true)) {
                    case.tx.amount = Some(amount(value));
                    case.local_only = local.or(match asset {
                        Asset::Xah if value > 100_000_000 => Some(LARGE_ONLY_LOCAL),
                        _ => None,
                    });
                    push(case, "amount just above the maximum");
                }
            }
            Kind::AssetLimit { allowed } => {
                if !allowed.contains(&Asset::Xah) {
                    case.tx.amount = Some(Amount::Xah(1_000_000));
                    case.local_only = None;
                } else {
                    case.tx.amount = Some(Amount::Issued {
                        value: xfl("1").unwrap(),
                        currency: xrpl::currency_code("ZZZ").unwrap(),
                        issuer: *counterparty,
                    });
                    case.local_only = Some(ISSUED_ONLY_LOCAL);
                }
                push(case, "payment in an asset that is not allowed");
            }
            Kind::TypeLimit { allowed } => {
                let pick = [TT_INVOKE, 20, 3, 7]
                    .into_iter()
                    .find(|t| !allowed.contains(t));
                if let Some(tt) = pick {
                    case.tx.tt = tt;
                    case.tx.amount = None;
                    case.tx.memo = None;
                    if tt != TT_INVOKE {
                        case.tx.destination = None;
                        case.local_only = Some(TYPE_ONLY_LOCAL);
                    } else {
                        case.local_only = None;
                    }
                    push(case, &format!("a transaction of type {}", type_name(tt)));
                }
            }
            Kind::RequiredField { field, above } => {
                match field {
                    Field::DestinationTag => case.tx.destination_tag = None,
                    Field::SourceTag => case.tx.source_tag = None,
                    Field::InvoiceId => case.tx.invoice_id = None,
                    Field::Memo => case.tx.memo = None,
                    Field::Param(name) => {
                        case.tx.params.remove(name);
                    }
                }
                if let (Some(threshold), Some(Amount::Xah(d))) = (above, &mut case.tx.amount) {
                    *d = (*d).max(*threshold);
                    if *d > 100_000_000 {
                        case.local_only = Some(LARGE_ONLY_LOCAL);
                    }
                }
                push(case, "payment without the required field");
            }
            Kind::NoPartial => {
                case.tx.flags |= TF_PARTIAL_PAYMENT;
                case.local_only = Some(PARTIAL_ONLY_LOCAL);
                push(case, "partial payment");
            }
            Kind::Freeze { .. } => {
                case.frozen = Some(tag);
                push(case, "payment while the freeze switch is on");
            }
            Kind::Approval { asset, above, .. } => {
                // A payment in the rule's asset, at the threshold or at the
                // compliant amount if that is larger.
                let (amount, local) = match (asset, &case.tx.amount) {
                    (Asset::Xah, Some(Amount::Xah(d))) => {
                        let value = (*d).max(*above);
                        let large = (value > 100_000_000).then_some(LARGE_ONLY_LOCAL);
                        (Amount::Xah(value), case.local_only.or(large))
                    }
                    (Asset::Xah, _) => (
                        Amount::Xah(*above),
                        (*above > 100_000_000).then_some(LARGE_ONLY_LOCAL),
                    ),
                    (Asset::Issued { currency, issuer }, held) => {
                        let value = match held {
                            Some(Amount::Issued {
                                value,
                                currency: c,
                                issuer: i,
                            }) if c == currency && i == issuer => (*value).max(*above),
                            _ => *above,
                        };
                        (
                            Amount::Issued {
                                value,
                                currency: *currency,
                                issuer: *issuer,
                            },
                            Some(ISSUED_ONLY_LOCAL),
                        )
                    }
                };
                let mut approved = baseline(out);
                approved.target = Some(tag);
                approved.tx.amount = Some(amount.clone());
                approved.local_only = local;
                case.tx.amount = Some(amount);
                case.local_only = local;
                case.unapproved = Some(tag);
                push(case, "payment without an approval");
                push(approved, "approved payment");
            }
            Kind::TypeBlock { blocked } => {
                if blocked.contains(&TT_INVOKE) {
                    case.tx.tt = TT_INVOKE;
                    case.tx.amount = None;
                    case.tx.memo = None;
                    case.local_only = None;
                } else if !blocked.contains(&TT_PAYMENT) {
                    case.tx.tt = blocked[0];
                    case.tx.amount = None;
                    case.tx.memo = None;
                    case.tx.destination = None;
                    case.local_only = Some(TYPE_ONLY_LOCAL);
                }
                let name = type_name(case.tx.tt);
                push(case, &format!("a transaction of type {name}"));
            }
            Kind::NoCross => {
                case.tx.send_max = Some(match case.tx.amount {
                    Some(Amount::Xah(_)) => xrpl::currency_code("ZZZ").unwrap(),
                    _ => [0; 20],
                });
                case.local_only = Some(CROSS_ONLY_LOCAL);
                push(case, "payment that converts between currencies");
            }
            Kind::VolumeLimit { .. } => {}
        }
    }

    // The approvals a transaction needs, as (rule, approver, drops or XFL).
    let due = |tx: &Tx| -> Vec<(u8, AccountId, u64)> {
        let out = tx.account == *me;
        let (TT_PAYMENT, Some(amount)) = (tx.tt, &tx.amount) else {
            return Vec::new();
        };
        let (paid, value) = match amount {
            Amount::Xah(d) => (Asset::Xah, *d),
            Amount::Issued {
                value,
                currency,
                issuer,
            } => (
                Asset::Issued {
                    currency: *currency,
                    issuer: *issuer,
                },
                *value,
            ),
        };
        policy
            .rules
            .iter()
            .filter(|r| applies(r, out))
            .filter_map(|r| match &r.kind {
                Kind::Approval {
                    approver,
                    asset,
                    above,
                } if *asset == paid && value >= *above => Some((r.tag, *approver, value)),
                _ => None,
            })
            .collect()
    };
    // An approval can be sent on a ledger only by an account with a key.
    let finish = |case: &mut Case| {
        // The counterparty can issue its own currencies on a test ledger.
        let own = matches!(&case.tx.amount, Some(Amount::Issued { issuer, .. }) if issuer == counterparty);
        if issued_on_ledger && own && case.local_only == Some(ISSUED_ONLY_LOCAL) {
            case.local_only = None;
        }
        let stranger = due(&case.tx).iter().any(|(tag, approver, _)| {
            case.unapproved != Some(*tag) && approver != me && approver != counterparty
        });
        if stranger && case.local_only.is_none() {
            case.local_only = Some(APPROVER_ONLY_LOCAL);
        }
    };
    list.iter_mut().for_each(finish);
    if ledger_only {
        list.retain(|c| c.local_only.is_none());
    }

    // Run them in order. Volume cases depend on what has been counted so
    // far, so they are made as the run reaches them.
    let mut state = SimState::default();
    let mut notes: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let run = |case: Case, state: &mut SimState, out: &mut Vec<Value>| -> Outcome {
        // What must be on the ledger before the transaction, as the
        // maintenance transactions that put it there.
        let mut setup: Vec<(String, Tx)> = Vec::new();
        for (tag, present) in &case.setup {
            let listed = state
                .lists
                .get(tag)
                .is_some_and(|l| l.contains(counterparty));
            if listed != *present {
                setup.push((
                    format!(
                        "list R{tag}: counterparty {}",
                        if *present { "added" } else { "removed" }
                    ),
                    invoke(
                        me,
                        None,
                        &[
                            (b"COP", vec![*present as u8]),
                            (b"CLIST", vec![*tag]),
                            (b"CACC", counterparty.to_vec()),
                        ],
                    ),
                ));
            }
        }
        for rule in &policy.rules {
            if !matches!(rule.kind, Kind::Freeze { .. }) {
                continue;
            }
            let on = case.frozen == Some(rule.tag);
            if state.frozen.contains(&rule.tag) != on {
                setup.push((
                    format!(
                        "freeze R{}: switched {}",
                        rule.tag,
                        if on { "on" } else { "off" }
                    ),
                    invoke(
                        me,
                        None,
                        &[(b"CFRZ", vec![on as u8]), (b"CLIST", vec![rule.tag])],
                    ),
                ));
            }
        }
        let party = if case.tx.account == *me {
            case.tx.destination.unwrap_or(*counterparty)
        } else {
            case.tx.account
        };
        for (tag, approver, drops) in due(&case.tx) {
            let open = state.approvals.get(&(tag, party)).copied();
            let want = if case.unapproved == Some(tag) {
                None
            } else {
                Some(drops)
            };
            if open == want {
                continue;
            }
            setup.push((
                match want {
                    Some(d) => format!("approval R{tag}: {} approved", approved_text(d)),
                    None => format!("approval R{tag}: withdrawn"),
                },
                invoke(
                    &approver,
                    Some(me),
                    &[
                        (b"CAPR", vec![tag]),
                        (b"CACC", party.to_vec()),
                        (b"CAMT", want.unwrap_or(0).to_be_bytes().to_vec()),
                    ],
                ),
            ));
        }
        for (_, tx) in &setup {
            evaluate(policy, me, tx, state, time);
        }
        let outcome = evaluate(policy, me, &case.tx, state, time);
        out.push(json!({
            "label": case.label,
            "target": case.target,
            "setup": setup.iter().map(|(label, tx)| json!({
                "label": label, "tx": tx.to_json(),
            })).collect::<Vec<_>>(),
            "tx": case.tx.to_json(),
            "local_only": case.local_only,
            "expected": outcome.to_json(),
        }));
        outcome
    };
    for case in list {
        run(case, &mut state, &mut out);
    }
    for rule in &policy.rules {
        let Kind::VolumeLimit {
            period,
            per_counterparty,
            max_total,
            max_count,
        } = &rule.kind
        else {
            continue;
        };
        let tag = rule.tag;
        let is_out = rule.direction == Direction::Out;
        let failed = |o: &Outcome| o.rules.iter().any(|(t, r, _)| *t == tag && *r == "fail");
        if let Some(max) = max_count {
            let key = (
                tag,
                if *per_counterparty {
                    *counterparty
                } else {
                    [0; 20]
                },
            );
            let used = counter_now(&state, &key, (time / period) as u32).count;
            let needed = max.saturating_sub(used) as usize + 1;
            let mut base = baseline(is_out);
            finish(&mut base);
            if needed > 10 {
                notes.push(format!(
                    "R{tag}: reaching the count limit takes {needed} payments, too many for a test run"
                ));
            } else if let (true, Some(why)) = (ledger_only, base.local_only) {
                notes.push(format!("R{tag}: {why}"));
            } else {
                for n in 1..=needed {
                    let mut case = baseline(is_out);
                    finish(&mut case);
                    case.target = Some(tag);
                    case.label = format!("R{tag}: payment {n} of {needed} towards the count limit");
                    if failed(&run(case, &mut state, &mut out)) {
                        break;
                    }
                }
            }
        }
        if let Some(max) = max_total {
            let key = (
                tag,
                if *per_counterparty {
                    *counterparty
                } else {
                    [0; 20]
                },
            );
            let used = counter_now(&state, &key, (time / period) as u32).total;
            let mut case = baseline(is_out);
            let value = max.saturating_sub(used).saturating_add(1);
            if !matches!(case.tx.amount, Some(Amount::Xah(_))) {
                notes.push(format!(
                    "R{tag}: the volume limit counts XAH, which this policy does not allow"
                ));
                continue;
            }
            case.tx.amount = Some(Amount::Xah(value));
            case.target = Some(tag);
            case.label = format!("R{tag}: payment that exceeds the period's volume");
            if value > 100_000_000 {
                case.local_only = Some(LARGE_ONLY_LOCAL);
            }
            finish(&mut case);
            if let (true, Some(why)) = (ledger_only, case.local_only) {
                notes.push(format!("R{tag}: {why}"));
            } else {
                run(case, &mut state, &mut out);
            }
        }
    }
    // What the run needs of the counterparty's currencies: a trust line
    // per currency that an accepted payment moves, wide enough for all of
    // them, and enough of it on the regulated account to pay out.
    let mut lines: BTreeMap<String, (u128, u128)> = BTreeMap::new();
    let (me_text, issuer_text) = (xrpl::encode_address(me), xrpl::encode_address(counterparty));
    for case in &out {
        let tx = &case["tx"];
        if case["expected"]["verdict"] != "accept" || tx["issuer"] != issuer_text.as_str() {
            continue;
        }
        let (Some(currency), Some(amount)) = (tx["currency"].as_str(), tx["amount"].as_str())
        else {
            continue;
        };
        let whole = amount.split('.').next().unwrap_or("0");
        let units = whole
            .parse::<u128>()
            .unwrap_or(u128::MAX >> 8)
            .saturating_add(1);
        let line = lines.entry(currency.to_string()).or_default();
        line.0 = line.0.saturating_add(units);
        if tx["account"] == me_text.as_str() {
            line.1 = line.1.saturating_add(units);
        }
    }
    // Round numbers, so that they fit an issued amount's 16 digits.
    let round_up = |n: u128| {
        let mut p: u128 = 1;
        while p < n && p < u128::MAX / 10 {
            p *= 10;
        }
        p.to_string()
    };
    let trust: Vec<Value> = lines
        .iter()
        .map(|(currency, (moved, paid_out))| {
            json!({
                "currency": currency,
                "issuer": issuer_text,
                "limit": round_up(moved.saturating_mul(100).max(1_000_000_000)),
                "fund": if *paid_out > 0 { json!(round_up(*paid_out)) } else { Value::Null },
            })
        })
        .collect();
    json!({ "cases": out, "notes": notes, "state": state.to_json(), "trust": trust })
}

// ----------------------------------------------------------- ledger reads

/// A validated transaction, fetched by hash, in the simulator's form.
pub fn replay(rpc_url: &str, hash: &str) -> Result<Value> {
    let hash = hash.trim();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("a transaction hash is 64 hex digits");
    }
    let tx = rpc(rpc_url, "tx", json!({ "transaction": hash }))?;
    // The type's number is the first field of the serialized transaction.
    let binary = rpc(
        rpc_url,
        "tx",
        json!({ "transaction": hash, "binary": true }),
    )
    .ok();
    let from_blob = binary
        .as_ref()
        .and_then(|b| b["tx"].as_str().or(b["tx_blob"].as_str()))
        .and_then(|h| hex::decode(h.get(..6)?).ok())
        .filter(|b| b[0] == 0x12)
        .map(|b| u16::from_be_bytes([b[1], b[2]]) as u32);
    let tt = match from_blob {
        Some(tt) => tt,
        None => type_code(tx["TransactionType"].as_str().unwrap_or(""))?,
    };
    let (amount, currency, issuer) = match &tx["Amount"] {
        Value::String(d) => (
            json!(xah_text(d.parse().context("the amount is not drops")?)),
            json!("XAH"),
            Value::Null,
        ),
        Value::Object(o) => (
            o["value"].clone(),
            o["currency"].clone(),
            o["issuer"].clone(),
        ),
        _ => (Value::Null, Value::Null, Value::Null),
    };
    let params: Vec<Value> = tx["HookParameters"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let p = &p["HookParameter"];
            json!({
                "name": format!("0x{}", p["HookParameterName"].as_str().unwrap_or("")),
                "value": format!("0x{}", p["HookParameterValue"].as_str().unwrap_or("")),
            })
        })
        .collect();
    let normal = json!({
        "type": tt,
        "account": tx["Account"],
        "destination": tx["Destination"],
        "amount": amount,
        "currency": currency,
        "issuer": issuer,
        "destination_tag": tx["DestinationTag"],
        "source_tag": tx["SourceTag"],
        "invoice_id": tx["InvoiceID"],
        "memo": tx["Memos"].as_array().map(|memos| {
            // Present even when the first memo has no data.
            format!("0x{}", memos.first().and_then(|m| m["Memo"]["MemoData"].as_str()).unwrap_or("00"))
        }),
        "send_max_currency": match &tx["SendMax"] {
            Value::String(_) => json!("XAH"),
            Value::Object(o) => o["currency"].clone(),
            _ => Value::Null,
        },
        "flags": tx["Flags"],
        "params": params,
    });
    // Parsing checks it and gives it the simulator's own spelling.
    let parsed = Tx::parse(&normal).context("the transaction cannot be simulated")?;
    Ok(json!({
        "tx": parsed.to_json(),
        "validated": tx["validated"],
        "ledger": tx["ledger_index"],
        "result": tx["meta"]["TransactionResult"],
        "type": tx["TransactionType"],
        "delivered": tx["meta"]["delivered_amount"],
        "fee": tx["Fee"].as_str().and_then(|f| f.parse::<u64>().ok()),
        "date": tx["date"],
    }))
}

/// The lists and volume counters a hook of this module keeps on the ledger.
pub fn ledger_state(rpc_url: &str, account: &str, namespace: &[u8; 32]) -> Result<Value> {
    let result = rpc(
        rpc_url,
        "account_namespace",
        json!({ "account": account, "namespace_id": hex::encode_upper(namespace) }),
    );
    let mut state = SimState::default();
    // An empty namespace is reported as an error by the node.
    let entries = result
        .ok()
        .and_then(|r| r["namespace_entries"].as_array().cloned())
        .unwrap_or_default();
    for e in &entries {
        let key = hex::decode(e["HookStateKey"].as_str().unwrap_or("")).unwrap_or_default();
        let data = hex::decode(e["HookStateData"].as_str().unwrap_or("")).unwrap_or_default();
        if key.len() != 32 {
            continue;
        }
        let account: AccountId = key[12..].try_into().unwrap();
        match key[0] {
            b'L' => {
                state.lists.entry(key[1]).or_default().insert(account);
            }
            b'F' => {
                state.frozen.insert(key[1]);
            }
            b'A' if data.len() == 8 => {
                state.approvals.insert(
                    (key[1], account),
                    u64::from_be_bytes(data[..].try_into().unwrap()),
                );
            }
            b'V' if data.len() == 16 => {
                state.counters.insert(
                    (key[1], account),
                    Counter {
                        period: u32::from_be_bytes(data[..4].try_into().unwrap()),
                        count: u32::from_be_bytes(data[4..8].try_into().unwrap()),
                        total: u64::from_be_bytes(data[8..].try_into().unwrap()),
                    },
                );
            }
            _ => {}
        }
    }
    Ok(state.to_json())
}

/// The Invoke that records an approval under rule `tag` for one payment
/// with `party` of up to `amount`, in the rule's asset. Zero withdraws.
pub fn approval(policy: &Policy, tag: u8, party: &AccountId, amount: &str) -> Result<Value> {
    let (approver, asset) = policy
        .rules
        .iter()
        .find_map(|r| match &r.kind {
            Kind::Approval {
                approver, asset, ..
            } if r.tag == tag => Some((approver, asset)),
            _ => None,
        })
        .with_context(|| format!("R{tag} is not an approval rule"))?;
    let raw = match asset {
        Asset::Xah => drops(amount)?,
        _ => xfl(amount)?,
    };
    Ok(json!({
        "approver": xrpl::encode_address(approver),
        "asset": asset_label(asset),
        "withdraws": raw == 0,
        "params": [
            { "name": "CAPR", "value": format!("0x{tag:02X}") },
            { "name": "CACC", "value": format!("0x{}", hex::encode_upper(party)) },
            { "name": "CAMT", "value": format!("0x{raw:016X}") },
        ],
    }))
}

/// The ledger's fee for a transaction with nothing extra on it, in drops.
const BASE_FEE: u64 = 10;

/// Bytes of hook parameters in a list update: the names `COP`, `CLIST` and
/// `CACC` with values of 1, 1 and 20 bytes.
const LIST_UPDATE_PARAM_BYTES: u64 = 3 + 1 + 5 + 1 + 4 + 20;
/// The same for a freeze switch (`CFRZ`, `CLIST`) and for an approval
/// (`CAPR`, `CACC`, `CAMT`).
const FREEZE_PARAM_BYTES: u64 = 4 + 1 + 5 + 1;
const APPROVAL_PARAM_BYTES: u64 = 4 + 1 + 4 + 20 + 4 + 8;

/// What a transaction pays in fees once the policy's hook is on its sender
/// or its destination.
///
/// The ledger charges the base fee, one drop per byte of hook parameter
/// names and values and of memo data, and for every hook that fires the
/// worst-case instruction count recorded when that hook was installed,
/// however much of the hook actually runs. `worst_case` is that count for
/// the policy's compiled hook. Hooks on the other party and extra
/// signatures add to this, and so does a ledger under load.
pub fn fee(policy: &Policy, tx: &Tx, worst_case: u64) -> Value {
    let fires = policy.fires_on(tx.tt);
    let hook = if fires { worst_case } else { 0 };
    let params: u64 = tx
        .params
        .iter()
        .map(|(k, v)| (k.len() + v.len()) as u64)
        .sum();
    let memo = tx.memo.as_ref().map_or(0, |m| m.len() as u64);
    json!({
        "base": BASE_FEE,
        "hook": hook,
        "params": params,
        "memo": memo,
        "total": BASE_FEE + hook + params + memo,
        "fires": fires,
    })
}

/// Fees for a batch of transactions, with two reference figures: a payment
/// with nothing extra on it, and one list update.
pub fn fees(policy: &Policy, worst_case: u64, txs: &[Tx]) -> Value {
    json!({
        "fees": txs.iter().map(|tx| fee(policy, tx, worst_case)).collect::<Vec<_>>(),
        "base": BASE_FEE,
        "payment": BASE_FEE + worst_case,
        "list_update": policy
            .has_lists()
            .then_some(BASE_FEE + worst_case + LIST_UPDATE_PARAM_BYTES),
        "freeze_update": policy
            .has_freeze()
            .then_some(BASE_FEE + worst_case + FREEZE_PARAM_BYTES),
        "approval": (!policy.approvers().is_empty())
            .then_some(BASE_FEE + worst_case + APPROVAL_PARAM_BYTES),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Figures from a testnet run of a 13-rule policy whose hook has a worst
    // case of 1,126: a plain payment paid 1,136 drops, one with a one-byte
    // `REF` parameter 1,140, and a list update 1,170.
    #[test]
    fn fees_match_the_ledger() {
        let lists =
            policy(json!([{ "tag": 1, "kind": "deny_list", "direction": "both", "entries": [] }]));
        assert_eq!(fee(&lists, &pay(OTHER, ME, "1"), 1126)["total"], 1136);
        let with_param = Tx::parse(&json!({
            "type": "Payment", "account": OTHER, "destination": ME, "amount": "1",
            "params": [{ "name": "REF", "value": "0x01" }],
        }))
        .unwrap();
        assert_eq!(fee(&lists, &with_param, 1126)["total"], 1140);
        // A payment with a 10-byte memo and no hook paid 20 drops, one with
        // 100 bytes 110.
        let with_memo = Tx::parse(&json!({
            "type": "Payment", "account": OTHER, "destination": ME, "amount": "1",
            "memo": "abcdefghij",
        }))
        .unwrap();
        assert_eq!(fee(&lists, &with_memo, 0)["total"], 20);
        let all = fees(&lists, 1126, &[]);
        assert_eq!(all["payment"], 1136);
        assert_eq!(all["list_update"], 1170);

        // No lists and no type limit: the hook fires on payments only.
        let plain = policy(json!([{ "tag": 1, "kind": "no_partial", "direction": "in" }]));
        let invoke =
            Tx::parse(&json!({ "type": "Invoke", "account": OTHER, "destination": ME })).unwrap();
        assert_eq!(fee(&plain, &invoke, 1126)["total"], 10);
        assert_eq!(fee(&plain, &invoke, 1126)["fires"], false);
        assert!(fees(&plain, 1126, &[])["list_update"].is_null());
    }

    const ME: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    const OTHER: &str = "rrrrrrrrrrrrrrrrrrrrBZbvji";

    fn policy(rules: Value) -> Policy {
        Policy::parse(&json!({ "name": "test", "rules": rules })).unwrap()
    }

    fn pay(from: &str, to: &str, amount: &str) -> Tx {
        Tx::parse(
            &json!({ "type": "Payment", "account": from, "destination": to, "amount": amount }),
        )
        .unwrap()
    }

    #[test]
    fn amounts_round_trip() {
        assert_eq!(drops("1.5").unwrap(), 1_500_000);
        assert_eq!(drops(".000001").unwrap(), 1);
        assert!(drops("1.0000001").is_err());
        assert_eq!(xah_text(1_500_000), "1.5");
        assert_eq!(xah_text(2_000_000), "2");
        for text in ["1", "12.5", "0.001", "1000000", "0.30000001"] {
            assert_eq!(xfl_text(xfl(text).unwrap()), text);
        }
        assert!(xfl("9.99").unwrap() < xfl("10").unwrap());
        assert!(xfl("0.5").unwrap() < xfl("1").unwrap());
    }

    #[test]
    fn the_first_failing_rule_decides() {
        let p = policy(json!([
            { "tag": 1, "kind": "amount_limit", "direction": "in", "max": "100" },
            { "tag": 2, "kind": "required_field", "direction": "in", "field": "destination_tag" },
        ]));
        let me = xrpl::decode_address(ME).unwrap();
        let mut state = SimState::default();
        let o = evaluate(&p, &me, &pay(OTHER, ME, "150"), &mut state, 0);
        assert!(!o.accept);
        assert_eq!(o.code, 1);
        assert_eq!(o.message, "R1: amount is above the maximum");
        assert_eq!(o.rules[1].1, "fail");
        // Outgoing payments are not covered by either rule.
        let o = evaluate(&p, &me, &pay(ME, OTHER, "150"), &mut state, 0);
        assert!(o.accept);
        assert!(o.rules.iter().all(|r| r.1 == "skip"));
    }

    #[test]
    fn volume_counts_only_accepted_payments() {
        let p = policy(json!([
            { "tag": 7, "kind": "volume_limit", "direction": "in", "period": "day", "max_total": "10" },
        ]));
        let me = xrpl::decode_address(ME).unwrap();
        let mut state = SimState::default();
        assert!(evaluate(&p, &me, &pay(OTHER, ME, "6"), &mut state, 0).accept);
        assert!(!evaluate(&p, &me, &pay(OTHER, ME, "5"), &mut state, 0).accept);
        assert!(evaluate(&p, &me, &pay(OTHER, ME, "4"), &mut state, 0).accept);
        // The next day starts from nothing.
        assert!(evaluate(&p, &me, &pay(OTHER, ME, "10"), &mut state, 86_400).accept);
    }

    #[test]
    fn lists_are_kept_by_invoke() {
        let p = policy(json!([{ "tag": 3, "kind": "allow_list", "direction": "in" }]));
        let me = xrpl::decode_address(ME).unwrap();
        let other = xrpl::decode_address(OTHER).unwrap();
        let mut state = SimState::default();
        assert!(!evaluate(&p, &me, &pay(OTHER, ME, "1"), &mut state, 0).accept);
        let add = Tx::parse(&json!({ "type": "Invoke", "account": ME, "params": [
            { "name": "COP", "value": "0x01" },
            { "name": "CLIST", "value": "0x03" },
            { "name": "CACC", "value": format!("0x{}", hex::encode(other)) },
        ]}))
        .unwrap();
        assert_eq!(evaluate(&p, &me, &add, &mut state, 0).message, LIST_UPDATED);
        assert!(evaluate(&p, &me, &pay(OTHER, ME, "1"), &mut state, 0).accept);
    }

    #[test]
    fn every_case_targets_its_rule() {
        let p = policy(json!([
            { "tag": 1, "kind": "deny_list", "direction": "both" },
            { "tag": 2, "kind": "amount_limit", "direction": "in", "min": "1", "max": "50" },
            { "tag": 3, "kind": "required_field", "direction": "in", "field": "destination_tag" },
            { "tag": 4, "kind": "volume_limit", "direction": "in", "period": "day", "max_count": "3" },
            { "tag": 5, "kind": "type_limit", "direction": "in", "allowed": ["Payment"] },
            { "tag": 6, "kind": "no_partial", "direction": "in" },
            { "tag": 7, "kind": "freeze", "direction": "both" },
            { "tag": 8, "kind": "approval", "direction": "in", "above": "20", "approver": OTHER },
            { "tag": 9, "kind": "no_cross", "direction": "in" },
            { "tag": 10, "kind": "required_field", "direction": "in", "field": "memo" },
        ]));
        let me = xrpl::decode_address(ME).unwrap();
        let other = xrpl::decode_address(OTHER).unwrap();
        let run = cases(&p, &me, &other, 0, false, false);
        let labels: Vec<&str> = run["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["label"].as_str().unwrap())
            .collect();
        for wanted in [
            "R7: payment while the freeze switch is on",
            "R8: payment without an approval",
            "R8: approved payment",
            "R9: payment that converts between currencies",
            "R10: payment without the required field",
        ] {
            assert!(labels.contains(&wanted), "{wanted}");
        }
        for case in run["cases"].as_array().unwrap() {
            let expected = &case["expected"];
            match case["target"].as_u64() {
                None => assert_eq!(expected["verdict"], "accept", "{}", case["label"]),
                Some(tag) => {
                    let label = case["label"].as_str().unwrap();
                    if label.ends_with("approved payment") {
                        assert_eq!(expected["verdict"], "accept", "{label}");
                        assert_eq!(case["setup"][0]["tx"]["type"], "INVOKE", "{label}");
                    } else if !label.contains("towards the count limit") {
                        assert_eq!(expected["code"], tag, "{label}");
                    }
                }
            }
        }
        assert!(source(&p).contains("break 'run (6, b\"R6: partial payments are not allowed\");"));
    }

    fn invoke_tx(from: &str, to: Option<&str>, params: Value) -> Tx {
        Tx::parse(
            &json!({ "type": "Invoke", "account": from, "destination": to, "params": params }),
        )
        .unwrap()
    }

    #[test]
    fn the_freeze_switch_stops_payments() {
        let p = policy(json!([{ "tag": 4, "kind": "freeze", "direction": "both" }]));
        let me = xrpl::decode_address(ME).unwrap();
        let mut state = p.lists();
        assert!(evaluate(&p, &me, &pay(OTHER, ME, "1"), &mut state, 0).accept);
        let switch = |on: &str| {
            invoke_tx(
                ME,
                None,
                json!([{ "name": "CFRZ", "value": on }, { "name": "CLIST", "value": "0x04" }]),
            )
        };
        // Only the account itself moves the switch.
        let stranger = invoke_tx(
            OTHER,
            Some(ME),
            json!([{ "name": "CFRZ", "value": "0x01" }, { "name": "CLIST", "value": "0x04" }]),
        );
        assert_eq!(evaluate(&p, &me, &stranger, &mut state, 0).message, PASSED);
        assert!(evaluate(&p, &me, &pay(OTHER, ME, "1"), &mut state, 0).accept);
        assert_eq!(
            evaluate(&p, &me, &switch("0x01"), &mut state, 0).message,
            FREEZE_UPDATED
        );
        let o = evaluate(&p, &me, &pay(ME, OTHER, "1"), &mut state, 0);
        assert_eq!((o.code, o.message.as_str()), (4, "R4: payments are frozen"));
        assert!(evaluate(&p, &me, &switch("0x00"), &mut state, 0).accept);
        assert!(evaluate(&p, &me, &pay(ME, OTHER, "1"), &mut state, 0).accept);
        // A policy written as frozen starts frozen.
        let frozen = policy(json!([{ "tag": 4, "kind": "freeze", "frozen": true }]));
        assert!(!evaluate(&frozen, &me, &pay(OTHER, ME, "1"), &mut frozen.lists(), 0).accept);
        assert_eq!(frozen.switches(), json!({ "4": true }));
        assert_eq!(frozen.hook_on(), ["PAYMENT", "INVOKE"]);
    }

    #[test]
    fn an_approval_covers_one_payment() {
        const APPROVER: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let p = policy(json!([
            { "tag": 5, "kind": "approval", "direction": "out", "above": "50", "approver": APPROVER },
        ]));
        let me = xrpl::decode_address(ME).unwrap();
        let other = xrpl::decode_address(OTHER).unwrap();
        let mut state = SimState::default();
        assert!(evaluate(&p, &me, &pay(ME, OTHER, "49.999999"), &mut state, 0).accept);
        let o = evaluate(&p, &me, &pay(ME, OTHER, "50"), &mut state, 0);
        assert_eq!(o.message, "R5: payment needs an approval");
        let approve = |from: &str, drops: u64| {
            invoke_tx(
                from,
                Some(ME),
                json!([
                    { "name": "CAPR", "value": "0x05" },
                    { "name": "CACC", "value": format!("0x{}", hex::encode(other)) },
                    { "name": "CAMT", "value": format!("0x{drops:016X}") },
                ]),
            )
        };
        let o = evaluate(&p, &me, &approve(OTHER, 60_000_000), &mut state, 0);
        assert_eq!((o.accept, o.code), (false, 1006));
        assert_eq!(
            evaluate(&p, &me, &approve(APPROVER, 60_000_000), &mut state, 0).message,
            APPROVAL_RECORDED
        );
        let o = evaluate(&p, &me, &pay(ME, OTHER, "61"), &mut state, 0);
        assert_eq!(o.message, "R5: payment is above the approved amount");
        assert!(evaluate(&p, &me, &pay(ME, OTHER, "60"), &mut state, 0).accept);
        assert!(!evaluate(&p, &me, &pay(ME, OTHER, "60"), &mut state, 0).accept);
        // An approval of zero withdraws one that is open.
        evaluate(&p, &me, &approve(APPROVER, 60_000_000), &mut state, 0);
        evaluate(&p, &me, &approve(APPROVER, 0), &mut state, 0);
        assert!(!evaluate(&p, &me, &pay(ME, OTHER, "60"), &mut state, 0).accept);
    }

    #[test]
    fn approvals_cover_an_issued_currency() {
        const APPROVER: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let p = policy(json!([
            { "tag": 3, "kind": "approval", "direction": "out", "above": "1000", "approver": APPROVER,
              "asset": { "currency": "EURQ", "issuer": OTHER } },
        ]));
        let me = xrpl::decode_address(ME).unwrap();
        let other = xrpl::decode_address(OTHER).unwrap();
        let eurq = |amount: &str, issuer: &str| {
            Tx::parse(&json!({
                "type": "Payment", "account": ME, "destination": OTHER, "amount": amount,
                "currency": "EURQ", "issuer": issuer,
            }))
            .unwrap()
        };
        let mut state = SimState::default();
        assert!(evaluate(&p, &me, &eurq("999.99", OTHER), &mut state, 0).accept);
        // XAH and the same code from another issuer are other assets.
        assert!(evaluate(&p, &me, &pay(ME, OTHER, "5000"), &mut state, 0).accept);
        assert!(evaluate(&p, &me, &eurq("5000", APPROVER), &mut state, 0).accept);
        let o = evaluate(&p, &me, &eurq("1000", OTHER), &mut state, 0);
        assert_eq!(o.message, "R3: payment needs an approval");

        let a = approval(&p, 3, &other, "2500.5").unwrap();
        assert_eq!(a["approver"], APPROVER);
        let record = invoke_tx(APPROVER, Some(ME), a["params"].clone());
        assert_eq!(
            evaluate(&p, &me, &record, &mut state, 0).message,
            APPROVAL_RECORDED
        );
        // The state reads back in the currency's own units.
        let shown = state.to_json();
        assert_eq!(shown["approvals"][0]["amount"], "2500.5");
        assert_eq!(shown["approvals"][0]["issued"], true);
        assert_eq!(SimState::parse(&shown).unwrap().to_json(), shown);
        let o = evaluate(&p, &me, &eurq("2500.51", OTHER), &mut state, 0);
        assert_eq!(o.message, "R3: payment is above the approved amount");
        assert!(evaluate(&p, &me, &eurq("2500.5", OTHER), &mut state, 0).accept);
        assert!(!evaluate(&p, &me, &eurq("2500.5", OTHER), &mut state, 0).accept);
        assert!(source(&p).contains("if (issued && eq20(currency, &["));

        let run = cases(&p, &me, &other, 0, false, false);
        let labels: Vec<String> = run["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                format!(
                    "{} {}",
                    c["label"],
                    c["expected"]["verdict"].as_str().unwrap()
                )
            })
            .collect();
        assert!(
            labels.contains(&"\"R3: payment without an approval\" rollback".to_string()),
            "{labels:?}"
        );
        assert!(labels.contains(&"\"R3: approved payment\" accept".to_string()));
    }

    #[test]
    fn a_stand_in_issuer_puts_issued_cases_on_the_ledger() {
        const ISSUER: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let rules = json!([
            { "tag": 1, "kind": "asset_limit", "direction": "both",
              "allowed": [{ "currency": "EURQ", "issuer": ISSUER }] },
            { "tag": 2, "kind": "amount_limit", "direction": "out", "max": "500",
              "asset": { "currency": "EURQ", "issuer": ISSUER } },
            { "tag": 3, "kind": "approval", "direction": "out", "above": "100", "approver": OTHER,
              "asset": { "currency": "EURQ", "issuer": ISSUER } },
        ]);
        let me = xrpl::decode_address(ME).unwrap();
        let other = xrpl::decode_address(OTHER).unwrap();
        // With the real issuer nothing in EURQ can be sent.
        let real = policy(rules.clone());
        assert!(cases(&real, &me, &other, 0, true, true)["cases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["tx"]["currency"] == "XAH"));
        let mut test = policy(rules);
        assert_eq!(test.stand_in(&other).unwrap(), [ISSUER]);
        assert!(test.stand_in(&other).unwrap().is_empty());
        let run = cases(&test, &me, &other, 0, true, true);
        let list = run["cases"].as_array().unwrap();
        assert!(list.iter().any(|c| c["label"] == "R3: approved payment"));
        assert!(list
            .iter()
            .any(|c| c["label"] == "R2: amount just above the maximum"));
        assert!(list.iter().all(|c| c["local_only"].is_null()));
        assert!(list
            .iter()
            .filter(|c| c["tx"]["currency"] != "XAH")
            .all(|c| c["tx"]["issuer"] == OTHER));
        // One compliant payment of 1 each way and the approved 100 out.
        assert_eq!(run["trust"][0]["issuer"], OTHER);
        assert_eq!(run["trust"][0]["fund"], "1000");
        assert!(source(&test).contains(&bytes(&other)));

        // Two assets that differ only by issuer cannot share a stand-in.
        let mut twins = policy(json!([{ "tag": 1, "kind": "asset_limit", "allowed": [
            { "currency": "USD", "issuer": ISSUER }, { "currency": "USD", "issuer": ME },
        ]}]));
        assert!(twins.stand_in(&other).is_none());
    }

    #[test]
    fn blocked_types_and_conversions() {
        let p = policy(json!([
            { "tag": 1, "kind": "type_block", "direction": "out", "blocked": ["AccountDelete", "EscrowCreate"] },
            { "tag": 2, "kind": "no_cross", "direction": "both" },
        ]));
        assert_eq!(p.hook_on(), ["PAYMENT", "ESCROW_CREATE", "ACCOUNT_DELETE"]);
        let me = xrpl::decode_address(ME).unwrap();
        let mut state = SimState::default();
        let delete =
            Tx::parse(&json!({ "type": "AccountDelete", "account": ME, "destination": OTHER }))
                .unwrap();
        let o = evaluate(&p, &me, &delete, &mut state, 0);
        assert_eq!(o.message, "R1: transaction type is blocked");
        assert_eq!(fee(&p, &delete, 500)["total"], 510);
        let offer = Tx::parse(&json!({ "type": "OfferCreate", "account": ME })).unwrap();
        assert_eq!(fee(&p, &offer, 500)["fires"], false);
        let blocked = |types: Value| {
            Policy::parse(
                &json!({ "rules": [{ "tag": 1, "kind": "type_block", "blocked": types }] }),
            )
        };
        assert!(blocked(json!(["SetHook"])).is_err());
        assert!(blocked(json!([])).is_err());

        let converts = |amount_currency: Option<&str>, spends: Option<&str>| {
            let tx = Tx::parse(&json!({
                "type": "Payment", "account": OTHER, "destination": ME, "amount": "5",
                "currency": amount_currency, "issuer": amount_currency.map(|_| OTHER),
                "send_max_currency": spends,
            }))
            .unwrap();
            !evaluate(&p, &me, &tx, &mut SimState::default(), 0).accept
        };
        assert!(!converts(None, None));
        assert!(converts(None, Some("USD")));
        assert!(converts(Some("USD"), Some("XAH")));
        assert!(converts(Some("USD"), Some("EUR")));
        // SendMax in the delivered currency only covers a transfer fee.
        assert!(!converts(Some("USD"), Some("USD")));
    }
}
