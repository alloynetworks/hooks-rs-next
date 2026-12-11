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
//!
//! Lists are maintained with an Invoke sent by the hook's own account with
//! the parameters `COP` (`01` add, anything else remove), `CLIST` (the list
//! tag) and `CACC` (the account ID).

use crate::{hex_or_text, rpc, xrpl};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const TT_PAYMENT: u32 = 0;
const TT_INVOKE: u32 = 99;
const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
const PASSED: &str = "Compliance: all rules passed";
const NOT_A_PARTY: &str = "Compliance: not a party to this payment";
const LIST_UPDATED: &str = "Compliance: list updated";
const LIST_NEEDS: &str = "Compliance: a list update needs CLIST and CACC";
const LIST_FAILED: &str = "Compliance: could not update the list";
const VOLUME_FAILED: &str = "Compliance: could not record the volume";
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

    /// The transaction types the hook must fire on. A type limit can only
    /// refuse a type the hook fires on, so it fires on every type; SetHook
    /// is left out so that the hook can always be replaced or removed.
    pub fn hook_on(&self) -> Vec<String> {
        if self.has_type_limit() {
            xrpl::TRANSACTION_TYPES
                .iter()
                .filter(|(_, tt)| *tt != 22)
                .map(|(n, _)| n.to_string())
                .collect()
        } else if self.has_lists() {
            vec!["PAYMENT".into(), "INVOKE".into()]
        } else {
            vec!["PAYMENT".into()]
        }
    }

    /// Whether the policy's hook runs on a transaction of this type.
    fn fires_on(&self, tt: u32) -> bool {
        self.hook_on()
            .iter()
            .any(|name| type_code(name).ok() == Some(tt))
    }

    /// The lists as the policy wants them: tag to addresses.
    pub fn lists(&self) -> SimState {
        let mut state = SimState::default();
        for r in &self.rules {
            if let Kind::AllowList { entries } | Kind::DenyList { entries } = &r.kind {
                state.lists.insert(r.tag, entries.iter().copied().collect());
            }
        }
        state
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
        json!({ "lists": lists, "counters": counters })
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

fn missing(field: &Field) -> &'static str {
    match field {
        Field::DestinationTag => "a destination tag is required",
        Field::SourceTag => "a source tag is required",
        Field::InvoiceId => "an invoice ID is required",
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

    if policy.has_lists() && tx.tt == TT_INVOKE && outgoing {
        let exact = |name: &[u8], n: usize| tx.params.get(name).filter(|v| v.len() == n);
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

    let mut rules = Vec::new();
    let mut writes = Vec::new();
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
        let payment_only = !matches!(rule.kind, Kind::TypeLimit { .. });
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
        let payment_only = !matches!(rule.kind, Kind::TypeLimit { .. });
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
    tx: Tx,
    /// Why the case cannot be sent on a test ledger by this tool.
    local_only: Option<&'static str>,
}

const ISSUED_ONLY_LOCAL: &str = "issued-currency payments are simulated only";
const TYPE_ONLY_LOCAL: &str = "this tool cannot send that transaction type";
const PARTIAL_ONLY_LOCAL: &str = "the ledger refuses a partial XAH payment before hooks run";
const LARGE_ONLY_LOCAL: &str = "the amount is more than a test account holds";

/// Test transactions that exercise every rule of the policy, with what the
/// simulator predicts for each, run in order from empty state. With
/// `ledger_only`, only the cases this tool can send on a test ledger.
pub fn cases(
    policy: &Policy,
    me: &AccountId,
    counterparty: &AccountId,
    time: u64,
    ledger_only: bool,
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
            flags: 0,
            params: BTreeMap::new(),
        };
        for rule in &rules {
            if let Kind::RequiredField { field, .. } = &rule.kind {
                match field {
                    Field::DestinationTag => tx.destination_tag = Some(1),
                    Field::SourceTag => tx.source_tag = Some(1),
                    Field::InvoiceId => tx.invoice_id = Some(format!("{:064X}", 1)),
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
            Kind::VolumeLimit { .. } => {}
        }
    }
    if ledger_only {
        list.retain(|c| c.local_only.is_none());
    }

    // Run them in order. Volume cases depend on what has been counted so
    // far, so they are made as the run reaches them.
    let mut state = SimState::default();
    let mut notes: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let run = |case: Case, state: &mut SimState, out: &mut Vec<Value>| -> Outcome {
        for (tag, present) in &case.setup {
            let set = state.lists.entry(*tag).or_default();
            if *present {
                set.insert(*counterparty);
            } else {
                set.remove(counterparty);
            }
        }
        let outcome = evaluate(policy, me, &case.tx, state, time);
        out.push(json!({
            "label": case.label,
            "target": case.target,
            "setup": case.setup.iter().map(|(tag, present)| json!({
                "list": tag, "present": present,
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
            let base = baseline(is_out);
            if needed > 10 {
                notes.push(format!(
                    "R{tag}: reaching the count limit takes {needed} payments, too many for a test run"
                ));
            } else if ledger_only && base.local_only.is_some() {
                notes.push(format!("R{tag}: {ISSUED_ONLY_LOCAL}"));
            } else {
                for n in 1..=needed {
                    let mut case = baseline(is_out);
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
            if ledger_only && case.local_only.is_some() {
                notes.push(format!("R{tag}: {LARGE_ONLY_LOCAL}"));
            } else {
                run(case, &mut state, &mut out);
            }
        }
    }
    json!({ "cases": out, "notes": notes, "state": state.to_json() })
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

/// The ledger's fee for a transaction with nothing extra on it, in drops.
const BASE_FEE: u64 = 10;

/// Bytes of hook parameters in a list update: the names `COP`, `CLIST` and
/// `CACC` with values of 1, 1 and 20 bytes.
const LIST_UPDATE_PARAM_BYTES: u64 = 3 + 1 + 5 + 1 + 4 + 20;

/// What a transaction pays in fees once the policy's hook is on its sender
/// or its destination.
///
/// The ledger charges the base fee, one drop per byte of hook parameter
/// names and values, and for every hook that fires the worst-case
/// instruction count recorded when that hook was installed, however much of
/// the hook actually runs. `worst_case` is that count for the policy's
/// compiled hook. Hooks on the other party, memos and extra signatures add
/// to this, and so does a ledger under load.
pub fn fee(policy: &Policy, tx: &Tx, worst_case: u64) -> Value {
    let fires = policy.fires_on(tx.tt);
    let hook = if fires { worst_case } else { 0 };
    let params: u64 = tx
        .params
        .iter()
        .map(|(k, v)| (k.len() + v.len()) as u64)
        .sum();
    json!({
        "base": BASE_FEE,
        "hook": hook,
        "params": params,
        "total": BASE_FEE + hook + params,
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
        ]));
        let me = xrpl::decode_address(ME).unwrap();
        let other = xrpl::decode_address(OTHER).unwrap();
        let run = cases(&p, &me, &other, 0, false);
        for case in run["cases"].as_array().unwrap() {
            let expected = &case["expected"];
            match case["target"].as_u64() {
                None => assert_eq!(expected["verdict"], "accept", "{}", case["label"]),
                Some(tag) => {
                    let label = case["label"].as_str().unwrap();
                    if !label.contains("towards the count limit") {
                        assert_eq!(expected["code"], tag, "{label}");
                    }
                }
            }
        }
        assert!(source(&p).contains("break 'run (6, b\"R6: partial payments are not allowed\");"));
    }
}
