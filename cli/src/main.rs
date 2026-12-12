//! `hooks`: create, build and deploy Xahau hooks written in Rust.

mod compliance;
mod serve;
mod wasm;
mod xrpl;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::{env, fs};

pub(crate) const TARGET: &str = "wasm32-unknown-unknown";
const TESTNET_RPC: &str = "https://xahau-test.net";
const TESTNET_FAUCET: &str = "https://xahau-test.net/accounts";
const ACCOUNT_FILE: &str = "account.json";

const TEMPLATE: &[(&str, &str)] = &[
    ("Cargo.toml", include_str!("../../template/Cargo.toml.tmpl")),
    (
        ".cargo/config.toml",
        include_str!("../../template/.cargo/config.toml"),
    ),
    (".gitignore", include_str!("../../template/gitignore")),
    ("src/lib.rs", include_str!("../../template/src/lib.rs")),
    ("README.md", include_str!("../../template/README.md")),
];

#[derive(Parser)]
#[command(
    name = "hooks",
    version,
    about = "Create, build and deploy Xahau hooks written in Rust"
)]
struct Cli {
    /// File holding the account's key pair
    #[arg(long, global = true, default_value = ACCOUNT_FILE)]
    account_file: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new hook project in a new folder
    New {
        name: String,
        /// Use a local checkout of the hooks-rs-next crate instead of a published version
        #[arg(long)]
        hooks_path: Option<PathBuf>,
    },
    /// Check that cargo and the wasm target are installed
    Check,
    /// Compile the hook in the current folder and strip it for the ledger
    Build {
        /// Build this example instead of the package's library
        #[arg(long)]
        example: Option<String>,
    },
    /// Create a key pair in account.json and ask the testnet faucet to fund it
    Account {
        /// Faucet URL
        #[arg(long, default_value = TESTNET_FAUCET)]
        faucet: String,
        /// Only create the key pair; do not contact the faucet
        #[arg(long)]
        no_fund: bool,
    },
    /// Build the hook and install it on the account in account.json
    Deploy {
        /// Transaction types that trigger the hook, comma-separated (e.g. PAYMENT,INVOKE)
        #[arg(long, value_delimiter = ',', required = true)]
        hook_on: Vec<String>,
        /// Namespace for the hook's state: a name hashed with SHA-256, or 0x and 64 hex digits
        #[arg(long, default_value = "default")]
        namespace: String,
        /// JSON-RPC endpoint of a Xahau node
        #[arg(long, default_value = TESTNET_RPC)]
        rpc: String,
        /// Fee in drops; asked from the node if omitted
        #[arg(long)]
        fee: Option<u64>,
        /// Build this example instead of the package's library
        #[arg(long)]
        example: Option<String>,
        /// Position in the account's hook chain (0 to 9); other positions are left alone
        #[arg(long, default_value_t = 0)]
        position: usize,
        /// Install-time hook parameter as name=value; repeatable. Prefix either side with 0x for hex
        #[arg(long = "param")]
        params: Vec<String>,
        /// Let another hook write this hook's state: <hook hash>:<account>; repeatable
        #[arg(long = "grant")]
        grants: Vec<String>,
        /// Install with the collect flag, for a hook that runs on the
        /// account's Cron. The account needs flag 11 as well
        #[arg(long)]
        collect: bool,
    },
    /// Remove the hook at a position in the account's hook chain
    Remove {
        #[arg(long, default_value_t = 0)]
        position: usize,
        /// JSON-RPC endpoint of a Xahau node
        #[arg(long, default_value = TESTNET_RPC)]
        rpc: String,
    },
    /// Send a transaction from the account, wait for it, and show what hooks did
    Send {
        /// `payment`, `invoke`, `trust`, `signers`, `account-set`, `cron-set`
        /// or `claim-reward`
        kind: String,
        /// Destination address (required for a payment)
        #[arg(long)]
        to: Option<String>,
        /// Amount of XAH to pay
        #[arg(long, default_value_t = 1.0)]
        xah: f64,
        /// Pay or trust an issued currency instead: the amount, as a decimal
        #[arg(long)]
        amount: Option<String>,
        /// Currency of --amount: three characters or 40 hex digits
        #[arg(long)]
        currency: Option<String>,
        /// Issuer of --amount
        #[arg(long)]
        issuer: Option<String>,
        /// SourceTag of a payment
        #[arg(long)]
        source_tag: Option<u32>,
        /// InvoiceID of a payment, as 64 hex digits
        #[arg(long)]
        invoice_id: Option<String>,
        /// Blob of an invoke, as hex
        #[arg(long)]
        blob: Option<String>,
        /// Signer as address:weight, for `signers`; repeatable. None removes the list
        #[arg(long = "signer")]
        signers: Vec<String>,
        /// Quorum of the signer list
        #[arg(long, default_value_t = 0)]
        quorum: u32,
        /// Account flag number to set, for `account-set`
        #[arg(long)]
        set_flag: Option<u32>,
        /// Account flag number to clear, for `account-set`
        #[arg(long)]
        clear_flag: Option<u32>,
        /// When the Cron first fires, for `cron-set`: seconds since 2000, 0 for now
        #[arg(long)]
        start_time: Option<u32>,
        /// How many more times the Cron fires, at most 256
        #[arg(long)]
        repeat_count: Option<u32>,
        /// Seconds between two firings of the Cron
        #[arg(long)]
        delay_seconds: Option<u32>,
        /// Remove the schedule (`cron-set`) or leave rewards (`claim-reward`)
        #[arg(long)]
        unset: bool,
        /// Hook parameter as name=value; repeatable. Prefix either side with 0x for hex
        #[arg(long = "param")]
        params: Vec<String>,
        /// JSON-RPC endpoint of a Xahau node
        #[arg(long, default_value = TESTNET_RPC)]
        rpc: String,
    },
    /// Start the web interface on this machine
    Serve {
        #[arg(long, default_value_t = 4300)]
        port: u16,
        /// Use a local checkout of the hooks-rs-next crate instead of a published version
        #[arg(long)]
        hooks_path: Option<PathBuf>,
        /// Allow a node or faucet on this machine or a private network
        #[arg(long)]
        local_node: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli.command, &cli.account_file) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cmd: Cmd, account_file: &Path) -> Result<()> {
    match cmd {
        Cmd::New { name, hooks_path } => new(&name, hooks_path.as_deref()),
        Cmd::Check => check(),
        Cmd::Build { example } => build(example.as_deref()).map(|_| ()),
        Cmd::Account { faucet, no_fund } => account(account_file, &faucet, no_fund),
        Cmd::Deploy {
            hook_on,
            namespace,
            rpc,
            fee,
            example,
            position,
            params,
            grants,
            collect,
        } => {
            let grants = grants
                .iter()
                .map(|g| {
                    let (hash, account) = g
                        .split_once(':')
                        .context("grants are <hook hash>:<account>")?;
                    let hash: [u8; 32] = hex::decode(hash)?
                        .try_into()
                        .map_err(|_| anyhow!("a hook hash is 64 hex digits"))?;
                    Ok((hash, xrpl::decode_address(account)?))
                })
                .collect::<Result<Vec<_>>>()?;
            let options = HookOptions {
                hook_on: xrpl::hook_on(&hook_on)?,
                namespace: namespace_bytes(&namespace)?,
                fee,
                position,
                params: parse_params(&params)?,
                grants,
                delete: false,
                collect,
            };
            deploy(account_file, &options, &rpc, example.as_deref())
        }
        Cmd::Remove { position, rpc } => {
            let options = HookOptions {
                hook_on: [0; 32],
                namespace: [0; 32],
                fee: None,
                position,
                params: Vec::new(),
                grants: Vec::new(),
                delete: true,
                collect: false,
            };
            let acct = load_account(account_file)?;
            let (fee, result) = set_hook(&rpc, &acct, &[], &options)?;
            println!("account  {}", acct.address());
            println!("fee      {fee} drops");
            report(&rpc, &result)
        }
        Cmd::Send {
            kind,
            to,
            xah,
            amount,
            currency,
            issuer,
            source_tag,
            invoice_id,
            blob,
            signers,
            quorum,
            set_flag,
            clear_flag,
            start_time,
            repeat_count,
            delay_seconds,
            unset,
            params,
            rpc,
        } => {
            let issued = match (amount, currency, issuer) {
                (Some(amount), Some(currency), Some(issuer)) => Some(xrpl::Amount::Issued {
                    value: xrpl::issued_value(&amount)?,
                    currency: xrpl::currency_code(&currency)?,
                    issuer: xrpl::decode_address(&issuer)?,
                }),
                (None, None, None) => None,
                _ => bail!("an issued amount needs --amount, --currency and --issuer together"),
            };
            let destination = to.as_deref().map(xrpl::decode_address).transpose()?;
            let kind = match kind.to_lowercase().as_str() {
                "payment" => xrpl::Kind::Payment {
                    destination: destination.context("a payment needs --to <address>")?,
                    amount: issued.unwrap_or(xrpl::Amount::Drops((xah * 1e6).round() as u64)),
                    source_tag,
                    destination_tag: None,
                    invoice_id: match invoice_id {
                        Some(id) => Some(
                            hex::decode(&id)
                                .ok()
                                .and_then(|b| b.try_into().ok())
                                .context("--invoice-id is 64 hex digits")?,
                        ),
                        None => None,
                    },
                    memo: None,
                },
                "invoke" => xrpl::Kind::Invoke {
                    destination,
                    blob: blob
                        .map(|b| hex::decode(b).context("--blob is hex"))
                        .transpose()?,
                },
                "trust" => xrpl::Kind::TrustSet {
                    limit: issued.context("trust needs --amount, --currency and --issuer")?,
                    no_ripple: false,
                },
                "signers" => xrpl::Kind::SignerListSet {
                    quorum,
                    signers: signers
                        .iter()
                        .map(|s| {
                            let (address, weight) =
                                s.split_once(':').context("--signer is address:weight")?;
                            Ok((xrpl::decode_address(address)?, weight.parse()?))
                        })
                        .collect::<Result<_>>()?,
                },
                "account-set" => {
                    if set_flag.is_none() && clear_flag.is_none() {
                        bail!("account-set needs --set-flag or --clear-flag");
                    }
                    xrpl::Kind::AccountSet {
                        set_flag,
                        clear_flag,
                    }
                }
                "cron-set" => {
                    if !unset && start_time.is_none() {
                        bail!("cron-set needs --start-time (0 starts now) or --unset");
                    }
                    xrpl::Kind::CronSet {
                        start_time,
                        repeat_count,
                        delay_seconds,
                        unset,
                    }
                }
                "claim-reward" => xrpl::Kind::ClaimReward { opt_out: unset },
                other => bail!(
                    "unknown transaction `{other}`: use payment, invoke, trust, signers, \
                     account-set, cron-set or claim-reward"
                ),
            };
            send(account_file, kind, &params, &rpc)
        }
        Cmd::Serve {
            port,
            hooks_path,
            local_node,
        } => serve::serve(port, hooks_path, local_node),
    }
}

fn new(name: &str, hooks_path: Option<&Path>) -> Result<()> {
    let valid = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if !valid {
        bail!("`{name}` is not a valid package name");
    }
    let root = PathBuf::from(name);
    if root.exists() {
        bail!("`{name}` already exists");
    }
    let dependency = match hooks_path {
        Some(p) => {
            let p = p
                .canonicalize()
                .with_context(|| format!("{}", p.display()))?;
            format!("{{ path = {:?} }}", p.display().to_string())
        }
        None => format!("{:?}", env!("CARGO_PKG_VERSION")),
    };
    for (path, contents) in TEMPLATE {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap())?;
        let text = contents
            .replace("{{name}}", name)
            .replace("{{hooks_dep}}", &dependency);
        fs::write(&file, text)?;
    }
    println!("created {name}");
    Ok(())
}

fn output(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("could not run `{program}`"))?;
    if !out.status.success() {
        bail!(
            "`{program} {}` failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn check() -> Result<()> {
    let cargo = output("cargo", &["--version"]).map(|v| v.trim().to_string());
    let target = Command::new("rustc")
        .args(["--print", "target-libdir", "--target", TARGET])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()).exists())
        .unwrap_or(false);

    match &cargo {
        Ok(v) => println!("ok       {v}"),
        Err(_) => println!("missing  cargo (install from https://rustup.rs)"),
    }
    if target {
        println!("ok       {TARGET} target");
    } else {
        println!("missing  {TARGET} target (rustup target add {TARGET})");
    }
    if cargo.is_err() || !target {
        bail!("prerequisites missing");
    }
    Ok(())
}

/// Compiles the package in the current folder and returns the path of the
/// stripped hook.
fn build(example: Option<&str>) -> Result<PathBuf> {
    let meta: Value = serde_json::from_str(&output(
        "cargo",
        &["metadata", "--no-deps", "--format-version", "1"],
    )?)?;
    let target_dir = PathBuf::from(meta["target_directory"].as_str().context("no target dir")?);
    let manifest = env::current_dir()?.join("Cargo.toml");
    let package = meta["packages"]
        .as_array()
        .and_then(|p| {
            p.iter()
                .find(|p| p["manifest_path"].as_str().map(Path::new) == Some(&manifest))
        })
        .context("the current folder is not a cargo package")?;
    let package_name = package["name"].as_str().context("package has no name")?;

    let mut args = vec!["build", "--release", "--target", TARGET];
    if let Some(ex) = example {
        args.extend(["--example", ex]);
    }
    let status = Command::new("cargo")
        .args(&args)
        .status()
        .context("could not run cargo")?;
    if !status.success() {
        bail!("cargo build failed");
    }

    let release = target_dir.join(TARGET).join("release");
    let (name, built) = match example {
        Some(ex) => (
            ex.to_string(),
            release.join("examples").join(format!("{ex}.wasm")),
        ),
        None => {
            let name = package_name.replace('-', "_");
            let path = release.join(format!("{name}.wasm"));
            (name, path)
        }
    };
    let raw = fs::read(&built)
        .with_context(|| format!("{} not found: is the crate-type `cdylib`?", built.display()))?;
    let (cleaned, report) = wasm::clean(&raw)?;
    let out = target_dir.join(format!("{name}.hook.wasm"));
    fs::write(&out, &cleaned)?;

    println!(
        "hook     {} ({} bytes, was {})",
        out.display(),
        cleaned.len(),
        raw.len()
    );
    println!("imports  {}", report.imports.join(" "));
    if !report.dropped_exports.is_empty() {
        println!("removed  exports: {}", report.dropped_exports.join(" "));
    }
    println!(
        "code     {} functions, {} loops, nesting depth {}, worst-case count {}",
        report.functions, report.loops, report.max_depth, report.worst_case
    );
    for warning in report.warnings() {
        println!("warning  {warning}");
    }
    Ok(out)
}

fn load_account(file: &Path) -> Result<xrpl::Account> {
    let text = fs::read_to_string(file)
        .with_context(|| format!("{} not found: run `hooks account` first", file.display()))?;
    let v: Value = serde_json::from_str(&text)?;
    xrpl::Account::from_secret_hex(
        v["secret"]
            .as_str()
            .context("no `secret` in account.json")?,
    )
}

fn account(file: &Path, faucet: &str, no_fund: bool) -> Result<()> {
    if file.exists() {
        bail!(
            "{} already exists; delete it to create another account",
            file.display()
        );
    }
    let acct = xrpl::Account::generate()?;
    let contents = json!({
        "address": acct.address(),
        "public_key": hex::encode_upper(acct.public_key()),
        "secret": acct.secret_hex(),
        "key_type": "ed25519",
    });
    write_private(file, &(serde_json::to_string_pretty(&contents)? + "\n"))?;
    println!("address  {}", acct.address());
    println!(
        "saved    {} (contains the secret key; keep it out of git)",
        file.display()
    );
    if no_fund {
        return Ok(());
    }
    match agent()
        .post(faucet)
        .send_json(json!({ "destination": acct.address() }))
    {
        Ok(resp) => {
            let v: Value = resp.into_json().unwrap_or(Value::Null);
            let code = v["trace"]["code"].as_str().unwrap_or("request accepted");
            println!("faucet   {code}, {} XAH", v["amount"]);
        }
        Err(e) => println!(
            "faucet   request failed ({e}); fund {} manually",
            acct.address()
        ),
    }
    Ok(())
}

/// Writes a file that holds a secret key, readable by its owner only.
pub(crate) fn write_private(path: &Path, contents: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        // A file that already existed keeps its old mode unless it is set.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(contents.as_bytes())?;
    }
    #[cfg(not(unix))]
    fs::write(path, contents)?;
    Ok(())
}

static AGENT: OnceLock<ureq::Agent> = OnceLock::new();

/// The HTTP client for node and faucet requests.
pub(crate) fn agent() -> &'static ureq::Agent {
    AGENT.get_or_init(ureq::agent)
}

/// Replaces the HTTP client; it has to be called before the first request.
pub(crate) fn set_agent(agent: ureq::Agent) {
    let _ = AGENT.set(agent);
}

pub(crate) fn rpc(url: &str, method: &str, params: Value) -> Result<Value> {
    // Public nodes sit behind a proxy that now and then answers 502. Reads
    // are retried; a submission is not, since it may have gone through.
    let tries = if method == "submit" { 1 } else { 3 };
    let mut attempt = 1;
    let response: Value = loop {
        match agent()
            .post(url)
            .send_json(json!({ "method": method, "params": [&params] }))
        {
            Ok(r) => break r.into_json()?,
            Err(ureq::Error::Status(code, _)) if code >= 500 && attempt < tries => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            Err(e) => {
                return Err(e).with_context(|| format!("{method} request to {url} failed"));
            }
        }
    };
    let result = response
        .get("result")
        .cloned()
        .context("response has no `result`")?;
    if result["status"] == "error" {
        let message = result["error_message"]
            .as_str()
            .or(result["error"].as_str());
        bail!("{method}: {}", message.unwrap_or("unknown error"));
    }
    Ok(result)
}

fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

/// What a transaction needs to know about the ledger and its sender.
pub(crate) struct Chain {
    pub network_id: u32,
    pub sequence: u32,
    pub current: u32,
}

pub(crate) fn chain(url: &str, address: &str) -> Result<Chain> {
    let info = rpc(url, "server_info", json!({}))?;
    let account_info = rpc(
        url,
        "account_info",
        json!({ "account": address, "ledger_index": "current" }),
    )
    .context("is the account funded?")?;
    Ok(Chain {
        network_id: as_u64(&info["info"]["network_id"]).unwrap_or(0) as u32,
        sequence: as_u64(&account_info["account_data"]["Sequence"])
            .context("account_info returned no Sequence")? as u32,
        current: as_u64(&rpc(url, "ledger_current", json!({}))?["ledger_current_index"])
            .context("ledger_current returned no index")? as u32,
    })
}

/// Asks the node what fee a transaction needs, hook execution included.
pub(crate) fn quote_fee(url: &str, fee_blob: &str) -> Result<u64> {
    let quote = rpc(url, "fee", json!({ "tx_blob": fee_blob }))?;
    as_u64(&quote["drops"]["base_fee"]).ok_or_else(|| anyhow!("node returned no fee"))
}

pub(crate) fn submit(url: &str, signed_blob: &str) -> Result<Value> {
    rpc(url, "submit", json!({ "tx_blob": signed_blob }))
}

/// How a hook is installed.
pub(crate) struct HookOptions {
    pub hook_on: [u8; 32],
    pub namespace: [u8; 32],
    pub fee: Option<u64>,
    pub position: usize,
    pub params: Vec<(Vec<u8>, Vec<u8>)>,
    pub grants: Vec<([u8; 32], [u8; 20])>,
    pub delete: bool,
    /// Install with the collect flag, for hooks that run on Cron.
    pub collect: bool,
}

/// A namespace is a name hashed with SHA-256, or 32 raw bytes given as hex.
pub(crate) fn namespace_bytes(namespace: &str) -> Result<[u8; 32]> {
    match namespace.strip_prefix("0x") {
        Some(h) => hex::decode(h)?
            .try_into()
            .map_err(|_| anyhow!("a raw namespace is 64 hex digits")),
        None => Ok(Sha256::digest(namespace.as_bytes()).into()),
    }
}

pub(crate) fn parse_params(params: &[String]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    params
        .iter()
        .map(|p| {
            let (name, value) = p.split_once('=').context("parameters are name=value")?;
            Ok((hex_or_text(name)?, hex_or_text(value)?))
        })
        .collect()
}

/// Signs and submits a SetHook. Returns the fee paid and the node's answer.
pub(crate) fn set_hook(
    url: &str,
    acct: &xrpl::Account,
    wasm: &[u8],
    options: &HookOptions,
) -> Result<(u64, Value)> {
    let (fee, blob) = prepare_hook(url, acct, wasm, options)?;
    Ok((fee, submit(url, &blob)?))
}

/// What the node asks for installing the hook, in drops. Nothing is sent.
pub(crate) fn hook_fee(
    url: &str,
    acct: &xrpl::Account,
    wasm: &[u8],
    options: &HookOptions,
) -> Result<u64> {
    Ok(prepare_hook(url, acct, wasm, options)?.0)
}

/// The SetHook transaction, signed, and its fee.
fn prepare_hook(
    url: &str,
    acct: &xrpl::Account,
    wasm: &[u8],
    options: &HookOptions,
) -> Result<(u64, String)> {
    if options.position > 9 {
        bail!("an account holds at most 10 hooks: position must be 0 to 9");
    }
    let now = chain(url, &acct.address())?;
    let mut tx = xrpl::SetHook {
        network_id: now.network_id,
        sequence: now.sequence,
        last_ledger_sequence: now.current + 20,
        fee_drops: 0,
        hook_on: options.hook_on,
        namespace: options.namespace,
        wasm,
        position: options.position,
        params: options.params.clone(),
        grants: options.grants.clone(),
        delete: options.delete,
        collect: options.collect,
    };
    tx.fee_drops = match options.fee {
        Some(f) => f,
        None => quote_fee(url, &tx.fee_blob(acct)?).context("pass --fee <drops>")?,
    };
    Ok((tx.fee_drops, tx.signed_blob(acct)?))
}

fn deploy(
    account_file: &Path,
    options: &HookOptions,
    url: &str,
    example: Option<&str>,
) -> Result<()> {
    let acct = load_account(account_file)?;
    let wasm = fs::read(build(example)?)?;
    let (fee, result) = set_hook(url, &acct, &wasm, options)?;

    println!("account  {}", acct.address());
    println!("fee      {fee} drops");
    report(url, &result)
}

/// Prints the node's answer to a submission, waits for the transaction to
/// be validated, and prints what each hook did.
fn report(url: &str, result: &Value) -> Result<()> {
    let code = result["engine_result"].as_str().unwrap_or("?");
    println!("result   {code}");
    // `tec` results are still recorded in a ledger, with the hooks' reasons.
    if !(code == "tesSUCCESS" || code.starts_with("ter") || code.starts_with("tec")) {
        if let Some(message) = result["engine_result_message"].as_str() {
            println!("         {message}");
        }
        bail!("the node did not accept the transaction");
    }
    let hash = result["tx_json"]["hash"]
        .as_str()
        .context("node returned no hash")?;
    println!("hash     {hash}");

    for _ in 0..15 {
        std::thread::sleep(std::time::Duration::from_secs(2));
        let Ok(tx) = rpc(url, "tx", json!({ "transaction": hash })) else {
            continue;
        };
        if tx["validated"] != true {
            continue;
        }
        let outcome = tx["meta"]["TransactionResult"].as_str().unwrap_or("?");
        println!("ledger   {outcome} in ledger {}", tx["ledger_index"]);
        for entry in tx["meta"]["HookExecutions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let e = &entry["HookExecution"];
            let text = hex::decode(e["HookReturnString"].as_str().unwrap_or(""))
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let raw =
                u64::from_str_radix(e["HookReturnCode"].as_str().unwrap_or("0"), 16).unwrap_or(0);
            let return_code = if raw >> 63 == 1 {
                -((raw & (u64::MAX >> 1)) as i64)
            } else {
                raw as i64
            };
            let verdict = match e["HookResult"].as_u64() {
                Some(3) => "accept",
                Some(2) => "rollback",
                Some(1) => "wasm error",
                _ => "?",
            };
            println!(
                "hook     {verdict} on {}: {text:?} code {return_code}, {} emitted",
                e["HookAccount"].as_str().unwrap_or("?"),
                e["HookEmitCount"],
            );
        }
        // Counted from the ledger entries the transaction touched: the
        // HookStateChangeCount field of a hook execution does not match the
        // entries actually written.
        let mut state = [0usize; 3];
        for node in tx["meta"]["AffectedNodes"].as_array().into_iter().flatten() {
            for (i, kind) in ["CreatedNode", "ModifiedNode", "DeletedNode"]
                .iter()
                .enumerate()
            {
                if node[kind]["LedgerEntryType"] == "HookState" {
                    state[i] += 1;
                }
            }
        }
        if state != [0; 3] {
            println!(
                "state    {} created, {} modified, {} deleted",
                state[0], state[1], state[2]
            );
        }
        if outcome != "tesSUCCESS" {
            bail!("the transaction failed");
        }
        return Ok(());
    }
    bail!("the transaction was not validated within 30 seconds")
}

pub(crate) fn hex_or_text(s: &str) -> Result<Vec<u8>> {
    match s.strip_prefix("0x") {
        Some(h) => Ok(hex::decode(h)?),
        None => Ok(s.as_bytes().to_vec()),
    }
}

fn send(account_file: &Path, kind: xrpl::Kind, params: &[String], url: &str) -> Result<()> {
    let acct = load_account(account_file)?;
    let params = parse_params(params)?;
    let now = chain(url, &acct.address())?;
    let mut tx = xrpl::SimpleTx {
        network_id: now.network_id,
        sequence: now.sequence,
        last_ledger_sequence: now.current + 20,
        fee_drops: 0,
        kind,
        params,
    };
    tx.fee_drops = quote_fee(url, &tx.fee_blob(&acct)?)?;
    println!("account  {}", acct.address());
    println!("fee      {} drops", tx.fee_drops);
    report(url, &submit(url, &tx.signed_blob(&acct)?)?)
}
