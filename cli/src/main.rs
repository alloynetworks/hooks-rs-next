//! `hooks`: create, build and deploy Xahau hooks written in Rust.

mod compliance;
mod serve;
mod wasm;
mod xrpl;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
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
    /// Do not sign: write the transaction of `deploy`, `remove` or `send`
    /// for this account to a file, to sign elsewhere and send with
    /// `hooks submit`. A hook's code is then installed from the account
    /// file's account first, and this account installs it by hash
    #[arg(long, global = true, value_name = "ADDRESS")]
    unsigned: Option<String>,
    /// Public key that will sign for --unsigned, as 66 hex digits. With it
    /// the file also holds the exact bytes to sign
    #[arg(long, global = true, value_name = "HEX")]
    public_key: Option<String>,
    /// Where --unsigned writes the transaction
    #[arg(long, global = true, default_value = "unsigned.json")]
    out: PathBuf,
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
        /// Install the hook that is already on the ledger under this hash,
        /// instead of building and sending code
        #[arg(long, conflicts_with_all = ["example", "wasm"])]
        hash: Option<String>,
        /// Install this compiled hook file as it is, instead of building one
        #[arg(long, value_name = "FILE", conflicts_with = "example")]
        wasm: Option<PathBuf>,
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
    /// Send a transaction that was exported with --unsigned and signed
    /// elsewhere, wait for it, and show what hooks did
    Submit {
        /// The file --unsigned wrote
        #[arg(default_value = "unsigned.json")]
        file: PathBuf,
        /// Signature over the file's `signing_bytes`, as hex
        #[arg(long)]
        signature: Option<String>,
        /// Or the whole signed transaction, as hex
        #[arg(long)]
        signed_blob: Option<String>,
        /// JSON-RPC endpoint of a Xahau node; the one in the file if omitted
        #[arg(long)]
        rpc: Option<String>,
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
        /// Serve strangers: keep no keys on this machine. Accounts live in
        /// each visitor's browser, keys are refused on mainnet, and
        /// compiling is limited
        #[arg(long, conflicts_with = "local_node")]
        public: bool,
        /// With --public: how many compiles run at once; the rest wait in
        /// a queue
        #[arg(long, default_value_t = 4, requires = "public", value_parser = clap::value_parser!(u8).range(1..=64))]
        compiles: u8,
    },
}

fn main() {
    let cli = Cli::parse();
    let signer = match &cli.unsigned {
        Some(address) => external_signer(address, cli.public_key.as_deref()),
        None => Ok(None),
    };
    let done = signer.and_then(|s| run(cli.command, &cli.account_file, s, &cli.out));
    if let Err(e) = done {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// The signer --unsigned and --public-key describe.
pub(crate) fn external_signer(address: &str, public_key: Option<&str>) -> Result<Option<Signer>> {
    let id = xrpl::decode_address(address.trim())?;
    let key = match public_key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => Some(
            hex::decode(k)
                .ok()
                .and_then(|b| <[u8; 33]>::try_from(b).ok())
                .context("a public key is 66 hex digits")?,
        ),
        None => None,
    };
    Ok(Some(Signer::External { id, key }))
}

fn run(cmd: Cmd, account_file: &Path, external: Option<Signer>, out: &Path) -> Result<()> {
    // Who signs: the account file, or someone else for --unsigned.
    let mut external = external;
    let mut signer = || -> Result<Signer> {
        match external.take() {
            Some(signer) => Ok(signer),
            None => Ok(Signer::Key(load_account(account_file)?)),
        }
    };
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
            hash,
            wasm,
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
                hash: match hash {
                    Some(h) => Some(
                        hex::decode(&h)
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .context("--hash is 64 hex digits")?,
                    ),
                    None => None,
                },
            };
            deploy(
                account_file,
                &signer()?,
                &options,
                &rpc,
                example.as_deref(),
                wasm.as_deref(),
                out,
            )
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
                hash: None,
            };
            let acct = signer()?;
            println!("account  {}", acct.address());
            match sign_hook(&rpc, &acct, &[], &options, out, None)? {
                Some(result) => report(&rpc, &result),
                None => Ok(()),
            }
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
            send(&signer()?, kind, &params, &rpc, out)
        }
        Cmd::Submit {
            file,
            signature,
            signed_blob,
            rpc,
        } => submit_signed(
            account_file,
            &file,
            signature.as_deref(),
            signed_blob.as_deref(),
            rpc.as_deref(),
        ),
        Cmd::Serve {
            port,
            hooks_path,
            local_node,
            public,
            compiles,
        } => serve::serve(port, hooks_path, local_node, public, compiles as usize),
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
    /// Install the hook already on the ledger under this hash.
    pub hash: Option<[u8; 32]>,
}

/// Ledgers a transaction signed elsewhere stays valid: about an hour.
pub(crate) const EXTERNAL_WINDOW: u32 = 900;

/// Who signs a transaction.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Signer {
    /// A key held on this machine.
    Key(xrpl::Account),
    /// Someone else: a wallet, a device or a signing service. With its
    /// public key the transaction can be handed over as bytes to sign.
    External { id: [u8; 20], key: Option<[u8; 33]> },
}

/// A transaction, signed here or waiting for a signature from elsewhere.
pub(crate) enum Prepared {
    Signed(String),
    Unsigned(Unsigned),
}

pub(crate) struct Unsigned {
    /// The transaction without a signature, as hex.
    pub blob: String,
    /// The exact bytes to sign, when the signer's public key is known.
    pub signing_bytes: Option<String>,
    /// Where in `blob` the signature goes, in bytes.
    pub signature_at: usize,
    pub last_ledger: u32,
}

impl Unsigned {
    /// The signed transaction, from a signature over `signing_bytes`.
    pub fn with_signature(&self, signature: &str) -> Result<String> {
        if self.signing_bytes.is_none() {
            bail!("a signature alone needs the public key in the transaction: export it with the public key, or bring back the whole signed transaction");
        }
        let signature = hex::decode(signature.trim()).context("the signature is hex")?;
        Ok(hex::encode_upper(xrpl::attach_signature(
            &hex::decode(&self.blob)?,
            self.signature_at,
            &signature,
        )?))
    }
}

impl Signer {
    pub fn id(&self) -> [u8; 20] {
        match self {
            Signer::Key(account) => account.account_id(),
            Signer::External { id, .. } => *id,
        }
    }

    pub fn address(&self) -> String {
        xrpl::encode_address(&self.id())
    }

    /// Ledgers a transaction stays valid: signing elsewhere takes longer
    /// than a key on this machine, so it gets about an hour.
    pub fn window(&self) -> u32 {
        match self {
            Signer::Key(_) => 20,
            Signer::External { .. } => EXTERNAL_WINDOW,
        }
    }

    /// Signs here, or prepares the transaction for the other signer.
    pub fn prepare(
        &self,
        last_ledger: u32,
        signed: impl FnOnce(&xrpl::Account) -> Result<String>,
        unsigned: impl FnOnce(&[u8; 20], Option<&[u8; 33]>) -> Result<(Vec<u8>, usize)>,
    ) -> Result<Prepared> {
        match self {
            Signer::Key(account) => Ok(Prepared::Signed(signed(account)?)),
            Signer::External { id, key } => {
                let (blob, signature_at) = unsigned(id, key.as_ref())?;
                Ok(Prepared::Unsigned(Unsigned {
                    signing_bytes: key.map(|_| hex::encode_upper(xrpl::signing_bytes(&blob))),
                    blob: hex::encode_upper(blob),
                    signature_at,
                    last_ledger,
                }))
            }
        }
    }
}

/// The hash a hook's code is stored under on the ledger: the first half of
/// its SHA-512.
pub(crate) fn hook_hash(wasm: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&Sha512::digest(wasm)[..32]);
    hash
}

/// Waits until a transaction is in a validated ledger and returns it.
pub(crate) fn wait_validated(url: &str, hash: &str, seconds: u64) -> Result<Value> {
    for _ in 0..seconds / 2 {
        std::thread::sleep(std::time::Duration::from_secs(2));
        if let Ok(tx) = rpc(url, "tx", json!({ "transaction": hash })) {
            if tx["validated"] == true {
                return Ok(tx);
            }
        }
    }
    bail!("the transaction was not validated within {seconds} seconds")
}

/// Submits a transaction signed here. One to be signed elsewhere is
/// written to `out` with what to do next, and nothing is sent.
fn submit_or_export(
    url: &str,
    signer: &Signer,
    fee: u64,
    prepared: Prepared,
    out: &Path,
    staged: Option<&str>,
) -> Result<Option<Value>> {
    println!("fee      {fee} drops");
    let unsigned = match prepared {
        Prepared::Signed(blob) => return Ok(Some(submit(url, &blob)?)),
        Prepared::Unsigned(unsigned) => unsigned,
    };
    let file = json!({
        "account": signer.address(),
        "rpc": url,
        "fee_drops": fee,
        "last_ledger_sequence": unsigned.last_ledger,
        "unsigned_blob": unsigned.blob,
        "signing_bytes": unsigned.signing_bytes,
        "signature_at": unsigned.signature_at,
        // The account holding a staged copy of the hook's code.
        "staged": staged,
    });
    fs::write(out, serde_json::to_string_pretty(&file)? + "\n")
        .with_context(|| format!("could not write {}", out.display()))?;
    println!("unsigned written to {}", out.display());
    println!(
        "valid    until ledger {}, about an hour",
        unsigned.last_ledger
    );
    if unsigned.signing_bytes.is_some() {
        println!("sign     `signing_bytes`: an ed25519 key signs the bytes, a secp256k1 key");
        println!("         signs the first half of their SHA-512. Then:");
        println!("         hooks submit {} --signature <hex>", out.display());
    } else {
        println!("sign     `unsigned_blob` with the account's wallet or signing tool, then:");
        println!(
            "         hooks submit {} --signed-blob <hex>",
            out.display()
        );
    }
    Ok(None)
}

/// Sends a transaction exported with --unsigned, now that it is signed.
fn submit_signed(
    account_file: &Path,
    file: &Path,
    signature: Option<&str>,
    signed_blob: Option<&str>,
    rpc_url: Option<&str>,
) -> Result<()> {
    let text = fs::read_to_string(file).with_context(|| {
        format!(
            "{} not found: export a transaction with --unsigned",
            file.display()
        )
    })?;
    let export: Value = serde_json::from_str(&text)?;
    let url = rpc_url
        .or(export["rpc"].as_str())
        .context("the file names no node: pass --rpc")?;
    let blob = match (signed_blob, signature) {
        (Some(blob), None) => blob.trim().to_uppercase(),
        (None, Some(signature)) => Unsigned {
            blob: export["unsigned_blob"].as_str().unwrap_or("").to_string(),
            signing_bytes: export["signing_bytes"].as_str().map(String::from),
            signature_at: export["signature_at"].as_u64().unwrap_or(0) as usize,
            last_ledger: 0,
        }
        .with_signature(signature)?,
        _ => bail!("pass --signature <hex> or --signed-blob <hex>"),
    };
    println!("account  {}", export["account"].as_str().unwrap_or("?"));
    let outcome = report(url, &submit(url, &blob)?);
    // A staged copy of the code has served once the install is in a ledger.
    if let (Some(staged), Ok(staging)) = (export["staged"].as_str(), load_account(account_file)) {
        if outcome.is_ok() && staging.address() == staged {
            match unstage(url, &staging) {
                Ok(()) => println!("staged   copy removed from {staged}"),
                Err(e) => println!("staged   copy left on {staged}: {e:#}"),
            }
        } else if outcome.is_ok() {
            println!("staged   copy is still on {staged}: remove it with that account's file");
        }
    }
    outcome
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
    match prepare_hook(url, &Signer::Key(acct.clone()), wasm, options)? {
        (fee, Prepared::Signed(blob)) => Ok((fee, submit(url, &blob)?)),
        _ => bail!("a key on this machine always signs"),
    }
}

/// The same from the terminal, for either kind of signer. `None` when the
/// transaction was written to `out` instead of sent.
fn sign_hook(
    url: &str,
    signer: &Signer,
    wasm: &[u8],
    options: &HookOptions,
    out: &Path,
    staged: Option<&str>,
) -> Result<Option<Value>> {
    let (fee, prepared) = prepare_hook(url, signer, wasm, options)?;
    submit_or_export(url, signer, fee, prepared, out, staged)
}

/// What the node asks for installing the hook, in drops. Nothing is sent.
pub(crate) fn hook_fee(
    url: &str,
    signer: &Signer,
    wasm: &[u8],
    options: &HookOptions,
) -> Result<u64> {
    Ok(prepare_hook(url, signer, wasm, options)?.0)
}

/// The SetHook transaction and its fee: signed for a key on this machine,
/// unsigned for a signer elsewhere.
pub(crate) fn prepare_hook(
    url: &str,
    signer: &Signer,
    wasm: &[u8],
    options: &HookOptions,
) -> Result<(u64, Prepared)> {
    if options.position > 9 {
        bail!("an account holds at most 10 hooks: position must be 0 to 9");
    }
    let now = chain(url, &signer.address())?;
    let mut tx = xrpl::SetHook {
        network_id: now.network_id,
        sequence: now.sequence,
        last_ledger_sequence: now.current + signer.window(),
        fee_drops: 0,
        hook_on: options.hook_on,
        namespace: options.namespace,
        wasm,
        position: options.position,
        params: options.params.clone(),
        grants: options.grants.clone(),
        delete: options.delete,
        collect: options.collect,
        hash: options.hash,
    };
    tx.fee_drops = match options.fee {
        Some(f) => f,
        None => quote_fee(url, &tx.fee_blob(&signer.id())?).context("pass --fee <drops>")?,
    };
    let prepared = signer.prepare(
        tx.last_ledger_sequence,
        |account| tx.signed_blob(account),
        |id, key| tx.unsigned(id, key),
    )?;
    Ok((tx.fee_drops, prepared))
}

fn deploy(
    account_file: &Path,
    signer: &Signer,
    options: &HookOptions,
    url: &str,
    example: Option<&str>,
    wasm_file: Option<&Path>,
    out: &Path,
) -> Result<()> {
    println!("account  {}", signer.address());
    let sent = |result: Option<Value>| match result {
        Some(result) => report(url, &result),
        None => Ok(()),
    };
    // By hash: the code is on the ledger already, nothing to build.
    if options.hash.is_some() {
        return sent(sign_hook(url, signer, &[], options, out, None)?);
    }
    let wasm = match wasm_file {
        Some(file) => read_hook(file)?,
        None => fs::read(build(example)?)?,
    };
    let Signer::External { .. } = signer else {
        return sent(sign_hook(url, signer, &wasm, options, out, None)?);
    };

    // A signer elsewhere gets a small transaction, not one carrying code.
    // So the account file's account puts the code on the ledger first, and
    // the other account installs it by its hash.
    let staging = load_account(account_file)?;
    let hash = stage(url, &staging, &wasm)?;
    println!(
        "staged   {} on {}",
        hex::encode_upper(hash),
        staging.address()
    );
    let by_hash = HookOptions {
        hash: Some(hash),
        fee: None,
        ..clone_options(options)
    };
    // The staged copy stays until `hooks submit` has sent the install.
    let staged = staging.address();
    sent(sign_hook(url, signer, &[], &by_hash, out, Some(&staged))?)
}

/// Reads a compiled hook to install as it is: the bytes are not changed, so
/// its hash stays the one its author published. The ledger's rules are
/// checked first, since a refused install still costs the fee.
fn read_hook(file: &Path) -> Result<Vec<u8>> {
    let bytes = fs::read(file).with_context(|| format!("could not read {}", file.display()))?;
    if !bytes.starts_with(b"\0asm") {
        bail!("{} is not a WebAssembly file", file.display());
    }
    let (_, report) = wasm::clean(&bytes)
        .with_context(|| format!("{} is not a hook the ledger would take", file.display()))?;
    println!("hook     {} ({} bytes)", file.display(), bytes.len());
    println!("hash     {}", hex::encode_upper(hook_hash(&bytes)));
    println!(
        "code     {} functions, {} loops, nesting depth {}, worst-case count {}",
        report.functions, report.loops, report.max_depth, report.worst_case
    );
    for warning in report.warnings() {
        println!("warning  {warning}");
    }
    if !report.dropped_exports.is_empty() {
        println!(
            "warning  the file exports more than a hook may ({}): the ledger may refuse it",
            report.dropped_exports.join(" ")
        );
    }
    Ok(bytes)
}

fn clone_options(o: &HookOptions) -> HookOptions {
    HookOptions {
        hook_on: o.hook_on,
        namespace: o.namespace,
        fee: o.fee,
        position: o.position,
        params: o.params.clone(),
        grants: o.grants.clone(),
        delete: o.delete,
        collect: o.collect,
        hash: o.hash,
    }
}

/// Puts a hook's code on the ledger by installing it on `staging`, where it
/// fires on nothing, so another account can install it by hash. Returns
/// the hash.
pub(crate) fn stage(url: &str, staging: &xrpl::Account, wasm: &[u8]) -> Result<[u8; 32]> {
    let options = HookOptions {
        hook_on: xrpl::hook_on(&[])?,
        namespace: [0; 32],
        fee: None,
        position: 0,
        params: Vec::new(),
        grants: Vec::new(),
        delete: false,
        collect: false,
        hash: None,
    };
    let (_, result) = set_hook(url, staging, wasm, &options)
        .with_context(|| format!("staging the code on {}", staging.address()))?;
    let code = result["engine_result"].as_str().unwrap_or("?");
    let hash = result["tx_json"]["hash"].as_str().unwrap_or("");
    if code != "tesSUCCESS" || hash.is_empty() {
        bail!("staging the code on {} failed: {code}", staging.address());
    }
    let tx = wait_validated(url, hash, 40)?;
    if tx["meta"]["TransactionResult"] != "tesSUCCESS" {
        bail!(
            "staging the code on {} failed: {}",
            staging.address(),
            tx["meta"]["TransactionResult"]
        );
    }
    Ok(hook_hash(wasm))
}

/// Removes the staged copy.
pub(crate) fn unstage(url: &str, staging: &xrpl::Account) -> Result<()> {
    let options = HookOptions {
        hook_on: [0; 32],
        namespace: [0; 32],
        fee: None,
        position: 0,
        params: Vec::new(),
        grants: Vec::new(),
        delete: true,
        collect: false,
        hash: None,
    };
    let (_, result) = set_hook(url, staging, &[], &options)?;
    match result["engine_result"].as_str() {
        Some("tesSUCCESS") => Ok(()),
        other => bail!("{}", other.unwrap_or("no answer")),
    }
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

fn send(signer: &Signer, kind: xrpl::Kind, params: &[String], url: &str, out: &Path) -> Result<()> {
    let acct = signer;
    let params = parse_params(params)?;
    let now = chain(url, &acct.address())?;
    let mut tx = xrpl::SimpleTx {
        network_id: now.network_id,
        sequence: now.sequence,
        last_ledger_sequence: now.current + signer.window(),
        fee_drops: 0,
        kind,
        params,
    };
    tx.fee_drops = quote_fee(url, &tx.fee_blob(&acct.id())?)?;
    println!("account  {}", acct.address());
    let prepared = signer.prepare(
        tx.last_ledger_sequence,
        |account| tx.signed_blob(account),
        |id, key| tx.unsigned(id, key),
    )?;
    match submit_or_export(url, signer, tx.fee_drops, prepared, out, None)? {
        Some(result) => report(url, &result),
        None => Ok(()),
    }
}
