//! `hooks serve`: a local web interface for writing, compiling, deploying
//! and testing hooks.
//!
//! Rust cannot be compiled in the browser, so the page talks to this server,
//! which runs cargo. It listens on 127.0.0.1 only, and every API request
//! must carry a token that is generated at startup and embedded in the page,
//! so other websites cannot drive it.

use crate::{
    chain, namespace_bytes, quote_fee, rpc, set_hook, submit, wasm, xrpl, HookOptions, TARGET,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use tiny_http::{Header, Method, Request, Response, Server};

const PAGE: &str = include_str!("../web/index.html");

/// `(group, name, source)` of every example hook, collected by `build.rs`.
const TEMPLATES: &[(&str, &str, &str)] = include!(concat!(env!("OUT_DIR"), "/templates.rs"));

struct State {
    dir: PathBuf,
    token: String,
    host: String,
    dependency: String,
    wasm: Option<Vec<u8>>,
}

pub fn serve(port: u16, hooks_path: Option<PathBuf>) -> Result<()> {
    let dir = std::env::current_dir()?.join(".hooks-builder");
    fs::create_dir_all(&dir)?;

    let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("../hooks");
    let dependency = match hooks_path.or_else(|| local.exists().then_some(local)) {
        Some(p) => {
            let p = p
                .canonicalize()
                .with_context(|| format!("{}", p.display()))?;
            format!("{{ path = {:?} }}", p.display().to_string())
        }
        None => format!("{:?}", env!("CARGO_PKG_VERSION")),
    };

    let mut token = [0u8; 16];
    getrandom::getrandom(&mut token).map_err(|e| anyhow!("no randomness: {e}"))?;
    let host = format!("127.0.0.1:{port}");
    let server = Server::http(&host).map_err(|e| anyhow!("cannot listen on {host}: {e}"))?;
    let mut state = State {
        dir,
        token: hex::encode(token),
        host,
        dependency,
        wasm: None,
    };

    println!("serving  http://{}", state.host);
    println!("data     {}", state.dir.display());
    for mut request in server.incoming_requests() {
        let (status, content_type, body) = route(&mut state, &mut request);
        let header = Header::from_bytes(&b"Content-Type"[..], content_type.as_bytes()).unwrap();
        let _ = request.respond(
            Response::from_string(body)
                .with_status_code(status)
                .with_header(header),
        );
    }
    Ok(())
}

fn header<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}

fn route(state: &mut State, request: &mut Request) -> (u16, &'static str, String) {
    const JSON: &str = "application/json";
    // Refuse requests addressed to another name (DNS rebinding).
    let host = header(request, "Host").unwrap_or("");
    if host != state.host && host != state.host.replace("127.0.0.1", "localhost") {
        return (403, "text/plain", "forbidden".into());
    }
    let url = request.url().to_string();
    if request.method() == &Method::Get && (url == "/" || url.starts_with("/?")) {
        return (
            200,
            "text/html; charset=utf-8",
            PAGE.replace("{{token}}", &state.token),
        );
    }
    if !url.starts_with("/api/") {
        return (404, "text/plain", "not found".into());
    }
    if header(request, "X-Hooks-Token") != Some(state.token.as_str()) {
        return (
            403,
            JSON,
            json!({ "error": "missing or wrong token; reload the page" }).to_string(),
        );
    }
    let mut text = String::new();
    let body: Value = match request.as_reader().take(4 << 20).read_to_string(&mut text) {
        Ok(_) if text.is_empty() => json!({}),
        Ok(_) => serde_json::from_str(&text).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    match api(state, &url, &body) {
        Ok(v) => (200, JSON, v.to_string()),
        Err(e) => (400, JSON, json!({ "error": format!("{e:#}") }).to_string()),
    }
}

fn text<'a>(body: &'a Value, key: &str) -> Result<&'a str> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("`{key}` is required"))
}

fn api(state: &mut State, url: &str, body: &Value) -> Result<Value> {
    match url {
        "/api/state" => Ok(json!({
            "templates": TEMPLATES.iter().map(|(group, name, source)| json!({
                "group": group,
                "name": name,
                // The first paragraph of the file's doc comment.
                "description": source.lines()
                    .take_while(|l| l.starts_with("//!") && l.trim() != "//!")
                    .map(|l| l.trim_start_matches("//!").trim())
                    .collect::<Vec<_>>().join(" "),
                "source": source,
            })).collect::<Vec<_>>(),
            "accounts": public_accounts(state)?,
            "transaction_types": xrpl::TRANSACTION_TYPES.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            "compiled": state.wasm.as_ref().map(Vec::len),
        })),
        "/api/compile" => compile(state, text(body, "source")?),
        "/api/accounts/create" => {
            let account = xrpl::Account::generate()?;
            add_account(state, text(body, "name")?, &account)
        }
        "/api/accounts/import" => {
            let account = xrpl::Account::from_secret_hex(text(body, "secret")?.trim())?;
            add_account(state, text(body, "name")?, &account)
        }
        "/api/accounts/remove" => {
            let address = text(body, "address")?;
            let mut accounts = load_accounts(state)?;
            accounts.retain(|a| a["address"] != address);
            save_accounts(state, &accounts)?;
            Ok(json!({ "accounts": public_accounts(state)? }))
        }
        "/api/accounts/fund" => {
            let response = ureq::post(text(body, "faucet")?)
                .send_json(json!({ "destination": text(body, "address")? }))
                .context("faucet request failed")?;
            Ok(json!({ "response": response.into_string().unwrap_or_default() }))
        }
        "/api/accounts/info" => {
            let (rpc_url, address) = (text(body, "rpc")?, text(body, "address")?);
            let info = rpc(
                rpc_url,
                "account_info",
                json!({ "account": address, "ledger_index": "current" }),
            )?;
            let objects = rpc(
                rpc_url,
                "account_objects",
                json!({ "account": address, "type": "hook" }),
            )
            .unwrap_or(Value::Null);
            // Each entry of the Hooks array is one position in the chain;
            // an empty position has no HookHash.
            let hooks: Vec<Value> = objects["account_objects"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|o| o["Hooks"].as_array().into_iter().flatten().enumerate())
                .filter(|(_, h)| h["Hook"]["HookHash"].is_string())
                .map(|(position, h)| json!({ "position": position, "hash": h["Hook"]["HookHash"] }))
                .collect();
            Ok(json!({ "balance": info["account_data"]["Balance"], "hooks": hooks }))
        }
        "/api/deploy" => {
            let wasm = state.wasm.as_ref().context("compile a hook first")?;
            let account = find_account(state, text(body, "address")?)?;
            let types: Vec<String> = body["hook_on"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if types.is_empty() {
                bail!("choose at least one transaction type");
            }
            let namespace = body["namespace"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let options = HookOptions {
                hook_on: xrpl::hook_on(&types)?,
                namespace: namespace_bytes(namespace)?,
                fee: body["fee"].as_u64(),
                position: 0,
                params: Vec::new(),
                grants: Vec::new(),
                delete: false,
            };
            let (fee, result) = set_hook(text(body, "rpc")?, &account, wasm, &options)?;
            Ok(json!({ "fee": fee, "result": summary(&result) }))
        }
        "/api/hooks/remove" => {
            let account = find_account(state, text(body, "address")?)?;
            let position = body["position"].as_u64().context("missing `position`")? as usize;
            let options = HookOptions {
                hook_on: [0; 32],
                namespace: [0; 32],
                fee: None,
                position,
                params: Vec::new(),
                grants: Vec::new(),
                delete: true,
            };
            let (fee, result) = set_hook(text(body, "rpc")?, &account, &[], &options)?;
            Ok(json!({ "fee": fee, "result": summary(&result) }))
        }
        "/api/transaction" => {
            let rpc_url = text(body, "rpc")?;
            let account = find_account(state, text(body, "address")?)?;
            let destination = match body["destination"].as_str().filter(|s| !s.is_empty()) {
                Some(d) => Some(xrpl::decode_address(d)?),
                None => None,
            };
            let kind = match text(body, "type")? {
                "Payment" => xrpl::Kind::Payment {
                    destination: destination.context("a payment needs a destination")?,
                    amount: xrpl::Amount::Drops(
                        body["drops"].as_u64().context("`drops` is required")?,
                    ),
                    source_tag: None,
                    invoice_id: None,
                },
                "Invoke" => xrpl::Kind::Invoke {
                    destination,
                    blob: None,
                },
                other => bail!("unsupported transaction type `{other}`"),
            };
            let now = chain(rpc_url, &account.address())?;
            let mut tx = xrpl::SimpleTx {
                network_id: now.network_id,
                sequence: now.sequence,
                last_ledger_sequence: now.current + 20,
                fee_drops: 0,
                kind,
                params: Vec::new(),
            };
            tx.fee_drops = quote_fee(rpc_url, &tx.fee_blob(&account)?)?;
            let result = submit(rpc_url, &tx.signed_blob(&account)?)?;
            Ok(json!({ "fee": tx.fee_drops, "result": summary(&result) }))
        }
        _ => bail!("unknown endpoint {url}"),
    }
}

fn summary(result: &Value) -> Value {
    json!({
        "engine_result": result["engine_result"],
        "engine_result_message": result["engine_result_message"],
        "hash": result["tx_json"]["hash"],
    })
}

fn accounts_file(state: &State) -> PathBuf {
    state.dir.join("accounts.json")
}

fn load_accounts(state: &State) -> Result<Vec<Value>> {
    match fs::read_to_string(accounts_file(state)) {
        Ok(text) => Ok(serde_json::from_str(&text)?),
        Err(_) => Ok(Vec::new()),
    }
}

fn save_accounts(state: &State, accounts: &[Value]) -> Result<()> {
    fs::write(
        accounts_file(state),
        serde_json::to_string_pretty(accounts)? + "\n",
    )?;
    Ok(())
}

/// Names and addresses only: secrets never leave the server.
fn public_accounts(state: &State) -> Result<Vec<Value>> {
    Ok(load_accounts(state)?
        .iter()
        .map(|a| json!({ "name": a["name"], "address": a["address"] }))
        .collect())
}

fn add_account(state: &State, name: &str, account: &xrpl::Account) -> Result<Value> {
    let mut accounts = load_accounts(state)?;
    if accounts.iter().any(|a| a["address"] == account.address()) {
        bail!("that account is already in the list");
    }
    accounts.push(json!({
        "name": name,
        "address": account.address(),
        "secret": account.secret_hex(),
        "key_type": "ed25519",
    }));
    save_accounts(state, &accounts)?;
    Ok(json!({ "accounts": public_accounts(state)? }))
}

fn find_account(state: &State, address: &str) -> Result<xrpl::Account> {
    let accounts = load_accounts(state)?;
    let entry = accounts
        .iter()
        .find(|a| a["address"] == address)
        .context("unknown account")?;
    xrpl::Account::from_secret_hex(entry["secret"].as_str().context("account has no secret")?)
}

fn write_if_changed(path: &Path, contents: &str) -> Result<()> {
    if fs::read_to_string(path).ok().as_deref() != Some(contents) {
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, contents)?;
    }
    Ok(())
}

fn compile(state: &mut State, source: &str) -> Result<Value> {
    let project = state.dir.join("project");
    write_if_changed(
        &project.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"hook\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nhooks-rs-next = {}\n\n\
             [profile.release]\nopt-level = \"z\"\nlto = true\ncodegen-units = 1\n\
             panic = \"abort\"\nstrip = true\n\n[workspace]\n",
            state.dependency
        ),
    )?;
    write_if_changed(
        &project.join(".cargo/config.toml"),
        "[target.wasm32-unknown-unknown]\nrustflags = [\"-C\", \"target-cpu=mvp\"]\n",
    )?;
    write_if_changed(&project.join("src/lib.rs"), source)?;

    let output = Command::new("cargo")
        .args([
            "build",
            "--release",
            "--target",
            TARGET,
            "--message-format=json",
        ])
        .current_dir(&project)
        .output()
        .context("could not run cargo")?;

    let mut diagnostics = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if message["reason"] != "compiler-message" {
            continue;
        }
        let m = &message["message"];
        let span = m["spans"].as_array().and_then(|s| {
            s.iter()
                .find(|s| s["is_primary"] == true && s["file_name"] == "src/lib.rs")
        });
        diagnostics.push(json!({
            "level": m["level"],
            "message": m["message"],
            "rendered": m["rendered"],
            "line": span.map(|s| &s["line_start"]),
            "column": span.map(|s| &s["column_start"]),
            "end_line": span.map(|s| &s["line_end"]),
            "end_column": span.map(|s| &s["column_end"]),
        }));
    }
    if !output.status.success() {
        state.wasm = None;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let last = stderr
            .lines()
            .filter(|l| l.starts_with("error"))
            .last()
            .unwrap_or("build failed");
        return Ok(json!({ "ok": false, "diagnostics": diagnostics, "summary": last }));
    }

    let built = project
        .join("target")
        .join(TARGET)
        .join("release/hook.wasm");
    let raw = fs::read(&built).with_context(|| format!("{} not found", built.display()))?;
    let (cleaned, report) = wasm::clean(&raw)?;
    let response = json!({
        "ok": true,
        "diagnostics": diagnostics,
        "size": cleaned.len(),
        "raw_size": raw.len(),
        "imports": report.imports,
        "functions": report.functions,
        "loops": report.loops,
        "depth": report.max_depth,
        "warnings": report.warnings(),
        "wasm": hex::encode(&cleaned),
    });
    state.wasm = Some(cleaned);
    Ok(response)
}
