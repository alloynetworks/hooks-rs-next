//! `hooks serve`: a local web interface for writing, compiling, deploying
//! and testing hooks.
//!
//! Rust cannot be compiled in the browser, so the page talks to this server,
//! which runs cargo. It listens on 127.0.0.1 only, and every API request
//! must carry a token that is generated at startup and embedded in the page,
//! so other websites cannot drive it. The page loads no script, style or font
//! from anywhere else: the editor is compiled into this binary, and a
//! Content-Security-Policy refuses anything the server did not send.

use crate::{
    agent, chain, compliance, hex_or_text, hook_fee, namespace_bytes, prepare_hook, quote_fee, rpc,
    set_agent, stage, submit, unstage, wasm, write_private, xrpl, HookOptions, Prepared, Signer,
    Unsigned, TARGET,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

const PAGE: &str = include_str!("../web/index.html");
const COMPLIANCE_PAGE: &str = include_str!("../web/compliance.html");
const HELP_PAGE: &str = include_str!("../web/help.html");

/// The Monaco editor (MIT, see `web/vendor/monaco/LICENSE`), served under
/// `/vs/`. Only the files the page needs: the editor, its worker, its icon
/// font and the Rust grammar.
macro_rules! monaco {
    ($($path:literal),* $(,)?) => {
        &[$(($path, include_bytes!(concat!("../web/vendor/monaco/vs/", $path)) as &[u8])),*]
    };
}
const MONACO: &[(&str, &[u8])] = monaco![
    "loader.js",
    "editor/editor.main.js",
    "editor/editor.main.css",
    "editor/editor.main.nls.js",
    "base/worker/workerMain.js",
    "base/common/worker/simpleWorker.nls.js",
    "basic-languages/rust/rust.js",
    "base/browser/ui/codicons/codicon/codicon.ttf",
];

/// `(group, name, source)` of every example hook, collected by `build.rs`.
const TEMPLATES: &[(&str, &str, &str)] = include!(concat!(env!("OUT_DIR"), "/templates.rs"));

/// Each worker has a copy. What the workers share is behind a lock; the
/// rest is fixed at startup or belongs to the request being answered.
#[derive(Clone)]
struct State {
    dir: PathBuf,
    token: String,
    host: String,
    dependency: String,
    wasm: Arc<Mutex<Option<Vec<u8>>>>,
    /// Transactions waiting to be signed elsewhere, by request id.
    pending: Arc<Mutex<HashMap<String, Pending>>>,
    /// The folders compiles run in, and who waits for one.
    compiler: Arc<Mutex<Compiler>>,
    /// One user's tool answers one request at a time: its accounts are a
    /// file that requests read and rewrite.
    serial: Arc<Mutex<()>>,
    /// Serving strangers: no account is kept on this machine. The fields
    /// below describe the request being answered, and only then.
    public: bool,
    /// The accounts the request brought along, from the visitor's browser.
    carried: Vec<Value>,
    /// Whether answering changed them, so the page has to keep the new list.
    changed: bool,
    /// Whether the request's node is Xahau mainnet.
    mainnet: bool,
    /// Network IDs already asked for, by node address.
    networks: Arc<Mutex<HashMap<String, u64>>>,
}

/// A lock, also after a request panicked while holding it.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

struct Compiler {
    /// Project folders no compile is running in.
    free: Vec<PathBuf>,
    /// Tickets of the pages waiting for a folder, first come first, and
    /// when each last asked. A page that stops asking loses its place.
    queue: VecDeque<(String, Instant)>,
}

/// A project folder for the length of one compile.
struct Slot {
    project: PathBuf,
    compiler: Arc<Mutex<Compiler>>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        locked(&self.compiler).free.push(self.project.clone());
    }
}

enum Turn {
    Now(Slot),
    /// Place in the queue, from 1, and the ticket to ask again with.
    Wait(usize, String),
}

/// A folder to compile in, or a place in the queue for one.
fn turn(state: &State, ticket: Option<&str>) -> Result<Turn> {
    let mut compiler = locked(&state.compiler);
    compiler
        .queue
        .retain(|(_, asked)| asked.elapsed() < QUEUE_PATIENCE);
    let free = compiler.free.len();
    let place = ticket.and_then(|t| compiler.queue.iter().position(|(q, _)| q == t));
    let wait = match place {
        // Those ahead in the queue have a free folder each: go.
        Some(place) if place < free => {
            compiler.queue.remove(place);
            None
        }
        Some(place) => {
            compiler.queue[place].1 = Instant::now();
            Some((place, compiler.queue[place].0.clone()))
        }
        None if compiler.queue.len() < free => None,
        None => {
            if compiler.queue.len() >= MAX_QUEUE {
                bail!("too many compiles are waiting; try again in a minute");
            }
            let mut id = [0u8; 8];
            getrandom::getrandom(&mut id).map_err(|e| anyhow!("no randomness: {e}"))?;
            compiler.queue.push_back((hex::encode(id), Instant::now()));
            Some((compiler.queue.len() - 1, hex::encode(id)))
        }
    };
    Ok(match wait {
        Some((place, ticket)) => Turn::Wait(place + 1 - free.min(place), ticket),
        None => Turn::Now(Slot {
            project: compiler.free.pop().expect("a folder is free"),
            compiler: state.compiler.clone(),
        }),
    })
}

/// A transaction handed out to be signed elsewhere.
struct Pending {
    made: Instant,
    fee: u64,
    unsigned: Unsigned,
    /// Node and account holding a staged copy of a hook's code, to remove
    /// once the request is answered either way.
    staged: Option<(String, String)>,
}

/// The name of the account that puts a hook's code on the ledger for an
/// account whose key is held elsewhere.
const STAGING: &str = "staging";

const MAINNET: u64 = 21337;
/// A transaction to sign elsewhere is worthless after this long.
const PENDING_LIFE: Duration = Duration::from_secs(2 * 60 * 60);
const MAX_PENDING: usize = 2000;
/// A page waiting for a compile asks again every second or two; one that
/// has not asked for this long has gone.
const QUEUE_PATIENCE: Duration = Duration::from_secs(10);
const MAX_QUEUE: usize = 500;
/// Public mode: how many accounts a request may carry, how large a source
/// file may be and how long one compile may take.
const MAX_CARRIED: usize = 64;
const MAX_SOURCE: usize = 256 * 1024;
const COMPILE_LIMIT: Duration = Duration::from_secs(120);
/// Public mode: words a source file may not contain, because they make the
/// compiler read files of this machine or assemble arbitrary bytes. The
/// whole text is searched, comments and strings included: telling those
/// apart here, differently from the compiler, would be a way around it.
const FORBIDDEN: &[&str] = &[
    "include",
    "include_str",
    "include_bytes",
    "env",
    "option_env",
    "asm",
    "global_asm",
    "naked_asm",
    "path",
    "link",
    "proc_macro",
    "debugger_visualizer",
];

/// The first forbidden word in a source file, as a whole identifier.
fn forbidden_word(source: &str) -> Option<&'static str> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    source
        .split(|c: char| !word(c))
        .find_map(|w| FORBIDDEN.iter().find(|f| **f == w).copied())
}

/// Whether an address is on the public internet: not this machine, not a
/// private or link-local network, not a reserved range.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && o[1] & 0xC0 == 64) // carrier-grade NAT
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // An IPv4 address written as IPv6 (mapped, or NAT64) counts as
            // that IPv4 address.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            if s[0] == 0x64 && s[1] == 0xff9b {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return is_public(IpAddr::V4([a, b, c, d].into()));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || s[0] & 0xfe00 == 0xfc00 // unique local
                || s[0] & 0xffc0 == 0xfe80) // link local
        }
    }
}

/// An HTTP client that connects to public addresses only and follows no
/// redirects. The node and faucet addresses come from the page, so without
/// this anything holding the page's token could make the server call
/// services on this machine or the local network. The check is made on the
/// addresses the connection uses, not on the name.
fn public_only_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(0)
        .resolver(|netloc: &str| -> std::io::Result<Vec<SocketAddr>> {
            let addresses: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
            match addresses.iter().find(|a| !is_public(a.ip())) {
                Some(a) => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "{} is a local or private address; start `hooks serve --local-node` \
                         to use a node on this machine or network",
                        a.ip()
                    ),
                )),
                None => Ok(addresses),
            }
        })
        .build()
}

/// Makes a path readable by its owner only.
fn owner_only(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

pub fn serve(
    port: u16,
    hooks_path: Option<PathBuf>,
    local_node: bool,
    public: bool,
    compiles: usize,
) -> Result<()> {
    let dir = std::env::current_dir()?.join(".hooks-builder");
    fs::create_dir_all(&dir)?;
    // The folder holds secret keys. Files written by an earlier version were
    // readable by everyone on the machine.
    owner_only(&dir, 0o700)?;
    if dir.join("accounts.json").exists() {
        owner_only(&dir.join("accounts.json"), 0o600)?;
    }
    if !local_node {
        set_agent(public_only_agent());
    }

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
    // One user compiles in one folder. A public site has one per compile
    // that may run at the same time.
    let folders: Vec<PathBuf> = (0..if public { compiles } else { 1 })
        .map(|i| match i {
            0 => dir.join("project"),
            i => dir.join(format!("project-{i}")),
        })
        .collect();
    let state = State {
        dir,
        token: hex::encode(token),
        host,
        dependency,
        wasm: Arc::default(),
        pending: Arc::default(),
        compiler: Arc::new(Mutex::new(Compiler {
            free: folders.clone(),
            queue: VecDeque::new(),
        })),
        serial: Arc::default(),
        public,
        carried: Vec::new(),
        changed: false,
        mainnet: false,
        networks: Arc::default(),
    };

    println!("serving  http://{}", state.host);
    println!("data     {}", state.dir.display());
    if public {
        println!("mode     public: no keys are kept here, accounts live in each visitor's browser");
        // The first build compiles the library, which takes longer than a
        // visitor's compile is allowed to.
        let accept = TEMPLATES
            .iter()
            .find(|(_, name, _)| *name == "accept")
            .map(|(_, _, source)| *source)
            .context("the accept example is missing")?;
        for folder in &folders {
            match build(&state, folder, accept, None)? {
                Ok(output) if output.status.success() => {}
                Ok(output) => bail!(
                    "the compiler does not work here: {}",
                    String::from_utf8_lossy(&output.stderr)
                ),
                Err(e) => bail!("the compiler does not work here: {e}"),
            }
        }
        println!(
            "compiler ready: {} at a time, the rest wait in a queue",
            folders.len()
        );
    }
    println!(
        "nodes    {}",
        if local_node {
            "any address (--local-node)"
        } else {
            "public addresses only (--local-node allows local ones)"
        }
    );
    // Requests are answered side by side, so that one visitor's compile or
    // slow node does not hold up the others. More workers than compiles:
    // the other requests are short.
    let server = Arc::new(server);
    let workers: Vec<_> = (0..if public { compiles + 12 } else { 4 })
        .map(|_| {
            let (server, mut state) = (server.clone(), state.clone());
            std::thread::spawn(move || {
                while let Ok(mut request) = server.recv() {
                    let (status, content_type, body, policy) = route(&mut state, &mut request);
                    let header = |name: &str, value: &str| {
                        Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap()
                    };
                    let mut response = Response::from_data(body)
                        .with_status_code(status)
                        .with_header(header("Content-Type", content_type))
                        .with_header(header("X-Content-Type-Options", "nosniff"));
                    if let Some(policy) = policy {
                        response = response
                            .with_header(header("Content-Security-Policy", &policy))
                            .with_header(header("Referrer-Policy", "no-referrer"));
                    }
                    let _ = request.respond(response);
                }
            })
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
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

/// Status, content type, body and, for the page, its Content-Security-Policy.
type Reply = (u16, &'static str, Vec<u8>, Option<String>);

fn route(state: &mut State, request: &mut Request) -> Reply {
    const JSON: &str = "application/json";
    // Refuse requests addressed to another name (DNS rebinding).
    let host = header(request, "Host").unwrap_or("");
    if host != state.host && host != state.host.replace("127.0.0.1", "localhost") {
        return (403, "text/plain", "forbidden".into(), None);
    }
    let url = request.url().to_string();
    let get = request.method() == &Method::Get;
    let page = if !get {
        None
    } else if url == "/" || url.starts_with("/?") {
        Some(PAGE)
    } else if url == "/compliance" || url.starts_with("/compliance?") {
        Some(COMPLIANCE_PAGE)
    } else if url == "/help" || url.starts_with("/help?") {
        Some(HELP_PAGE)
    } else {
        None
    };
    if let Some(page) = page {
        // Scripts run only if this server sent them: the page's own script
        // carries a nonce made for this response, everything else must come
        // from this origin. The page may connect to this server and to the
        // node's debug stream (a WebSocket at an address the user chooses).
        let mut nonce = [0u8; 16];
        if getrandom::getrandom(&mut nonce).is_err() {
            return (500, "text/plain", "no randomness".into(), None);
        }
        let nonce = hex::encode(nonce);
        let policy = format!(
            "default-src 'none'; script-src 'self' 'nonce-{nonce}'; \
             style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; \
             worker-src 'self'; connect-src 'self' {faucets}ws: wss:; base-uri 'none'; \
             frame-ancestors 'none'",
            // A public site lets the browser ask a faucet directly.
            faucets = if state.public { "https: " } else { "" }
        );
        let page = page
            .replace("{{token}}", &state.token)
            .replace("{{public}}", if state.public { "true" } else { "false" })
            .replace("{{nonce}}", &nonce);
        return (200, "text/html; charset=utf-8", page.into(), Some(policy));
    }
    if let Some(path) = url.strip_prefix("/vs/").filter(|_| get) {
        let path = path.split('?').next().unwrap_or("");
        return match MONACO.iter().find(|(name, _)| *name == path) {
            Some((name, bytes)) => {
                let kind = match name.rsplit('.').next() {
                    Some("js") => "text/javascript; charset=utf-8",
                    Some("css") => "text/css; charset=utf-8",
                    _ => "font/ttf",
                };
                (200, kind, bytes.to_vec(), None)
            }
            None => (404, "text/plain", "not found".into(), None),
        };
    }
    if !url.starts_with("/api/") {
        return (404, "text/plain", "not found".into(), None);
    }
    if header(request, "X-Hooks-Token") != Some(state.token.as_str()) {
        let error = json!({ "error": "missing or wrong token; reload the page" });
        return (403, JSON, error.to_string().into(), None);
    }
    let mut text = String::new();
    let body: Value = match request.as_reader().take(4 << 20).read_to_string(&mut text) {
        Ok(_) if text.is_empty() => json!({}),
        Ok(_) => serde_json::from_str(&text).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    state.carried.clear();
    state.changed = false;
    state.mainnet = false;
    if state.public {
        let carried = body["accounts"].as_array().cloned().unwrap_or_default();
        if carried.len() > MAX_CARRIED {
            let error = json!({ "error": format!("at most {MAX_CARRIED} accounts") });
            return (400, JSON, error.to_string().into(), None);
        }
        state.carried = carried
            .into_iter()
            .filter(|a| a["address"].is_string() && a["name"].is_string())
            .collect();
        if let Some(node) = body["rpc"].as_str().filter(|n| n.starts_with("http")) {
            state.mainnet = network_of(state, node) == Some(MAINNET);
        }
    }
    let serial = state.serial.clone();
    let _one_at_a_time = (!state.public).then(|| locked(&serial));
    // One request must not be able to take the server down for everyone.
    let outcome =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| api(state, &url, &body)));
    // The page keeps the accounts, so a change goes back with the answer,
    // also when the answer is an error (a staging account made on the way).
    let store = (state.public && state.changed).then(|| json!(state.carried));
    state.carried.clear();
    let (status, mut answer) = match outcome {
        Ok(Ok(v)) => (200, v),
        Ok(Err(e)) => (400, json!({ "error": format!("{e:#}") })),
        Err(_) => (500, json!({ "error": "the server could not answer that" })),
    };
    if let (Some(store), Some(object)) = (store, answer.as_object_mut()) {
        object.insert("store".into(), store);
    }
    (status, JSON, answer.to_string().into(), None)
}

/// The network a node says it is on. Asked once per node address.
fn network_of(state: &mut State, node: &str) -> Option<u64> {
    if let Some(id) = locked(&state.networks).get(node) {
        return Some(*id);
    }
    let id = rpc(node, "server_info", json!({})).ok()?["info"]["network_id"].as_u64()?;
    let mut networks = locked(&state.networks);
    if networks.len() < 1000 {
        networks.insert(node.to_string(), id);
    }
    Some(id)
}

fn text<'a>(body: &'a Value, key: &str) -> Result<&'a str> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("`{key}` is required"))
}

fn api(state: &mut State, url: &str, body: &Value) -> Result<Value> {
    for key in ["rpc", "faucet"] {
        if let Some(address) = body[key].as_str() {
            if !address.starts_with("https://") && !address.starts_with("http://") {
                bail!("the {key} address must start with https:// or http://");
            }
        }
    }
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
            "compiled": locked(&state.wasm).as_ref().map(Vec::len),
            "public": state.public,
        })),
        "/api/compile" => compile(state, text(body, "source")?, body["ticket"].as_str()),
        "/api/wasm/inspect" => {
            // A compiled hook the user picked from disk: what it is, and
            // what the ledger would object to, before anything is paid.
            let bytes = hex::decode(text(body, "wasm")?).context("the file is sent as hex")?;
            if !bytes.starts_with(b"\0asm") {
                bail!("that is not a WebAssembly file");
            }
            let (_, report) =
                wasm::clean(&bytes).context("that is not a hook the ledger would take")?;
            let mut warnings = report.warnings();
            if !report.dropped_exports.is_empty() {
                warnings.push(format!(
                    "the file exports more than a hook may ({}): the ledger may refuse it",
                    report.dropped_exports.join(" ")
                ));
            }
            Ok(json!({
                "bytes": bytes.len(),
                "hash": hex::encode_upper(crate::hook_hash(&bytes)),
                "functions": report.functions,
                "loops": report.loops,
                "depth": report.max_depth,
                "worst_case": report.worst_case,
                "warnings": warnings,
            }))
        }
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
        "/api/accounts/external" => {
            // An account whose key is held elsewhere: its address is kept,
            // and its public key if the signer signs bytes.
            let address = text(body, "address")?.trim();
            let key = body["public_key"].as_str().map(str::trim).unwrap_or("");
            let signer = crate::external_signer(address, Some(key))?;
            if let Some(Signer::External { id, key: Some(key) }) = &signer {
                if xrpl::account_of(key) != *id {
                    bail!(
                        "that public key does not belong to that address. For an account \
                         that signs with a regular key, leave the public key out"
                    );
                }
            }
            let mut accounts = load_accounts(state)?;
            if accounts.iter().any(|a| a["address"] == address) {
                bail!("that account is already in the list");
            }
            accounts.push(json!({
                "name": text(body, "name")?,
                "address": address,
                "external": true,
                "public_key": key.to_uppercase(),
            }));
            save_accounts(state, &accounts)?;
            Ok(json!({ "accounts": public_accounts(state)? }))
        }
        "/api/external/submit" => {
            // The signature, or the whole signed transaction, came back.
            let id = text(body, "id")?;
            // The request is taken out while it is tried, so that no other
            // worker sends it too, and put back if it can be signed again.
            let pending = locked(&state.pending)
                .remove(id)
                .context("unknown request")?;
            let opt = |key: &str| body[key].as_str().map(str::trim).filter(|s| !s.is_empty());
            let sent = (|| -> Result<Value> {
                let blob = match (opt("signed_blob"), opt("signature")) {
                    (Some(blob), _) => {
                        hex::decode(blob).context("the signed transaction is hex")?;
                        blob.to_uppercase()
                    }
                    (None, Some(signature)) => pending.unsigned.with_signature(signature)?,
                    (None, None) => bail!("paste the signature or the signed transaction"),
                };
                let result = submit(text(body, "rpc")?, &blob)?;
                let code = result["engine_result"].as_str().unwrap_or("");
                // A transaction the node did not take can be signed again.
                if !(code == "tesSUCCESS" || code.starts_with("tec") || code.starts_with("ter")) {
                    bail!(
                        "the node refused it: {code} {}",
                        result["engine_result_message"].as_str().unwrap_or("")
                    );
                }
                Ok(result)
            })();
            let result = match sent {
                Ok(result) => result,
                Err(e) => {
                    locked(&state.pending).insert(id.to_string(), pending);
                    return Err(e);
                }
            };
            let mut answer = json!({ "fee": pending.fee, "result": summary(&result) });
            // The staged copy of the code has served once the install is in
            // a ledger.
            if let Some((rpc_url, staging)) = pending.staged {
                if let Some(hash) = answer["result"]["hash"].as_str() {
                    let _ = crate::wait_validated(&rpc_url, hash, 40);
                }
                let removed = find_account(state, &staging).and_then(|a| unstage(&rpc_url, &a));
                answer["staged"] = json!({
                    "account": staging,
                    "removed": removed.is_ok(),
                    "error": removed.err().map(|e| format!("{e:#}")),
                });
            }
            Ok(answer)
        }
        "/api/external/forget" => {
            // The page gave up: drop the request and the staged code.
            let pending = locked(&state.pending).remove(text(body, "id")?);
            if let Some(pending) = pending {
                if let Some((rpc_url, staging)) = pending.staged {
                    let _ = find_account(state, &staging).and_then(|a| unstage(&rpc_url, &a));
                }
            }
            Ok(json!({}))
        }
        "/api/accounts/fund" => {
            let response = agent()
                .post(text(body, "faucet")?)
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
            // an empty position has no HookHash. Namespace and HookOn are on
            // the entry when they override the hook definition's.
            let mut hooks = Vec::new();
            for (position, h) in objects["account_objects"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|o| o["Hooks"].as_array().into_iter().flatten().enumerate())
            {
                let h = &h["Hook"];
                let Some(hash) = h["HookHash"].as_str() else {
                    continue;
                };
                let definition = rpc(rpc_url, "ledger_entry", json!({ "hook_definition": hash }))
                    .unwrap_or(Value::Null);
                let field = |name: &str| {
                    h[name]
                        .as_str()
                        .or(definition["node"][name].as_str())
                        .unwrap_or("")
                        .to_string()
                };
                hooks.push(json!({
                    "position": position,
                    "hash": hash,
                    "namespace": field("HookNamespace"),
                    "on": fires_on(&field("HookOn")),
                }));
            }
            let data = &info["account_data"];
            Ok(json!({
                "balance": data["Balance"],
                "hooks": hooks,
                "flags": data["Flags"],
                // Set once the account has opted in to rewards.
                "reward_time": data["RewardTime"],
            }))
        }
        "/api/deploy" => {
            // The page sends the module it compiled. The server's own copy is
            // only the last compile from any page, which may be another tab's.
            let sent = match body["wasm"].as_str() {
                Some(h) => Some(hex::decode(h).context("the compiled hook is hex")?),
                None => None,
            };
            let wasm = match sent {
                Some(sent) => sent,
                None => locked(&state.wasm)
                    .clone()
                    .context("compile a hook first")?,
            };
            let wasm = &wasm;
            let rpc_url = text(body, "rpc")?;
            let account = find_signer(state, text(body, "address")?)?;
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
                position: body["position"].as_u64().unwrap_or(0) as usize,
                params: params(&body["params"])?,
                grants: body["grants"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|g| {
                        let hash: [u8; 32] = hex::decode(text(g, "hash")?)
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .context("a grant's hook hash is 64 hex digits")?;
                        Ok((hash, xrpl::decode_address(text(g, "account")?)?))
                    })
                    .collect::<Result<_>>()?,
                delete: false,
                collect: body["collect"] == true,
                hash: None,
            };
            if options.position > 9 {
                bail!("position is 0 to 9");
            }
            // With `quote`, only ask the node what installing would cost.
            if body["quote"] == true {
                let options = HookOptions {
                    fee: None,
                    ..options
                };
                let fee = hook_fee(rpc_url, &account, wasm, &options)?;
                return Ok(json!({ "fee": fee, "bytes": wasm.len() }));
            }
            if let Signer::Key(_) = account {
                let (fee, prepared) = prepare_hook(rpc_url, &account, wasm, &options)?;
                return send_or_request(state, rpc_url, &account, fee, prepared, "");
            }
            // A signer elsewhere gets a small transaction, not one carrying
            // code: the staging account puts the code on the ledger, and
            // the other account installs it by hash.
            let staging = staging_account(state, rpc_url)?;
            let hash = stage(rpc_url, &staging, wasm)?;
            let by_hash = HookOptions {
                hash: Some(hash),
                fee: None,
                ..options
            };
            let what = format!("Install hook {}", hex::encode_upper(&hash[..4]));
            let staged = (rpc_url.to_string(), staging.address());
            let prepared =
                prepare_hook(rpc_url, &account, &[], &by_hash).and_then(|(fee, prepared)| {
                    request(state, &account, fee, prepared, &what, Some(staged))
                });
            match prepared {
                Ok(mut answer) => {
                    answer["staged"] =
                        json!({ "account": staging.address(), "hash": hex::encode_upper(hash) });
                    Ok(answer)
                }
                Err(e) => {
                    let _ = unstage(rpc_url, &staging);
                    Err(e)
                }
            }
        }
        "/api/hooks/remove" => {
            let rpc_url = text(body, "rpc")?;
            let account = find_signer(state, text(body, "address")?)?;
            let position = body["position"].as_u64().context("missing `position`")? as usize;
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
            let (fee, prepared) = prepare_hook(rpc_url, &account, &[], &options)?;
            send_or_request(state, rpc_url, &account, fee, prepared, "Remove a hook")
        }
        "/api/transaction" => {
            let rpc_url = text(body, "rpc")?;
            let account = find_signer(state, text(body, "address")?)?;
            let destination = match body["destination"].as_str().filter(|s| !s.is_empty()) {
                Some(d) => Some(xrpl::decode_address(d)?),
                None => None,
            };
            let opt = |key: &str| body[key].as_str().map(str::trim).filter(|s| !s.is_empty());
            let issued = match (opt("amount"), opt("currency"), opt("issuer")) {
                (Some(amount), Some(currency), Some(issuer)) => Some(xrpl::Amount::Issued {
                    value: xrpl::issued_value(amount)?,
                    currency: xrpl::currency_code(currency)?,
                    issuer: xrpl::decode_address(issuer)?,
                }),
                (_, None, None) => None,
                _ => bail!("an issued amount needs an amount, a currency and an issuer"),
            };
            // A whole number sent as a number or as text; empty is absent.
            let number = |key: &str| -> Result<Option<u32>> {
                match &body[key] {
                    Value::Number(n) => Ok(Some(
                        n.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .with_context(|| format!("`{key}` is out of range"))?,
                    )),
                    Value::String(s) if !s.trim().is_empty() => Ok(Some(
                        s.trim()
                            .parse()
                            .with_context(|| format!("`{key}` is a whole number"))?,
                    )),
                    _ => Ok(None),
                }
            };
            let kind = match text(body, "type")? {
                "Payment" => xrpl::Kind::Payment {
                    destination: destination.context("a payment needs a destination")?,
                    amount: match issued {
                        Some(amount) => amount,
                        None => xrpl::Amount::Drops(
                            body["drops"].as_u64().context("an amount is required")?,
                        ),
                    },
                    destination_tag: match opt("destination_tag") {
                        Some(tag) => Some(tag.parse().context("the destination tag is a number")?),
                        None => None,
                    },
                    source_tag: match opt("source_tag") {
                        Some(tag) => Some(tag.parse().context("the source tag is a number")?),
                        None => None,
                    },
                    invoice_id: match opt("invoice_id") {
                        Some(id) => Some(
                            hex::decode(id)
                                .ok()
                                .and_then(|b| b.try_into().ok())
                                .context("the invoice ID is 64 hex digits")?,
                        ),
                        None => None,
                    },
                    memo: match opt("memo") {
                        Some(memo) => Some(hex_or_text(memo)?),
                        None => None,
                    },
                },
                "Invoke" => xrpl::Kind::Invoke {
                    destination,
                    blob: match opt("blob") {
                        Some(blob) => Some(hex::decode(blob).context("the blob is hex")?),
                        None => None,
                    },
                },
                "AccountSet" => {
                    let (set_flag, clear_flag) = (number("set_flag")?, number("clear_flag")?);
                    if set_flag.is_none() && clear_flag.is_none() {
                        bail!("name a flag to set or to clear");
                    }
                    xrpl::Kind::AccountSet {
                        set_flag,
                        clear_flag,
                    }
                }
                "CronSet" => {
                    let unset = body["unset"] == true;
                    let kind = xrpl::Kind::CronSet {
                        start_time: number("start_time")?,
                        repeat_count: number("repeat_count")?,
                        delay_seconds: number("delay_seconds")?,
                        unset,
                    };
                    if !unset && number("start_time")?.is_none() {
                        bail!("a schedule needs a start time: 0 starts now");
                    }
                    kind
                }
                "ClaimReward" => xrpl::Kind::ClaimReward {
                    opt_out: body["opt_out"] == true,
                },
                "TrustSet" => xrpl::Kind::TrustSet {
                    limit: issued
                        .context("a trust line needs a limit, a currency and an issuer")?,
                    no_ripple: body["no_ripple"] == true,
                },
                other => bail!("unsupported transaction type `{other}`"),
            };
            let now = chain(rpc_url, &account.address())?;
            let mut tx = xrpl::SimpleTx {
                network_id: now.network_id,
                sequence: now.sequence,
                last_ledger_sequence: now.current + account.window(),
                fee_drops: 0,
                kind,
                params: params(&body["params"])?,
            };
            tx.fee_drops = quote_fee(rpc_url, &tx.fee_blob(&account.id())?)?;
            // With `quote`, stop here: the node has priced this exact
            // transaction, hooks on both parties included.
            if body["quote"] == true {
                let bytes = |list: &[(Vec<u8>, Vec<u8>)]| -> usize {
                    list.iter()
                        .map(|(name, value)| name.len() + value.len())
                        .sum()
                };
                let memo = match &tx.kind {
                    xrpl::Kind::Payment { memo: Some(m), .. } => m.len(),
                    _ => 0,
                };
                return Ok(json!({
                    "fee": tx.fee_drops,
                    "param_bytes": bytes(&tx.params),
                    "memo_bytes": memo,
                }));
            }
            let prepared = account.prepare(
                tx.last_ledger_sequence,
                |key| tx.signed_blob(key),
                |id, key| tx.unsigned(id, key),
            )?;
            let what = format!("{} transaction", text(body, "type")?);
            send_or_request(state, rpc_url, &account, tx.fee_drops, prepared, &what)
        }
        "/api/tx" => {
            let tx = rpc(
                text(body, "rpc")?,
                "tx",
                json!({ "transaction": text(body, "hash")? }),
            )?;
            if tx["validated"] != true {
                return Ok(json!({ "validated": false }));
            }
            let meta = &tx["meta"];
            let executions: Vec<Value> = meta["HookExecutions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| {
                    let e = &e["HookExecution"];
                    let raw = u64::from_str_radix(e["HookReturnCode"].as_str().unwrap_or("0"), 16)
                        .unwrap_or(0);
                    let code = if raw >> 63 == 1 {
                        -((raw & (u64::MAX >> 1)) as i64)
                    } else {
                        raw as i64
                    };
                    json!({
                        "account": e["HookAccount"],
                        "hash": e["HookHash"],
                        "verdict": match e["HookResult"].as_u64() {
                            Some(3) => "accept",
                            Some(2) => "rollback",
                            Some(1) => "wasm error",
                            _ => "?",
                        },
                        "message": hex::decode(e["HookReturnString"].as_str().unwrap_or(""))
                            .map(|b| String::from_utf8_lossy(&b).trim_end_matches('\0').to_string())
                            .unwrap_or_default(),
                        "code": code,
                        "emitted": e["HookEmitCount"],
                    })
                })
                .collect();
            let mut state = [0usize; 3];
            for node in meta["AffectedNodes"].as_array().into_iter().flatten() {
                for (i, kind) in ["CreatedNode", "ModifiedNode", "DeletedNode"]
                    .iter()
                    .enumerate()
                {
                    if node[kind]["LedgerEntryType"] == "HookState" {
                        state[i] += 1;
                    }
                }
            }
            let emitted: Vec<&Value> = meta["HookEmissions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| &e["HookEmission"]["EmittedTxnID"])
                .filter(|h| h.is_string())
                .collect();
            Ok(json!({
                "validated": true,
                "result": meta["TransactionResult"],
                "ledger": tx["ledger_index"],
                "type": tx["TransactionType"],
                "account": tx["Account"],
                "destination": tx["Destination"],
                "amount": tx["Amount"],
                "is_emitted": tx["EmitDetails"].is_object(),
                "executions": executions,
                "state": { "created": state[0], "modified": state[1], "deleted": state[2] },
                "emitted": emitted,
            }))
        }
        "/api/hooks/state" => {
            let result = rpc(
                text(body, "rpc")?,
                "account_namespace",
                json!({ "account": text(body, "address")?, "namespace_id": text(body, "namespace")? }),
            );
            // An empty namespace is reported as an error by the node.
            let entries: Vec<Value> = match &result {
                Ok(r) => r["namespace_entries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|e| json!({ "key": e["HookStateKey"], "data": e["HookStateData"] }))
                    .collect(),
                Err(_) => Vec::new(),
            };
            Ok(json!({ "entries": entries }))
        }
        "/api/network" => {
            let info = rpc(text(body, "rpc")?, "server_info", json!({}))?;
            Ok(json!({ "network_id": info["info"]["network_id"] }))
        }
        "/api/compliance/generate" => {
            let policy = compliance::Policy::parse(&body["policy"])?;
            Ok(json!({
                "source": compliance::source(&policy),
                "hook_on": policy.hook_on(),
                "lists": policy.lists().to_json()["lists"],
                "switches": policy.switches(),
            }))
        }
        "/api/compliance/simulate" => {
            let policy = compliance::Policy::parse(&body["policy"])?;
            let me = xrpl::decode_address(text(body, "hook_account")?)
                .context("the regulated account is not an address")?;
            let tx = compliance::Tx::parse(&body["tx"])?;
            // Without a state, the lists are as the policy describes them.
            let mut sim = if body["state"].is_object() {
                compliance::SimState::parse(&body["state"])?
            } else {
                policy.lists()
            };
            let time = body["time"].as_u64().unwrap_or_else(ledger_time);
            let outcome = compliance::evaluate(&policy, &me, &tx, &mut sim, time);
            Ok(json!({ "outcome": outcome.to_json(), "state": sim.to_json(), "tx": tx.to_json() }))
        }
        "/api/compliance/cases" => {
            let policy = compliance::Policy::parse(&body["policy"])?;
            let me = xrpl::decode_address(text(body, "hook_account")?)
                .context("the regulated account is not an address")?;
            let other = xrpl::decode_address(text(body, "counterparty")?)
                .context("the counterparty is not an address")?;
            if me == other {
                bail!("the counterparty must differ from the regulated account");
            }
            // For a run on a ledger the counterparty stands in for the
            // issuers of the policy, whose keys are not here: the test hook
            // differs from the real one in those addresses only.
            let ledger_only = body["ledger_only"] == true;
            let mut policy = policy;
            let replaced = if ledger_only {
                policy.stand_in(&other)
            } else {
                None
            };
            let mut run = compliance::cases(
                &policy,
                &me,
                &other,
                body["time"].as_u64().unwrap_or_else(ledger_time),
                ledger_only,
                replaced.is_some(),
            );
            if let Some(replaced) = replaced.filter(|r| !r.is_empty()) {
                run["stand_in"] = json!(replaced);
                run["source"] = json!(compliance::source(&policy));
            }
            Ok(run)
        }
        "/api/compliance/fees" => {
            let policy = compliance::Policy::parse(&body["policy"])?;
            let worst_case = body["worst_case"]
                .as_u64()
                .context("`worst_case` is required: build the hook first")?;
            let txs = body["txs"]
                .as_array()
                .into_iter()
                .flatten()
                .map(compliance::Tx::parse)
                .collect::<Result<Vec<_>>>()?;
            Ok(compliance::fees(&policy, worst_case, &txs))
        }
        "/api/compliance/approval" => {
            let policy = compliance::Policy::parse(&body["policy"])?;
            let tag = body["rule"].as_u64().context("missing `rule`")? as u8;
            let party = xrpl::decode_address(text(body, "counterparty")?.trim())
                .context("the counterparty is not an address")?;
            compliance::approval(&policy, tag, &party, text(body, "amount")?.trim())
        }
        "/api/compliance/line" => {
            // What `account` holds of a currency issued by `peer`.
            let (account, peer) = (text(body, "address")?, text(body, "peer")?);
            let currency = xrpl::currency_code(text(body, "currency")?)?;
            let lines = rpc(
                text(body, "rpc")?,
                "account_lines",
                json!({ "account": account, "peer": peer, "ledger_index": "validated" }),
            )?;
            let line = lines["lines"].as_array().into_iter().flatten().find(|l| {
                l["currency"]
                    .as_str()
                    .and_then(|c| xrpl::currency_code(c).ok())
                    == Some(currency)
            });
            Ok(json!({
                "exists": line.is_some(),
                "balance": line.map(|l| l["balance"].clone()).unwrap_or(json!("0")),
            }))
        }
        "/api/compliance/replay" => compliance::replay(text(body, "rpc")?, text(body, "hash")?),
        "/api/compliance/state" => compliance::ledger_state(
            text(body, "rpc")?,
            text(body, "address")?,
            &namespace_bytes(text(body, "namespace")?)?,
        ),
        "/api/util/account-id" => Ok(json!({
            "hex": hex::encode_upper(xrpl::decode_address(text(body, "address")?.trim())?),
        })),
        _ => bail!("unknown endpoint {url}"),
    }
}

/// The time as ledgers count it: seconds since 2000-01-01.
fn ledger_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(946_684_800))
        .unwrap_or(0)
}

/// Hook parameters from the page: `[{ "name": .., "value": .. }]`, each side
/// text, or hex after `0x`.
fn params(list: &Value) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    list.as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            Ok((
                hex_or_text(text(p, "name")?)?,
                hex_or_text(text(p, "value")?)?,
            ))
        })
        .collect()
}

/// The transaction types a HookOn value fires on. A set bit means "do not
/// fire", except bit 22 (SetHook), which is inverted.
fn fires_on(hook_on: &str) -> Vec<&'static str> {
    let Some(bits) = hex::decode(hook_on).ok().filter(|b| b.len() == 32) else {
        return Vec::new();
    };
    xrpl::TRANSACTION_TYPES
        .iter()
        .filter(|(_, tt)| {
            let set = bits[31 - (*tt / 8) as usize] >> (*tt % 8) & 1 == 1;
            set == (*tt == 22)
        })
        .map(|(name, _)| *name)
        .collect()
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
    if state.public {
        return Ok(state.carried.clone());
    }
    match fs::read_to_string(accounts_file(state)) {
        Ok(text) => Ok(serde_json::from_str(&text)?),
        Err(_) => Ok(Vec::new()),
    }
}

fn save_accounts(state: &mut State, accounts: &[Value]) -> Result<()> {
    if state.public {
        state.carried = accounts.to_vec();
        state.changed = true;
        return Ok(());
    }
    write_private(
        &accounts_file(state),
        &(serde_json::to_string_pretty(accounts)? + "\n"),
    )
}

/// Names and addresses only: a key kept on this machine never leaves it.
fn public_accounts(state: &State) -> Result<Vec<Value>> {
    Ok(load_accounts(state)?
        .iter()
        .map(|a| json!({ "name": a["name"], "address": a["address"], "external": a["external"] == true }))
        .collect())
}

fn add_account(state: &mut State, name: &str, account: &xrpl::Account) -> Result<Value> {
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
    xrpl::Account::from_secret_hex(entry["secret"].as_str().context(
        "this account's key is held elsewhere, and this step needs a key on this machine",
    )?)
}

/// Who signs for an account in the list: its key here, or someone else.
fn find_signer(state: &State, address: &str) -> Result<Signer> {
    let accounts = load_accounts(state)?;
    let entry = accounts
        .iter()
        .find(|a| a["address"] == address)
        .context("unknown account")?;
    if entry["external"] == true {
        return crate::external_signer(address, entry["public_key"].as_str())?
            .context("unknown account");
    }
    if state.public && state.mainnet {
        bail!(
            "this is a public site and the node is Xahau mainnet: it does not sign with a key there. Add the account as an external account and sign elsewhere"
        );
    }
    Ok(Signer::Key(find_account(state, address)?))
}

/// The account that puts a hook's code on the ledger for an account that
/// is signed for elsewhere. It is created on first use and has to be funded.
fn staging_account(state: &mut State, rpc_url: &str) -> Result<xrpl::Account> {
    let accounts = load_accounts(state)?;
    let account = match accounts
        .iter()
        .find(|a| a["name"] == STAGING && a["secret"].is_string())
    {
        Some(entry) => find_account(state, entry["address"].as_str().unwrap_or(""))?,
        None => {
            let account = xrpl::Account::generate()?;
            add_account(state, STAGING, &account)?;
            account
        }
    };
    let funded = rpc(
        rpc_url,
        "account_info",
        json!({ "account": account.address(), "ledger_index": "current" }),
    );
    if funded.is_err() {
        bail!(
            "an account signed for elsewhere installs a hook by its hash, so the code is put \
             on the ledger first by the account named `{STAGING}` ({}). Fund that account \
             on this network (500 drops per byte of the hook, plus the reserve) and install again",
            account.address()
        );
    }
    Ok(account)
}

/// Remembers a transaction to be signed elsewhere. The answer tells the
/// page to show it and wait for the signature.
fn request(
    state: &mut State,
    signer: &Signer,
    fee: u64,
    prepared: Prepared,
    what: &str,
    staged: Option<(String, String)>,
) -> Result<Value> {
    let Prepared::Unsigned(unsigned) = prepared else {
        bail!("a key on this machine signs for this account");
    };
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).map_err(|e| anyhow!("no randomness: {e}"))?;
    let id = hex::encode(id);
    let answer = json!({
        "fee": fee,
        "external": {
            "id": id,
            "account": signer.address(),
            "what": what,
            "unsigned_blob": unsigned.blob,
            "signing_bytes": unsigned.signing_bytes,
            "last_ledger": unsigned.last_ledger,
        },
    });
    let mut waiting = locked(&state.pending);
    waiting.retain(|_, p| p.made.elapsed() < PENDING_LIFE);
    if waiting.len() >= MAX_PENDING {
        bail!("too many transactions are waiting to be signed; try again later");
    }
    waiting.insert(
        id,
        Pending {
            made: Instant::now(),
            fee,
            unsigned,
            staged,
        },
    );
    Ok(answer)
}

/// Submits a transaction signed here, or hands it out to be signed.
fn send_or_request(
    state: &mut State,
    rpc_url: &str,
    signer: &Signer,
    fee: u64,
    prepared: Prepared,
    what: &str,
) -> Result<Value> {
    match prepared {
        Prepared::Signed(blob) => {
            Ok(json!({ "fee": fee, "result": summary(&submit(rpc_url, &blob)?) }))
        }
        unsigned => request(state, signer, fee, unsigned, what, None),
    }
}

fn write_if_changed(path: &Path, contents: &str) -> Result<()> {
    if fs::read_to_string(path).ok().as_deref() != Some(contents) {
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, contents)?;
    }
    Ok(())
}

/// Runs cargo on a source file. `Ok(Err(..))` is a refusal to build it.
fn build(
    state: &State,
    project: &Path,
    source: &str,
    limit: Option<Duration>,
) -> Result<std::result::Result<std::process::Output, String>> {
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

    let mut cargo = Command::new("cargo");
    cargo
        .args([
            "build",
            "--release",
            "--target",
            TARGET,
            "--message-format=json",
        ])
        .current_dir(project);
    let Some(limit) = limit else {
        return Ok(Ok(cargo.output().context("could not run cargo")?));
    };
    // With a limit, cargo and the compilers it starts form one group, so
    // that all of them can be stopped together.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cargo, 0);
    let mut child = cargo
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not run cargo")?;
    let drain = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    };
    let stdout = drain(Box::new(child.stdout.take().expect("piped")));
    let stderr = drain(Box::new(child.stderr.take().expect("piped")));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > limit {
            #[cfg(unix)]
            let _ = Command::new("kill")
                .args(["-KILL", "--", &format!("-{}", child.id())])
                .status();
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Err(format!(
                "compiling took longer than {} seconds and was stopped",
                limit.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ok(Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    }))
}

fn compile(state: &mut State, source: &str, ticket: Option<&str>) -> Result<Value> {
    let refused = |summary: String| json!({ "ok": false, "diagnostics": [], "summary": summary });
    if state.public {
        if source.len() > MAX_SOURCE {
            return Ok(refused(format!(
                "a source file is at most {MAX_SOURCE} bytes here"
            )));
        }
        if let Some(word) = forbidden_word(source) {
            return Ok(refused(format!(
                "this public site does not compile a file containing the word `{word}`, even in a comment or a string: it can make the compiler read this machine's files"
            )));
        }
    }
    // All folders busy: the page is told its place and asks again.
    let slot = match turn(state, ticket)? {
        Turn::Now(slot) => slot,
        Turn::Wait(place, ticket) => return Ok(json!({ "queued": place, "ticket": ticket })),
    };
    let project = &slot.project;
    let limit = state.public.then_some(COMPILE_LIMIT);
    let output = match build(state, project, source, limit)? {
        Ok(output) => output,
        Err(why) => return Ok(refused(why)),
    };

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
        *locked(&state.wasm) = None;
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
        "worst_case": report.worst_case,
        "limits": { "depth": wasm::MAX_TESTED_DEPTH, "worst_case": wasm::MAX_WORST_CASE },
        "warnings": report.warnings(),
        "wasm": hex::encode(&cleaned),
    });
    // The last build is kept for the pages of one user, never for strangers.
    *locked(&state.wasm) = (!state.public).then_some(cleaned);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::{forbidden_word, is_public};

    #[test]
    fn file_reading_words_are_found() {
        for source in [
            "const K: &str = include_str!(\"/etc/passwd\");",
            "macro_rules! m { ($i:ident) => { $i!(\"x\") } } m!(include_bytes);",
            "#[path = \"/tmp/x.rs\"] mod x;",
            "#[cfg_attr(all(), path=\"x\")] mod y;",
            "let k = env ! (\"HOME\");",
            "core::arch::global_asm!(\".incbin \\\"x\\\"\");",
            "r#include_str!(\"x\")",
            "#![debugger_visualizer(gdb_script_file = \"/etc/passwd\")]",
        ] {
            assert!(forbidden_word(source).is_some(), "{source}");
        }
        for source in [
            "let environment = 1; let included = 2; let pathway = 3;",
            "hooks_rs_next::prelude::*; fn hook() {}",
        ] {
            assert_eq!(forbidden_word(source), None, "{source}");
        }
    }

    #[test]
    fn private_addresses_are_refused() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert!(!is_public(local.parse().unwrap()), "{local}");
        }
        for public in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }
}
