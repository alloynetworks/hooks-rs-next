# Building and deploying

| Command | What it does |
| --- | --- |
| `hooks new <name>` | Creates a project folder |
| `hooks check` | Verifies cargo and the wasm target |
| `hooks build` | Compiles, strips and checks the hook |
| `hooks account` | Creates `account.json` and asks the testnet faucet to fund it |
| `hooks deploy --hook-on <types>` | Builds and installs the hook |
| `hooks remove` | Removes an installed hook |
| `hooks send <kind>` | Sends a transaction and shows what hooks did |
| `hooks submit` | Sends a transaction that was exported and signed elsewhere |
| `hooks serve` | Starts the web interface |

`--account-file <path>` selects the key file for any command (default
`account.json`), so you can keep several test accounts.

## build

`hooks build` runs `cargo build --release` for the wasm target, removes every
export except `hook` and `cbak` and every custom section, and writes
`target/<name>.hook.wasm`. It then reports the imports, the number of
functions and loops, and warns about anything the ledger is likely to
reject. `--example <name>` builds one of a package's examples instead.

## account

`hooks account` generates an ed25519 key pair and stores it in
`account.json`, which holds the secret key in plain text: use it for test
networks only and keep it out of version control. `--no-fund` skips the
faucet; `--faucet <url>` uses a different one.

## deploy

```bash
hooks deploy --hook-on PAYMENT,INVOKE
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--hook-on` | required | Transaction types that trigger the hook |
| `--namespace` | `default` | Name hashed into the state namespace, or `0x` and 64 hex digits to give the namespace itself |
| `--position` | `0` | Place in the account's chain of hooks, 0 to 9 |
| `--param name=value` | | Install parameter, read with `hook::param`; repeatable; prefix either side with `0x` for hex |
| `--grant hash:address` | | Lets the hook with that hash on that account write this hook's state; repeatable |
| `--rpc` | `https://xahau-test.net` | JSON-RPC endpoint of a node |
| `--fee` | asked from the node | Fee in drops |
| `--example` | | Deploy an example instead of the library |
| `--wasm <file>` | | Install this compiled hook as it is, for example one downloaded from the web interface. Nothing is built, and the file's hash is printed |
| `--hash <64 hex digits>` | | Install the hook already on the ledger under this hash; nothing is built or sent as code |
| `--collect` | | Install with the collect flag, so the hook also runs on transactions that only touch the account, such as its Cron |

Deploying sends a SetHook transaction that replaces the hook at the chosen
position on the account. `hooks remove --position <n>` deletes the hook
there.

The ledger refuses a hook that `hooks build` warns about: on the testnet a
loop whose guard is not at its start, and any function besides `hook` and
`cbak`, each made the SetHook fail with `temMALFORMED`.

## Signing elsewhere

An account's key does not have to be on this machine. With
`--unsigned <address>`, `deploy`, `remove` and `send` build the
transaction, ask the node for its fee, and write it to a file instead of
signing it. You sign it with whatever holds the key, and `hooks submit`
sends the result. Nothing but the Xahau node is contacted.

1. Export the transaction:

```bash
hooks --unsigned <address> --public-key <hex> send account-set --set-flag 11
```

2. Sign the `signing_bytes` in `unsigned.json` with the key. An ed25519 key
   signs the bytes themselves; a secp256k1 key signs the first half of
   their SHA-512.
3. Submit the signature:

```bash
hooks submit --signature <hex>
```

| Option | Meaning |
| --- | --- |
| `--unsigned <address>` | The account the transaction is from |
| `--public-key <hex>` | The key that will sign, 33 bytes as 66 hex digits (`ED` and the key for ed25519). It goes into the transaction, so the file can give the exact bytes to sign |
| `--out <file>` | Where to write, `unsigned.json` by default |

Without `--public-key` the file holds only `unsigned_blob`, the
transaction for a wallet or signing tool that fills in the key itself.
Bring the whole signed transaction back with
`hooks submit --signed-blob <hex>`. The transaction stays valid for 900
ledgers, about an hour; it also names the account's next sequence number,
so send nothing else from the account in between.

### Installing a hook

A transaction carrying a hook's code is large, and the code costs 500
drops per byte. For an account signed elsewhere the code is put on the
ledger by another account first, and the account installs it by its hash
in a transaction of a few dozen bytes:

```bash
hooks --unsigned <address> --public-key <hex> deploy --hook-on PAYMENT,INVOKE
```

1. The account in the account file, the staging account, installs the
   code on itself, where it fires on nothing, and pays for it.
2. The install by hash is written to `unsigned.json` for you to sign.
3. `hooks submit` sends it and then removes the staging account's copy.
   The code stays on the ledger for as long as one account has the hook.

The staging account needs funds on the same network and holds nothing
else, so use a fresh one. Every ledger keeps its own code: a hook tested
on the testnet still needs this once on mainnet. The hash is the first
half of the SHA-512 of the compiled hook, the same on every network, so
comparing it with the hash tested on the testnet shows the same code went
live. `hooks deploy --hash <hash>` installs a hook that is already on the
ledger, with either kind of signer.

In the web interface, **Add external account** on the Accounts tab adds an
account by address, with its public key if you have it. Everything sent
from it opens a dialog with what to sign and a field for the signature.
Installing a hook on it stages the code from the account named `staging`,
which is created on first use and has to be funded.

## send

```bash
hooks send invoke
```

Sends a transaction from the account, waits for it to be validated and
prints each hook execution: accept or rollback, the return string and code,
how many transactions it emitted, and how many state entries the transaction created, modified or deleted.

| Kind | Transaction |
| --- | --- |
| `payment` | Payment of XAH, or of an issued currency with `--amount` |
| `invoke` | Invoke, to the account itself or to `--to` |
| `trust` | TrustSet: sets the limit of a trust line to `--amount` |
| `signers` | SignerListSet: replaces the account's signer list |
| `account-set` | AccountSet: sets or clears one account flag |
| `cron-set` | CronSet: schedules the account's Cron, or removes the schedule |
| `claim-reward` | ClaimReward: opts in to rewards or claims them; `--unset` opts out |

| Option | Meaning |
| --- | --- |
| `--to <address>` | Destination; required for `payment` |
| `--xah <amount>` | Amount of XAH for `payment` (default 1) |
| `--amount <decimal>` `--currency <code>` `--issuer <address>` | An issued amount instead, for `payment` and `trust` |
| `--source-tag <n>` | SourceTag of a `payment` |
| `--invoice-id <hex>` | InvoiceID of a `payment`, 64 hex digits |
| `--blob <hex>` | Blob of an `invoke` |
| `--signer <address:weight>` | A signer for `signers`; repeatable; none removes the list |
| `--quorum <n>` | Quorum for `signers` |
| `--set-flag <n>` `--clear-flag <n>` | The flag for `account-set` |
| `--start-time <n>` | When the Cron first fires, for `cron-set`: seconds since 2000, 0 for now |
| `--delay-seconds <n>` `--repeat-count <n>` | Seconds between firings, and how many more times (at most 256) |
| `--unset` | Removes the schedule (`cron-set`) or leaves rewards (`claim-reward`) |
| `--param name=value` | A hook parameter; repeatable; prefix with `0x` for hex |
| `--rpc <url>` | Node to use |

### A hook that runs on a schedule

Some hooks need settings on the account besides the hook itself.
`claim_reward_cron.rs` claims the account's rewards each time its Cron
fires, and needs three transactions, in this order:

```bash
hooks send account-set --set-flag 11
```

```bash
hooks deploy --example claim_reward_cron --hook-on CRON --collect
```

```bash
hooks send cron-set --start-time 0 --delay-seconds 2603580 --repeat-count 256
```

Flag 11 and `--collect` together let the hook run on the Cron, which no
one sends. Use `--start-time 0` for an account that never opted in to
rewards; otherwise use its `RewardTime` plus 2603580. The key is read from
the account file, so none of this needs the web interface. In the web
interface the same three steps are listed above the Deploy form when the
hook is open, and the Test tab sends AccountSet, CronSet and ClaimReward.

To test a hook as a third party would, create a second account and send
from it:

```bash
hooks --account-file bob.json account
```

```bash
hooks --account-file bob.json send payment --to <hook-account> --xah 5
```

## serve

```bash
hooks serve
```

Starts a local workbench at `http://127.0.0.1:4300`:

- **Library and editor**: the example hooks (grouped by where they come
  from, with a filter), files in tabs, and a Compile button (Ctrl/Cmd+Enter)
  that reports the same checks as `hooks build`, with meters for nesting
  depth and execution budget.
- **Deploy**: trigger types, namespace, position, install parameters and
  grants for the compiled hook.
- **Or install a compiled file**, on the Deploy tab: pick a `.wasm` from
  disk, for example one downloaded here earlier. It is checked, its hash
  shown, and installed as it is instead of what is in the editor.
- **Test**: send a Payment, Invoke, TrustSet, AccountSet, CronSet or
  ClaimReward, with hook parameters.
- **Fees**: each build shows what the hook costs, about 500 drops per byte
  to install and its worst-case budget in drops on every transaction it
  fires on, paid by that transaction's sender. **Estimate fee** under Deploy
  and Test asks the node to price the transaction as filled in, hooks on
  both parties included, without sending it.
- **State**: the entries in a hook's namespace.
- **Accounts**: create, import and fund accounts; remove installed hooks.
- **Console**: build log, a result card per transaction (hook verdicts,
  state entries changed, emitted transactions), and the node's debug stream.

The server listens on 127.0.0.1 only. Its compile project and the accounts'
secret keys are kept in `.hooks-builder/` in the folder it was started from;
the keys are unencrypted, in a file only its owner can read.

| Option | |
|---|---|
| `--port <n>` | Listen on another port |
| `--local-node` | Allow a node or faucet on this machine or a private network. Without it the server contacts public addresses only. |
| `--public` | Serve people you do not know. See below. |
| `--compiles <n>` | With `--public`: how many compiles run at once, 4 unless given. The rest wait in a queue. |

The page shows which network the node is on. On mainnet it shows a warning
and asks before every signed transaction.

The switch at the top of the page leads to the
[compliance builder](7_compliance.md) and to **Help**, a guide to both
pages by task: accounts, testing, day-to-day policy changes, going to
mainnet and signing outside the tool.

All three pages follow the system's light or dark setting. The button at
the top right switches between the two, and the choice is kept in the
browser for all three.

### Serving it to others

Without `--public` the server is one person's tool: it keeps the accounts'
keys, and whoever can open the page can use them. Do not put that on the
internet.

With `--public` the server keeps no account at all:

- **Accounts live in each visitor's browser.** The page sends them along
  with each request and the server forgets them when it has answered. A key
  passes through the server's memory when it signs, so serve the site over
  TLS.
- **No key signs on mainnet.** When the node is Xahau mainnet the server
  refuses to sign with a key a visitor sent. A real account is added as an
  external account and signed for elsewhere. The one exception is the
  visitor's own `staging` account, which only ever holds the cost of
  placing a hook's code.
- **Compiling is limited.** A source file may not contain the words
  `include`, `include_str`, `include_bytes`, `env`, `option_env`, `asm`,
  `global_asm`, `naked_asm`, `path`, `link`, `proc_macro` or
  `debugger_visualizer`, anywhere, a comment included: they are how a source file makes the compiler read
  other files. A file is at most 256 KB and a compile is stopped after two
  minutes.
- **The browser asks the faucet itself**, so visitors do not share the
  server's ration.
- **Visitors do not wait for each other.** Requests are answered side by
  side. Compiles are the heavy part, so `--compiles` of them run at once
  (4 unless given) and the others queue: the page shows its place in the
  queue and carries on by itself when its turn comes. A page that is
  closed gives up its place.

`--public` cannot be combined with `--local-node`.

The server still listens on 127.0.0.1 only, so it goes behind a web server
that adds TLS. With nginx:

```nginx
limit_req_zone $binary_remote_addr zone=hooks:10m rate=2r/s;

server {
    listen 443 ssl;
    server_name <your-domain>;
    ssl_certificate     <path-to-certificate>;
    ssl_certificate_key <path-to-key>;

    location / {
        limit_req zone=hooks burst=20;
        proxy_pass http://127.0.0.1:4300;
        proxy_set_header Host 127.0.0.1:4300;
        proxy_read_timeout 300s;
        client_max_body_size 4m;
    }
}
```

`proxy_set_header Host` matters: the server refuses any other host name.

Run the server as a user of its own that owns nothing else, for example
with systemd:

```ini
[Service]
User=<service-user>
WorkingDirectory=<service-home>
ExecStart=<path-to>/hooks serve --public --hooks-path <repo-path>/hooks
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=<service-home>
PrivateTmp=true
MemoryMax=2G
```

The list of refused words is a filter, not a sandbox: the service user
having nothing worth reading is what the safety rests on.
