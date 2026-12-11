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

Deploying sends a SetHook transaction that replaces the hook at the chosen
position on the account. `hooks remove --position <n>` deletes the hook
there.

The ledger refuses a hook that `hooks build` warns about: on the testnet a
loop whose guard is not at its start, and any function besides `hook` and
`cbak`, each made the SetHook fail with `temMALFORMED`.

## send

```bash
hooks send invoke
```

Sends a transaction from the account, waits for it to be validated and
prints each hook execution: accept or rollback, the return string and code,
and how many state changes and emitted transactions it made.

| Kind | Transaction |
| --- | --- |
| `payment` | Payment of XAH, or of an issued currency with `--amount` |
| `invoke` | Invoke, to the account itself or to `--to` |
| `trust` | TrustSet: sets the limit of a trust line to `--amount` |
| `signers` | SignerListSet: replaces the account's signer list |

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
| `--param name=value` | A hook parameter; repeatable; prefix with `0x` for hex |
| `--rpc <url>` | Node to use |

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

Starts a local builder at `http://127.0.0.1:4300` with three views:

- **Develop**: an editor, the example hooks as templates (grouped by where
  they come from, with a filter), and a Compile button that reports the same
  checks as `hooks build`.
- **Deploy**: create, import and fund accounts, and install the compiled
  hook.
- **Test**: send a payment or invoke, and watch the node's debug stream.

The server listens on 127.0.0.1 only. Its compile project and the accounts'
secret keys are kept in `.hooks-builder/` in the folder it was started from.
`--port <n>` changes the port.
