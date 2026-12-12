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
| `--collect` | | Install with the collect flag, so the hook also runs on transactions that only touch the account, such as its Cron |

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

The page shows which network the node is on. On mainnet it shows a warning
and asks before every signed transaction.

The switch at the top of the page leads to the
[compliance builder](7_compliance.md) and back.
