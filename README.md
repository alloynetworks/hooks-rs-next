# hooks-rs-next

Xahau hooks in Rust: a `no_std` crate wrapping the complete hook API, a CLI
to build and deploy hooks, a project template and a book.

Written from the official C headers
([XRPLF/hook-macros](https://github.com/XRPLF/hook-macros),
[Xahau/xahaud `hook/`](https://github.com/Xahau/xahaud/tree/dev/hook)) and
the public [Hooks API reference](https://xrpl-hooks.readme.io/reference/).

| Path | Contents |
| --- | --- |
| `hooks/` | The `hooks-rs-next` crate, one example hook per API group, and Rust ports of 116 public C hooks |
| `cli/` | The `hooks` command: `new`, `check`, `build`, `account`, `deploy`, `remove`, `send`, `serve` |
| `template/` | The project `hooks new` creates |
| `book/` | The guide (mdBook) |

## Quickstart

1. Install the wasm target:

   ```bash
   rustup target add wasm32-unknown-unknown
   ```

2. Install the CLI from this checkout:

   ```bash
   cargo install --path cli
   ```

3. Create a project (the crate is not on crates.io, so point at this checkout):

   ```bash
   hooks new my-hook --hooks-path <path-to-this-repo>/hooks
   ```

4. Build it, from inside `my-hook`:

   ```bash
   hooks build
   ```

5. Create a testnet account:

   ```bash
   hooks account
   ```

6. Install the hook:

   ```bash
   hooks deploy --hook-on INVOKE
   ```

7. Trigger it and see what it did:

   ```bash
   hooks send invoke
   ```

## API coverage

Every function in both official headers has a wrapper.

| Module | Host functions |
| --- | --- |
| `control` | `accept` `rollback` `_g` |
| `util` | `util_raddr` `util_accid` `util_verify` `util_sha512h` `util_keylet` |
| `sto` | `sto_subfield` `sto_subarray` `sto_emplace` `sto_erase` `sto_validate` |
| `etxn` | `etxn_reserve` `etxn_burden` `etxn_generation` `etxn_details` `etxn_fee_base` `etxn_nonce` `emit` |
| `float` | `float_set` `float_one` `float_multiply` `float_mulratio` `float_negate` `float_compare` `float_sum` `float_sto` `float_sto_set` `float_invert` `float_divide` `float_mantissa` `float_sign` `float_int` `float_log` `float_root` |
| `ledger` | `fee_base` `ledger_seq` `ledger_last_time` `ledger_last_hash` `ledger_nonce` `ledger_keylet` |
| `hook` | `hook_account` `hook_hash` `hook_param` `hook_param_set` `hook_again` `hook_skip` `hook_pos` |
| `slot` | `slot` `slot_clear` `slot_count` `slot_set` `slot_size` `slot_subarray` `slot_subfield` `slot_type` `slot_float` `xpop_slot` |
| `state` | `state` `state_set` `state_foreign` `state_foreign_set` |
| `trace` | `trace` `trace_num` `trace_float` |
| `otxn` | `otxn_burden` `otxn_generation` `otxn_field` `otxn_id` `otxn_type` `otxn_slot` `otxn_param` `meta_slot` |

Two cargo features add the functions that appear in only one of the headers:

- `legacy` (hook-macros only; rejected by the Xahau testnet): `float_exponent`
  `float_exponent_set` `float_mantissa_set` `float_sign_set` `otxn_field_txt`
  `slot_id` `trace_slot`
- `unstable` (xahaud dev branch only; accepted by the Xahau testnet):
  `prepare` `dice` `util_random`

## Ported hooks

`hooks/examples` also holds Rust ports of publicly available C hooks. Build
or deploy one with `--example <name>`; in the web interface they are in the
template list, grouped by source.

| Source | Ports | Licence |
| --- | --- | --- |
| [tequdev/hooks-ide-templates](https://github.com/tequdev/hooks-ide-templates), the Hooks Builder templates: `starter`, `firewall` (+ `blacklist`), `carbon`, `notary`, `peggy` | 6 files in `hooks/examples/` | None published; each file names its source and original author |
| [Handy4ndy/XahauHooks101](https://github.com/Handy4ndy/XahauHooks101) at commit `6a5b9b6`: all 110 hooks | `hooks/examples/xahauhooks101/`, same folders and file names; example names are `xh101_<folder>_<file>` | MIT, Copyright (c) 2025 Andy; the licence is in that folder |

A port does what its original does, including behaviour that looks
unintended; those places carry a `// Port note:` comment (108 in total)
rather than a fix. Differences in form:

- Messages are passed without the trailing NUL byte that C's `SBUF("...")`
  includes, so they are one byte shorter.
- Return codes taken from `__LINE__` in C are `line!()` here, so the numbers
  differ.
- Five XahauHooks101 files do not compile as published (a missing semicolon,
  duplicate declarations, a misspelt macro); their ports follow the evident
  intent.
- Loops that only copied bytes are plain copies, and Peggy uses a single
  exit (see the book, "Nesting depth").
- The hook's account and the sending account are read with `hook_account!`
  and `otxn_account!`, which let the host write into uninitialized stack
  space as C does. With that, the ports are the same size as their C
  originals built with clang `-O2`, and hooks without loops cost about 5%
  more per transaction (see the book, "Keeping a hook light").

## Web interface

```bash
hooks serve
```

Opens a workbench at `http://127.0.0.1:4300`. The **Help** page linked at
its top is a guide to the whole tool by task, from a first hook to
installing on mainnet without handing over a key.

The workbench is laid out on one screen:

- **Library and editor.** The example hooks with a filter, several files in
  tabs (kept in the browser), compile errors and the ledger checker's
  warnings marked in the source, and meters for nesting depth and execution
  budget against the ledger's limits.
- **Deploy.** Trigger types, namespace, position, install parameters and
  grants. Parameters documented in a hook's header are offered as rows, with
  converters for numbers, text, accounts and currencies.
- **Test.** Payment (XAH or issued), Invoke and TrustSet, with hook
  parameters, source tag, invoice ID and blob.
- **Fees.** Each build shows what the hook costs to install and what it
  adds to every transaction it fires on. "Estimate fee" under Deploy and
  Test asks the node to price the transaction as filled in, without sending
  it.
- **State.** The entries in a hook's namespace, reloaded after each
  transaction.
- **Accounts.** Create, import, fund; each installed hook with its triggers,
  namespace and a Remove hook button.
- **Console.** Build log; a card per transaction showing each hook's verdict,
  message and return code, state entries changed, and the result of every
  emitted transaction; the node's debug stream with filters.

### Compliance builder

`http://127.0.0.1:4300/compliance` is a second page for setting a
compliance policy without writing code:

- **Drag-and-drop rules.** Allow and deny lists, amount and volume limits,
  allowed assets, allowed or blocked transaction types, a cross-currency
  ban, required fields (destination tag, source tag, invoice ID, memo, a
  named parameter), a partial-payment ban, a freeze switch and approval of
  large payments by a second account, each for incoming transactions,
  outgoing ones or both.
- **A hook, generated.** The policy becomes a loop-free Rust hook. A rule
  that fails rolls the transaction back with the rule's number as the return
  code, so the reason is on the ledger.
- **A simulated run across all the rules.** Test transactions that comply
  with and break each rule, with every rule's outcome for each; then the
  same transactions sent to the compiled hook on the testnet and compared
  with the prediction.
- **Replay by hash.** A real transaction, fetched from the testnet or (read
  only) mainnet, evaluated against the policy.

A 13-rule policy using every block compiles to 3,587 bytes; its testnet run
of 17 transactions matched the simulator on all 17. See the book, "The
compliance builder", for what the rules do not cover.

Rust cannot be compiled in the browser, so the page talks to this local
server, which runs cargo. It listens on 127.0.0.1 only and keeps its project
and account keys in `.hooks-builder/` in the folder it was started from.

Account keys are stored unencrypted, in files only their owner can read
(mode 600; the CLI's `account.json` likewise). The server sends node and
faucet requests to public addresses only and follows no redirects, so the
page cannot be used to reach services on this machine or the local network;
`hooks serve --local-node` lifts that for a node you run yourself.
`hooks serve --public` is for a site others use: it keeps no keys, see the
book's CLI chapter. The page
shows which network the node is on and, on mainnet, shows a warning and asks
before every signed transaction.

The page loads no code from the internet. The editor
([Monaco](https://github.com/microsoft/monaco-editor) 0.45.0, MIT, in
`cli/web/vendor/monaco/`) is compiled into the `hooks` binary, and a
Content-Security-Policy refuses any script, style or font the server did
not send. The only outside connections are the ones you direct at the node:
transactions and queries go through the local server, and the debug stream
is a WebSocket from the page to the node.

## Status

Checked against the Xahau testnet (network 21338, build 2026.10.16), with
real transactions:

- **CLI.** `account`, `deploy` (including `--position`, `--param`,
  `--grant`, a raw `--namespace`), `remove` and `send` (payments in XAH and
  issued currencies, invokes with parameters and blobs, trust lines, signer
  lists) work end to end.
- **API.** All eleven API examples were deployed and ran to their final
  `accept`. Separate probe hooks covered the branches those examples do not
  take:
  - `hook::param`, `otxn::param`, and `hook::param_set` and `hook::skip`
    with two hooks in a chain;
  - `otxn::meta_slot` (error in strong execution, works in weak execution
    after `hook::again`);
  - `ledger::keylet`, `util::verify` with a valid and an invalid signature;
  - `etxn::prepare` followed by an emit, `ledger::dice`, `util::random`;
  - a guarded loop, and `cbak` running and writing state;
  - `state::foreign_set`, `foreign_get` and `foreign_delete`: refused
    without a HookGrant (`NOT_AUTHORIZED`, -34), working with one;
  - 28 `KeyletSpec` forms: all work except `Ticket`.
- **Checker.** Each kind of hook `hooks build` warns about (a loop whose
  guard is not at its start, an extra function from `==` on arrays, an extra
  function from zeroing a large array) was also refused by the node with
  `temMALFORMED`. The node additionally refuses deeply nested code and
  hooks over its execution budget; the checker reports both (see the book,
  "Nesting depth" and "Execution budget").
- **Ported hooks.** All six Hooks Builder ports ran their scenarios with the
  expected outcomes: Firewall with Blacklist (block, unblock, non-admin
  refused), Carbon (1% delivered to the beneficiary), Notary (proposal,
  endorsements, emitted at quorum, payment delivered) and Peggy (oracle
  price read, PUSD issued for XAH, XAH returned for PUSD, a second vault by
  source tag). All 110 XahauHooks101 ports were installed with SetHook and
  accepted, and all 110 were then triggered on the testnet. Every
  outcome matched the port's code: accept and reject by amount (XAH and
  issued), state counters and their owner-only settings, install and invoke
  parameters, the account-flag guards, and emitted XAH payments,
  issued-currency payments, Invokes and Remits (issued currency and minted
  URITokens), each emitted transaction looked up on the ledger. What the
  runs showed beyond the headers is recorded in Port notes: the Remit_URI
  hooks roll back a payment sent by the hook account itself, and the 0x99
  placeholder bytes are dropped by the ledger when there is no source tag.
  `reject_outgoing_iou_multi` behaves as its code and port note say (unit
  of 1, not 10). Emits to the originals' hardcoded accounts and currencies
  were made but could not deliver (those accounts reject them or the hook
  account holds none of the currency). Not triggered: rollbacks that need a
  host call to fail, paths behind a transaction type outside the header's
  trigger list, 16 of the 17 flags in `destination_flag_guard`, and a few
  zero-value and oversize parameter cases.
- **Web interface.** On the testnet: compile with meters, install with
  header-suggested parameters (number and account converters), Payment in
  XAH and in an issued currency, source tag, TrustSet, Invoke with a
  parameter, result cards including an emitted payment, the state viewer,
  hook details and removal, the debug stream, light theme and a 375 px
  layout. Not exercised: grants, position other than 0, invoice ID, blob,
  the stream filters, and a checker warning shown in the editor.

Host behaviour worth knowing:

- `cbak` is optional. `EmitDetails` is 138 bytes for a hook with a `cbak`
  and 116 for one without.
- The `Ticket` keylet answers `INVALID_ARGUMENT` on this network.
- After `state::delete`, a `state::get` in the same execution returns 0
  bytes; in a later transaction it returns `DOESNT_EXIST`.
- `etxn::fee_base` fails on a transaction that has no `Fee` field.
- XFL values do not always survive `float_sto` followed by `float_sto_set`
  bit for bit (99.99999999999999 came back as 100).

Not checked:

- What `xpop_slot` returns for a real Import transaction (it was only
  called on other transaction types, where it returns an error).
- The exact nesting limit (32 levels accepted, 35 refused).
- Mainnet.
- `hooks build` uses its own approximation of the ledger's rules, not the
  official checker, and does not run `wasm-opt`.
