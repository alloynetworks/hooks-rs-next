# The API by module

Each module corresponds to a section of the Hooks API reference. Every
module has a matching example in `hooks/examples`.

| Module | Purpose | Example |
| --- | --- | --- |
| `control` | `accept`, `rollback`, guards | `accept.rs` |
| `state` | Key-value state, own and foreign | `state_counter.rs`, `foreign_state.rs` |
| `otxn` | The triggering transaction | `otxn_inspect.rs` |
| `slot` | Handles to ledger objects and their fields | `slot_balance.rs` |
| `float` | XFL decimal arithmetic (`Xfl`) | `float_math.rs` |
| `etxn`, `txn` | Emitting transactions | `emit_payment.rs` |
| `util` | Addresses, hashing, signatures, keylets | `util_keylet.rs` |
| `sto` | Editing serialized objects in memory | `sto_edit.rs` |
| `hook` | The hook itself and its chain | `hook_context.rs` |
| `ledger` | Sequence, time, hashes, fees | `ledger_info.rs` |
| `trace` | Debug logging | all of them |
| `sys` | The raw imports, if you need them | |

Constants live in `codes`: `sf::Account`, `tt::PAYMENT`, `keylet::LINE`.

## Conventions

- Functions that fill a caller buffer take `&mut [u8]` and return the number
  of bytes written.
- Functions with a fixed-size result return it: `AccountId` (20 bytes),
  `Hash` (32) or `Keylet` (34).
- Where a slot number is a destination, `0` lets the host choose; the slot
  used is returned.

## Keylets

`util::keylet` takes a typed description:

```rust
let kl = util::keylet(&util::KeyletSpec::Line {
    high: &a,
    low: &b,
    currency: &code,
}).or_rollback(b"keylet");
let line = slot::set(&kl, 0).or_rollback(b"no trust line");
```

`util::keylet_raw` passes the six raw arguments through for keylet types the
enum does not model.

## Optional features

- `legacy`: functions found only in the hook-macros header. The Xahau
  testnet rejects hooks that import them.
- `unstable`: functions found only in xahaud's dev branch (`prepare`,
  `dice`, `util_random`). The Xahau testnet accepts them.

A node rejects a hook that imports a function it does not know, so enable
these only for a network that has them.
