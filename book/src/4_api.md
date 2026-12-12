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
| `etxn`, `txn` | Emitting transactions | `emit_payment.rs`, `claim_reward_cron.rs` |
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
- Functions ending in `_in` or `_exact` take a `Slot<N>`: stack space the
  host writes into directly. See "Keeping a hook light" below.

## Keeping a hook light

A hook pays for its size when it is installed and for its worst-case
instruction count on every transaction, so instructions that only shuffle
bytes are worth avoiding. Two habits cost the most:

- Zeroing a buffer the host is about to fill: `let mut acc = [0u8; 20];`.
- Copying a value out of a `Result` and supplying a fallback:
  `hook::account().unwrap_or([0; 20])`.

`Slot<N>` avoids both. It is uninitialized stack space, like C's
`uint8_t acc[20];`, and the functions that fill it hand back a reference to
what the host wrote:

```rust
// The two accounts nearly every hook reads. These calls cannot fail, so
// there is nothing to check.
hook_account!(me);          // me: &AccountId
otxn_account!(sender);      // sender: &AccountId
if eq20(me, sender) {
    accept(b"outgoing", 0);
}

// A value that must be exactly N bytes long: `None` for any other outcome.
let mut slot = Slot::<20>::uninit();
let Some(admin) = hook::param_exact(b"ADMIN", &mut slot) else {
    rollback(b"ADMIN not set", 1)
};
```

| Call | Fills the slot with |
| --- | --- |
| `hook_account!(name)`, `hook::account_in(&mut slot)` | the hook's account |
| `otxn_account!(name)`, `otxn::account_in(&mut slot)` | the sending account |
| `hook::param_exact(name, &mut slot)` | a hook parameter of exactly `N` bytes |
| `otxn::param_exact(name, &mut slot)` | a transaction parameter of exactly `N` bytes |
| `otxn::field_exact(field, &mut slot)` | a transaction field of exactly `N` bytes |

`hook::account_into(&mut txn[at..at + 20])` writes the hook's account
straight into a transaction being built.

Keep a zeroed buffer where the code reads it even when the host call fails,
as some ported C hooks do.

The 110 XahauHooks101 ports read both accounts, and the 20-byte parameters
they require, this way. Of the 92 whose C original compiles here (clang
`-O2`, cleaned the same way), the Rust builds total 133,243 bytes against
134,629 for C. The 78 without loops have a worst-case count 5% above C's
(16,028 against 15,221 in total); with zeroed buffers and `Result` copies
it was 35% above. Hooks with loops come out far lower than C, because
a copy loop in C is a plain copy here.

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
