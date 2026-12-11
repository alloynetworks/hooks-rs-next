# Emitting a transaction

A hook can send transactions from its own account. The steps are always:

1. Reserve the number of transactions you will emit.
2. Serialize the transaction, including emit details and a fee.
3. Emit it.

`txn::xrp_payment` does step 2 for a native payment:

```rust
etxn::reserve(1).or_rollback(b"reserve");

let txn = buffer!(txn::XRP_PAYMENT_SIZE);
let len = txn::xrp_payment(txn, &destination, 1_000_000, None, None)
    .or_rollback(b"build");
let hash = etxn::emit(&txn[..len.min(txn::XRP_PAYMENT_SIZE)])
    .or_rollback(b"emit");
```

The two `None`s are the destination tag and source tag.

For any other transaction type, serialize it yourself and use:

- `etxn::details(&mut buf)` to append the `EmitDetails` field,
- `etxn::fee_base(&txn)` to get the fee once everything else is written,
- `ledger::seq()` for `FirstLedgerSequence` (`seq + 1`) and
  `LastLedgerSequence`.

An emitted transaction has `Sequence` 0 and a `SigningPubKey` of 33 zero
bytes.

When the emitted transaction is finalised, the ledger calls `cbak`, if the
hook has one. Inside it, `otxn::id(1)` is the hash of the emitted
transaction. The `EmitDetails` field the host writes is 138 bytes for a hook
with a `cbak` and 116 bytes for one without, so size the buffer for
`etxn::DETAILS_SIZE` (138) and emit the length `etxn::details` returns.
