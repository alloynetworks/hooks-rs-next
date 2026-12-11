# The compliance builder

`hooks serve` also serves a page for people who set policy and do not write
hooks: `http://127.0.0.1:4300/compliance`. A policy is an ordered list of
rule blocks. The page turns it into a hook, predicts what the hook will do
with a transaction, and checks that prediction against the compiled hook on
the testnet.

## Rules

Drag a block into the policy, or click it. Each rule gets a number (`R1`,
`R2`, ...) that it keeps when rules are reordered, and applies to incoming
transactions, outgoing ones, or both.

| Block | Passes when |
| --- | --- |
| Allow list | the counterparty is on the rule's list |
| Deny list | the counterparty is not on the rule's list |
| Amount limit | a payment in the rule's asset is within the minimum and maximum |
| Volume limit | the payments of the hour, day or week stay under a count and an XAH total, for the whole account or per counterparty |
| Allowed assets | the payment is in XAH or one of up to six listed issued assets |
| Allowed transaction types | the transaction's type is listed |
| Required field | the payment carries a destination tag, a source tag, an invoice ID or a named parameter; optionally only from an XAH amount upwards |
| No partial payments | the payment does not set the partial-payment flag |

An issued asset is a currency and its issuer. Write the currency as three
characters (`USD`), as a longer name (`EURQ`) or as its 40-digit hex code.
A longer name is stored on the ledger as its text followed by zeros, so
`EURQ` is `4555525100000000000000000000000000000000`; the page shows that
code next to the name, and shows a hex code with the text it spells.

Rules are checked from top to bottom. The first rule that fails rolls the
transaction back. The rule's number is the hook's return code and starts its
message, for example `R5: amount is above the maximum` with code 5, so the
reason is on the ledger in the transaction's metadata.

## Simulation

- **Test run.** Generates one transaction that complies and one that breaks
  each rule, and shows every rule's outcome for every transaction, with the
  rule that decides marked. Nothing is sent.
- **Confirm on testnet.** Installs the compiled hook on a test account in a
  fresh namespace, sends the same transactions, and compares each hook
  result (verdict, return code, message) with the prediction. The hook is
  removed afterwards. Cases this tool cannot send are simulated only:
  issued-currency payments, partial payments, transaction types other than
  Payment and Invoke, and amounts above 100 XAH.
- **One transaction.** Describe a transaction and see each rule's outcome.
- **Replay by hash.** Fetches a validated transaction from the testnet or,
  read only, from mainnet, and evaluates it as if the policy had been on its
  destination or its sender.

The simulator and the hook generator are one Rust module
(`cli/src/compliance.rs`), so a rule has a single definition.

## Fees

A hook makes the transactions it runs on more expensive, and the sender of
the transaction pays. The ledger charges:

- the base fee, 10 drops;
- for each hook that fires, the worst-case instruction count recorded when
  the hook was installed, in drops, however much of the hook actually runs;
- one drop per byte of hook parameter names and values.

So the page builds the hook to read its worst-case count and shows, for each
test transaction, for "One transaction" and for a replayed one, what the fee
would be with the policy installed. A rejected transaction pays the same fee
as an accepted one. A type the hook does not fire on pays nothing extra.
"Confirm on testnet" shows the fee each transaction actually paid next to
the estimate.

For a 13-rule policy using every block (worst case 1,126) a plain payment
costs 1,136 drops, one with a one-byte `REF` parameter 1,140, and a list
update 1,170, against 10 without the hook.

The estimate leaves out what the page cannot know: hooks on the other
party, which add their own counts; memos and extra signatures; and a ledger
under load, where every fee rises.

Installing costs about 500 drops per byte of the hook, once.

## Installing

**Install** builds the hook, installs it at position 0 of the account and
then brings the lists on the ledger in line with the policy. The page asks
before doing either on mainnet.

Lists live in the hook's state, not in its code, so changing a list costs
one small transaction per entry and no reinstall. The hook's own account
maintains them with an Invoke carrying three parameters: `COP` (`01` to add,
anything else to remove), `CLIST` (the rule's number, one byte) and `CACC`
(the 20-byte account ID). **Sync lists only** sends the difference between
the policy and the ledger. Each entry adds to the account's owner reserve.

Volume counters are state too: one entry per volume rule, or one per rule
and counterparty.

## What the rules do not cover

- Every rule except "Allowed transaction types" looks at Payments only.
  Value also moves by Remit, checks, escrows, payment channels, offers and
  URIToken sales. To keep those out, add "Allowed transaction types"; the
  hook then fires on every type except SetHook and refuses what is not
  listed.
- A hook can only refuse a transaction in which its account is the sender or
  the destination.
- The amount of an incoming payment is the `Amount` field. A partial payment
  can deliver less than that; add "No partial payments" if minimums matter.
- Lists look at the direct counterparty, not at where funds came from.
- Volume totals count XAH. Issued-currency payments count towards the number
  of payments only.
- Periods follow ledger time: a day is 86,400 seconds from 2000-01-01 UTC.
- SetHook is never refused, so the account's key holder can always replace
  or remove the policy. Protecting the policy from its own account is a
  matter of who holds that key.
- Replay and "One transaction" start from empty volume counters.
