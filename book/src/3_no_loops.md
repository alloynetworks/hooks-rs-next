# Writing loop-free Rust

The ledger rejects a hook that contains a loop without a guard, or any
function other than `hook` and `cbak`. Ordinary Rust produces both without
you writing either, because the compiler calls `memcmp`, `memset` and
`memcpy` behind the scenes. `hooks build` warns when this has happened:

```text
warning  1 functions besides hook and cbak (1 calls to them)
warning  5 of 5 loops do not start with a guard call
```

The usual causes and their replacements:

| Instead of | Use | Why |
| --- | --- | --- |
| `a == b` on byte arrays | `eq20(&a, &b)`, `eq32(&a, &b)` | `==` becomes `memcmp` |
| `let mut buf = [0u8; 1024];` | `let buf = buffer!(1024);` | Zeroing becomes `memset` |
| `buf[..n]` | `buf[..n.min(LEN)]` or `buf.get(..n)` | A bounds check adds a panic function |
| Copying large arrays by value | Pass references | Copies become `memcpy` |
| `result != Ok(20)` | `!matches!(result, Ok(20))` | Comparing a `Result` adds a comparison function |

Small arrays (up to about 32 bytes) are handled inline and are fine.

`buffer!(N)` expands to a zeroed static, so it costs no instructions. Each
use of the macro is one buffer.
`buffer!(N, [0x12, 0x00, ...])` starts with the listed bytes instead: use it
for a transaction template you fill in at fixed offsets.

## Your own loops

The guard must run before the loop tests its condition, so put it in the
condition, with the maximum iteration count:

```rust
let mut i = 0;
while { guard!(10); i < 10 } {
    // ...
    i += 1;
}
```

A guard placed inside the body, or inside a `for` loop, ends up after the
condition in the compiled code, and `hooks build` reports the loop as
unguarded. Always check its output: the optimiser is free to rearrange
loops.

## Nesting depth

Because a hook is one function, every `accept` or `rollback` call in the
middle of it, and every `.or_rollback(..)`, becomes one more nested block in
the compiled code. The ledger refuses a hook that nests too deeply
(`temMALFORMED`, with nothing in the debug stream). On the testnet, hooks
nested up to 32 deep were accepted and one nested 35 deep was rejected; the
exact limit in between was not measured. `hooks build` prints the depth and
warns above 32.

A hook with dozens of exits gets there. Give it a single exit instead: put
the body in a labelled block that yields the outcome, and call `accept` or
`rollback` once at the end.

```rust
let (ok, msg, code): (bool, &[u8], i64) = 'run: {
    if otxn::type_() != TransactionType::Payment as i64 {
        break 'run (true, b"not a payment", 0);
    }
    let account = match hook::account() {
        Ok(v) => v,
        Err(e) => break 'run (false, b"no hook account", e.code()),
    };
    // ...
    (true, b"done", 0)
};
if ok { accept(msg, code) } else { rollback(msg, code) }
```

The Peggy example is written this way: it went from 38 levels to 23.

## Execution budget

The ledger adds up a worst-case execution count for a hook: every
instruction counts once, and an instruction inside a loop counts as many
times as that loop's guard allows. A hook above 65535 is refused
(`temMALFORMED`; the debug stream shows the count). `hooks build` prints its
own estimate and warns above the limit. On the testnet a hook the node
counted at 89144 was refused; the estimate for it was 91692.

So a loop guarded at 512 can afford only a few dozen instructions in its
body. Bounds checks add up quickly there: clamp the length once before the
loop and keep the body to the bare work.

```rust
let n = len.min(src.len()).min(dst.len());
let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
let mut i = 0;
while { guard!(512); i < n } {
    // In bounds: n is clamped to both buffers above.
    unsafe { *d.add(i) = *s.add(i) };
    i += 1;
}
```
