# Anatomy of a hook

```rust
#![no_std]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);
    trace::trace(b"called", b"", false);
    accept(b"accepted", 0)
}
```

- **`hook`** runs for each triggering transaction. **`cbak`** runs when a
  transaction the hook emitted is finalised. `cbak` is optional: leave it
  out if the hook emits nothing or does not care about the outcome. A hook
  may contain no other functions; everything in this crate is inlined so
  that holds.
- **`guard!(n)`** tells the ledger a piece of code runs at most `n` times. It
  must be called at least once, and at the start of every loop (see the next
  chapter).
- **`accept`** and **`rollback`** end execution. Neither returns.
- **`#![no_std]`**: there is no allocator and no standard library. The crate
  installs a panic handler that rolls back.

## Errors

Host calls return `Result<T, Error>`, where `Error` wraps the negative code
from the host (`Error::DOESNT_EXIST`, `Error::TOO_SMALL`, ...).
`or_rollback` unwraps or ends the hook with a message and that code:

```rust
let account = hook::account().or_rollback(b"no account");
```

Match on the error when a failure is expected:

```rust
let count = match state::get(b"count", &mut buf) {
    Ok(_) => u64::from_be_bytes(buf),
    Err(Error::DOESNT_EXIST) => 0,
    Err(e) => rollback(b"read failed", e.code()),
};
```
