# {{name}}

A Xahau hook written in Rust.

1. Check the toolchain:

   ```bash
   hooks check
   ```

2. Build `target/{{name}}.hook.wasm`:

   ```bash
   hooks build
   ```

3. Create and fund a testnet account:

   ```bash
   hooks account
   ```

4. Install the hook, choosing which transaction types trigger it:

   ```bash
   hooks deploy --hook-on INVOKE
   ```
