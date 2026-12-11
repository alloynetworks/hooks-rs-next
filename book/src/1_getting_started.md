# Getting started

A hook is a small WebAssembly module installed on a Xahau account. The ledger
runs it whenever a transaction of a chosen type touches that account, and the
hook can accept the transaction, reject it, keep state, and emit transactions
of its own.

You need Rust with the wasm target, and the `hooks` CLI from this repository.

1. Install the wasm target:

   ```bash
   rustup target add wasm32-unknown-unknown
   ```

2. Install the CLI, from the repository root:

   ```bash
   cargo install --path cli
   ```

3. Confirm the toolchain:

   ```bash
   hooks check
   ```

4. Create a project:

   ```bash
   hooks new my-hook --hooks-path <path-to-this-repo>/hooks
   ```

5. Build it, from inside the project:

   ```bash
   hooks build
   ```

The result is `target/my_hook.hook.wasm`.
