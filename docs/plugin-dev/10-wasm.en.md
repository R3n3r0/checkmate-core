# WebAssembly runtime (effect-free plugins)

Besides `.so` (in-process, trusted) and subprocess (isolated, default), there's a
third runtime: **WebAssembly** via [wazero](https://wazero.io) (pure-Go host,
no cgo). A wasm module runs **without WASI**: it has no access to the network,
disk, clock, or environment — the sandbox is just linear memory. For this reason
it's reserved for **effect-free** plugins (`effects` empty): pure computation such
as analyzers, detection rules, correlators, scorers. It's also the runtime for
extending the scanner **in any language** (Rust, TinyGo, …).

Not suited to fetchers/scanners: those do network I/O and stay native.

## Host ↔ guest ABI

A flat, C-style interface, language-independent. Payloads are JSON:
`plugincontract.Input` on the way in, `plugincontract.Output` on the way out — the
same ones that travel between the flow's nodes. The guest exports:

| Export | Signature | Role |
|---|---|---|
| `memory` | — | linear memory (standard export) |
| `alloc` | `(len: u32) -> ptr: u32` | allocates `len` bytes; the host writes the input there |
| `dealloc` | `(ptr: u32, len: u32)` | frees a packet (optional) |
| `manifest` | `() -> u64` | manifest JSON, packed |
| `execute` | `(ptr: u32, len: u32) -> u64` | Output JSON from the Input JSON in `[ptr,len)` |

The packed value (u64) puts the **pointer in the high 32 bits** and the
**length in the low 32**: `(ptr << 32) | len`. A wasm function returns a single
i64, and this avoids output parameters.

The `manifest` must have `api_version` = 1 and declare **`effects: ["none"]`**:
the module runs without WASI and cannot touch the network or disk, so the host
rejects at load time (`LoadWasm`) both a manifest with external effects and one
that **does not declare** `effects` (with no declaration the cautious default
`net:public, net:private, intrusive` applies, which contradicts the sandbox). The
host also checks the API version.

## Discovery and loading

A `.wasm` in `plugins/bin` (or installed) is recognized by the wasm runtime
without configuration: `LoadDir` picks the runtime from the extension
(`.so` → in-process, `.wasm` → wasm, executable → subprocess), and the development
seed registers it as **untrusted** (third party) but **without a rootfs**: the
sandbox isn't the operating system but wazero, so no OS sandbox is needed as it is
for subprocesses.

### Lifecycle

The host compiles the module **once** and creates a **fresh instance on every
`Execute`**, closing it at the end of the call: clean memory per run (determinism,
no leaking state) and safety in concurrent calls. Cancellation/timeout of the
`ctx` aborts the guest (`WithCloseOnContextDone`).

## Writing a guest in Rust

The reference crate is [`plugins/wasm-template`](../../plugins/wasm-template):
it implements the whole ABI and an example detector. Extend it by replacing the
`logica` function. Compilation:

```
rustup target add wasm32-unknown-unknown
cd plugins/wasm-template
cargo build --release --target wasm32-unknown-unknown
# -> target/wasm32-unknown-unknown/release/wasm_esempio.wasm
```

`crate-type = ["cdylib"]` and target `wasm32-unknown-unknown` (not `wasip1`):
this way the module has no WASI imports and cannot do I/O.

## Trying it with the host

The runtime test (`pluginhost/wasm_runner_test.go`) turns itself on when the
compiled `.wasm` is at `pluginhost/testdata/esempio.wasm`:

```
cp target/wasm32-unknown-unknown/release/wasm_esempio.wasm \
   pluginhost/testdata/esempio.wasm
go test ./pluginhost/ -run TestWasm -v
```

Without the fixture the test is skipped, so the build doesn't depend on a Rust
toolchain.
