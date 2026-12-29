# wasm-template — plugin checkmate in WebAssembly

Scheletro di un plugin **senza effetti** per il runtime WebAssembly dell'host
(wazero). Gira in una sandbox a sola memoria lineare, **senza WASI**: nessun
accesso a rete o disco — adatto a puro calcolo (analizzatori, regole,
correlatori).

L'esempio segnala le risposte HTTP il cui corpo contiene `secret-marker`.
Sostituisci la funzione `logica` in `src/lib.rs` con il tuo detector: manifest,
ABI e allocatore restano identici.

## Compilare

```
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
# output: target/wasm32-unknown-unknown/release/wasm_esempio.wasm
```

## Provare con l'host Go

```
cp target/wasm32-unknown-unknown/release/wasm_esempio.wasm \
   ../../pluginhost/testdata/esempio.wasm
cd ../.. && go test ./pluginhost/ -run TestWasm -v
```

ABI e contratto completi: [`docs/plugin-dev/10-wasm.md`](../../docs/plugin-dev/10-wasm.md).
