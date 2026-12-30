# Runtime WebAssembly (plugin senza effetti)

Oltre a `.so` (in-process, fidato) e subprocess (isolato, default), c'è un
terzo runtime: **WebAssembly** via [wazero](https://wazero.io) (host puro-Go,
nessun cgo). Un modulo wasm gira **senza WASI**: non ha accesso a rete, disco,
orologio o ambiente — la sandbox è la sola memoria lineare. Per questo è
riservato ai plugin **senza effetti** (`effects` vuoto): puro calcolo come
analizzatori, regole di detection, correlatori, scorer. È anche il runtime per
estendere lo scanner **in qualunque linguaggio** (Rust, TinyGo, …).

Non adatto ai fetcher/scanner: quelli fanno I/O di rete e restano nativi.

## ABI host ↔ guest

Interfaccia piatta stile C, indipendente dal linguaggio. I payload sono JSON:
`plugincontract.Input` in ingresso, `plugincontract.Output` in uscita — gli
stessi che viaggiano fra i nodi del flow. Il guest esporta:

| Export | Firma | Ruolo |
|---|---|---|
| `memory` | — | memoria lineare (export standard) |
| `alloc` | `(len: u32) -> ptr: u32` | alloca `len` byte; l'host vi scrive l'input |
| `dealloc` | `(ptr: u32, len: u32)` | libera un pacchetto (facoltativo) |
| `manifest` | `() -> u64` | JSON del manifest, impacchettato |
| `execute` | `(ptr: u32, len: u32) -> u64` | JSON Output dal JSON Input in `[ptr,len)` |

Il valore impacchettato (u64) mette il **puntatore nei 32 bit alti** e la
**lunghezza nei 32 bassi**: `(ptr << 32) | len`. Una funzione wasm ritorna un
solo i64, e questo evita parametri d'uscita.

Il `manifest` deve avere `api_version` = 1 e dichiarare **`effects: ["none"]`**:
il modulo gira senza WASI e non può toccare rete o disco, quindi l'host rifiuta
al caricamento (`LoadWasm`) sia un manifest con effetti esterni sia uno che
**non dichiara** `effects` (senza dichiarazione vale il default prudente
`net:public, net:private, intrusive`, che contraddice la sandbox). L'host
verifica anche l'API version.

## Scoperta e caricamento

Un `.wasm` in `plugins/bin` (o installato) viene riconosciuto dal runtime wasm
senza configurazione: `LoadDir` sceglie il runtime dall'estensione
(`.so` → in-process, `.wasm` → wasm, eseguibile → subprocess), e il seed di
sviluppo lo registra come **non fidato** (terze parti) ma **senza rootfs**: la
sandbox non è il sistema operativo ma wazero, quindi non serve un sandbox del
SO come per i subprocess.

### Ciclo di vita

L'host compila il modulo **una volta** e crea un'**istanza fresca a ogni
`Execute`**, chiudendola a fine chiamata: memoria pulita per run (determinismo,
nessuno stato che trapela) e sicurezza nelle chiamate concorrenti. La
cancellazione/timeout del `ctx` aborta il guest (`WithCloseOnContextDone`).

## Scrivere un guest in Rust

Il crate di riferimento è [`plugins/wasm-template`](../../plugins/wasm-template):
implementa tutta l'ABI e un detector d'esempio. Da estendere sostituendo la
funzione `logica`. Compilazione:

```
rustup target add wasm32-unknown-unknown
cd plugins/wasm-template
cargo build --release --target wasm32-unknown-unknown
# -> target/wasm32-unknown-unknown/release/wasm_esempio.wasm
```

`crate-type = ["cdylib"]` e target `wasm32-unknown-unknown` (non `wasip1`):
così il modulo non ha import WASI e non può fare I/O.

## Provarlo con l'host

Il test del runtime (`pluginhost/wasm_runner_test.go`) si accende da sé quando
il `.wasm` compilato è in `pluginhost/testdata/esempio.wasm`:

```
cp target/wasm32-unknown-unknown/release/wasm_esempio.wasm \
   pluginhost/testdata/esempio.wasm
go test ./pluginhost/ -run TestWasm -v
```

Senza la fixture il test si salta, così il build non dipende da una toolchain
Rust.
