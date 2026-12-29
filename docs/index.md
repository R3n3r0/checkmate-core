# checkmate documentation

**Continuous vulnerability scanning you extend yourself.**

checkmate is an open-core platform for continuous security scanning: composable
workflows, plugins you can write in any language, and a governance layer — built
in Go.

![A workflow running in checkmate](images/run-demo.gif)

## Where to start

- **[Developer guide](plugin-dev/README.md)** — build your first plugin in ten
  minutes, then the contract, runtimes, sandbox, testing and packaging.
- **[Architecture overview](OVERVIEW.it.md)** *(Italian)* — the full picture:
  engine, API, deployment, operations.
- **[Security model](SECURITY.md)** — threat model and the sandbox design.
- **[Plugin reference](PLUGINS.md)** — the bundled plugins, one page each.

## Three plugin runtimes

| Runtime | Isolation | Use it for |
|---|---|---|
| `.so` (in-process) | trusted, shares the host | hot paths, effect-free native checks |
| `subprocess` | OS sandbox (default) | anything that does I/O |
| `wasm` (wazero) | no WASI — no network, no disk | effect-free plugins in any language |

## Quick start

```sh
make plugins                 # build the plugin binaries
go build -o bin/scanner .    # build the server (UI embedded)
./bin/scanner                # http://127.0.0.1:8080
```

> This site is built from the Markdown under `docs/` and published by CI on every
> push to `main`.
