# Plugin development guide

This guide is for anyone writing a plugin for checkmate: how it is built, how to
test it, how to package it, and how to install it. The normative reference
remains the code: `plugincontract/` (contract and protocol), `pluginhost/`
(runtime and sandbox), `services/plugins/` (installation), `services/flow/`
(workflow execution). Where this guide and the code diverge, the code is right:
flag it and fix it here.

For an overview of the bundled plugins see [../PLUGINS.md](../PLUGINS.md).

## Recommended path

| # | Chapter | When you need it |
|---|---|---|
| 1 | [Quickstart](01-quickstart.md) | Your first working plugin in ten minutes: skeleton, build, installation, use in a workflow |
| 2 | [The contract](02-contract.md) | Manifest field by field, ports and types, `Input`/`Output`, result UI, iterations (`Items`, `Collects`), errors |
| 3 | [Findings](03-findings.md) | Plugins that find problems worth remembering from one run to the next: identity, severity, lifecycle, kinds in use |
| 4 | [Runtimes](04-runtimes.md) | Subprocess and `.so`, the protocol over stdio, message limits, restarts, timeouts |
| 5 | [The sandbox](05-sandbox.md) | What a plugin can and cannot do: rootfs, namespaces, user, seccomp, rlimit, environment, network |
| 6 | [Testing](06-testing.md) | Testing `Execute`, end-to-end protocol tests, network tests with `httptest` and netguard |
| 7 | [Packaging and installing](07-packaging.md) | Build, signing, trust levels, upload, `install-repo`, versions |
| 8 | [Best practices](08-best-practices.md) | Validation and caps, no free-form arguments to external tools, errors without secrets, idempotence, performance |
| 9 | [Plugins in other languages](09-non-go.md) | Python, Rust, or anything else through the subprocess protocol, with a complete Python example |
| 10 | [WebAssembly](10-wasm.md) | Effect-free plugins in any language, isolated by wazero without WASI |

## In short

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings   # skeleton in plugins/my_check
go test ./plugins/my_check
CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
make run                                                          # the plugin is my-check@subprocess
```

Rules not to forget:

- `stdout` belongs to the protocol: logs go to `stderr`;
- `Manifest().APIVersion` must equal `plugincontract.APIVersion`;
- the host does not validate the config against `ConfigSchema`: the plugin does;
- in the subprocess runtime the `Execute` `ctx` never expires: when the timeout
  elapses the host kills the process;
- a static binary (`CGO_ENABLED=0`), because there is no libc in the rootfs;
- an untrusted plugin installed via the API runs only inside a rootfs;
- HTTP connections to user-chosen destinations go through
  `plugins/netguard`.

## Examples in the repository

| Plugin | What it shows |
|---|---|
| `plugins/hello_scan` | Dual runtime (`.so` and subprocess) from the same source |
| `plugins/portscan` | Rich config, resource caps, parallelism, `ui: table` |
| `plugins/nmapscan` | External tool in `Requires`, typed and validated arguments, bounded output |
| `plugins/httpcall` | Outbound network with netguard, errors without the URL, bounded response |
| `plugins/split` | Iteration with `Items`/`ItemsPort` |
| `plugins/collect` | Closing an iteration with `Collects` |
| [`examples/python/py_resolve.py`](examples/python/py_resolve.py) | A Python plugin that speaks the protocol by hand |

The individual plugin cards are in [../plugins/](../plugins/).
