# 4. The runtimes

References: `pluginhost/subprocess_runner.go`, `pluginhost/so_runner.go`,
`plugincontract/wire.go`, `plugincontract/serve/serve.go`.

The runtime is chosen at install time, not in the plugin. The same source
can be compiled for both:

```go
package main

// Plugin is the exported symbol used by the .so runtime.
var Plugin plugincontract.Plugin = mioPlugin{}

// main is used by the subprocess runtime: it starts the stdio loop.
func main() { serve.Serve(Plugin) }
```

```sh
CGO_ENABLED=0 go build -o plugins/bin/mio ./plugins/mio                 # subprocess
go build -buildmode=plugin -o plugins/bin/mio.so ./plugins/mio          # .so
```

`plugins/hello_scan` is the complete example.

| | subprocess | `.so` |
|---|---|---|
| Where it runs | Separate process, its own process group | In the host's process |
| Isolation | rlimit, filtered environment; with a rootfs also chroot, namespace, unprivileged user, seccomp | None: it sees the host's memory, files, network and **entire environment** |
| Trust required | Any | Only `trust=trusted`, with a valid signature if installed via upload |
| A crash | Kills the plugin, which restarts on the next call | A panic in `Execute` is recovered; a segfault in cgo or a panic in a plugin goroutine brings down the host |
| `ctx` in `Execute` | Never expires: on expiry the host kills the process | Carries the node timeout and must be respected |
| Concurrent calls | One at a time per plugin: the engine queues the others, within the node timeout | Several at once (`FLOW_MAX_PARALLEL`): `Execute` must be safe for concurrent use |
| Build | Static, `CGO_ENABLED=0` | Same Go version, same dependencies and same build flags as the host, cgo enabled |
| Systems | All; the full sandbox only on Linux | Linux and macOS |
| Languages | Any, as long as it speaks the protocol ([09-non-go.md](09-non-go.md)) | Go only |

The subprocess is the default and the only one allowed for an untrusted plugin.
The `.so` avoids the cost of JSON serialization, but for a plugin that does
network I/O that cost is negligible: reserve it for reviewed operator plugins.

## The protocol over stdio

JSON over stdin/stdout, **one message per line** terminated by `\n`. That is
all there is to it: `plugincontract/wire.go` defines the types, `serve.Serve`
implements them for Go plugins.

```mermaid
sequenceDiagram
    participant H as host
    participant P as plugin
    H->>P: avvio del processo
    P->>H: {"magic":"go-va-plugin/v1","api_version":1}
    H->>P: {"method":"manifest"}
    P->>H: {"ok":true,"manifest":{...}}
    Note over H: verifica api_version e Requires
    H->>P: {"method":"execute","input":{"config":{...},"data":{...}}}
    P->>H: {"ok":true,"output":{"data":{...},"render":{...}}}
    H->>P: {"method":"execute","input":{...}}
    P->>H: {"ok":false,"error":"host mancante"}
    H->>P: chiusura di stdin, SIGKILL al process group
```

### Handshake

As soon as it starts, before reading stdin, the plugin writes to stdout:

```json
{"magic":"go-va-plugin/v1","api_version":1}
```

(`plugincontract.Handshake`, with `HandshakeMagic` and `APIVersion`.) The host
reads **the first line** of stdout and expects exactly this: anything else
written before it (a banner, a log on stdout) makes the load fail with
`handshake non valido`. The line can be at most 64 KiB long and must
arrive within the `StartupTimeout`, 10 seconds by default.

Right after, within the same timeout, the host requests the manifest:

```json
{"method":"manifest"}
```

and expects:

```json
{"ok":true,"manifest":{"name":"my-check","version":"0.1.0","api_version":1,"category":"scan", "...": "..."}}
```

It then verifies `manifest.api_version` and the presence in the rootfs of the
commands in `requires`. If any of the checks fails the process is killed and the
plugin is not loaded.

### Requests and responses

```go
type WireRequest struct {
    Method string `json:"method"`           // "manifest" | "execute"
    Input  *Input `json:"input,omitempty"`  // only for execute
}

type WireResponse struct {
    OK       bool      `json:"ok"`
    Error    string    `json:"error,omitempty"`
    Manifest *Manifest `json:"manifest,omitempty"` // response to manifest
    Output   *Output   `json:"output,omitempty"`   // response to execute
}
```

- `execute` carries `input` with `config` (the JSON object of the node's config)
  and `data` (port → value).
- Success response: `ok: true` and `output` (may be absent: an empty output
  applies). Error response: `ok: false` and `error`, which the host reports as
  `errore nel plugin "<nome>": <error>`.
- An unknown method, or a line that is not JSON, must be answered with
  `ok: false`: `serve.Serve` does exactly that.
- Only one request at a time per process: the host serializes the calls
  and sends a new one only after reading the response. Two branches of a
  workflow that use the same plugin wait for each other.

### Message limits

| Direction | Limit | Beyond the limit |
|---|---|---|
| plugin → host, handshake | 64 KiB | Load failed |
| plugin → host, each response | 32 MiB (`DefaultMaxMessageBytes`, newline included) | `ErrMessageTooLarge`: process killed, call failed |
| host → plugin, each request | 16 MiB on the plugin side of `serve.Serve` (`bufio.Scanner`) | `serve.Serve` exits, the process terminates, the call fails with a read error; on the next call the plugin restarts |

The inbound limit weighs on nodes that receive lists gathered by a loop
(`collect` of a thousand results): a plugin that must accept large inputs and
does not use `serve.Serve` can raise it, but not the outbound one.

### stdout and stderr

- **stdout is reserved for the protocol.** A debug `fmt.Println` is read
  as a response: `risposta non valida`, process killed. The same holds for the
  external commands launched by the plugin: their stdout must be captured
  (`cmd.Stdout = &buf`), never left to inherit.
- **stderr goes to the host's logs**, line by line, as
  `[plugin <percorso>] <riga>`. Control characters are rendered visible
  as escapes, lines over 8 KiB are truncated (`…[troncata]`). The host reads
  stderr continuously, so writing to it never blocks the plugin. Do not write
  secrets to it: the logs are not a confidential channel.

## Process lifecycle

- The process starts when the plugin is loaded (host startup or
  installation) and lives as long as the host, serving all the calls.
- If it dies (crash, CPU limit, killed on timeout or for an oversized
  message) the **next call** restarts it, with the same
  checks as the first startup. On restart the name and version in the manifest
  must be those that were registered, otherwise the restart fails: the binary
  must not be replaced underneath an installed plugin.
- The call in progress when the process dies is not retried: it fails.
- Rapid restarts: the first one after a death is immediate; if the process
  dies again without a valid response in between, the next restart
  waits 1 s, then 2 s, 4 s, up to 30 s. During the wait the calls
  fail immediately with `riavvio del plugin rimandato`. A valid response,
  even an application error, resets the counter.
- On uninstall and shutdown the host closes stdin and sends
  SIGKILL to the whole process group: the child processes die with the plugin.
  On Linux the plugin receives SIGKILL even if the host dies (`Pdeathsig`);
  elsewhere it terminates when it sees EOF on stdin, as `serve.Serve` does.
- The plugin must not rely on in-memory state between one call and the next:
  the process may have been restarted.

## Timeouts

| Where | Default | How to change it |
|---|---|---|
| Startup (handshake + manifest) | 10 s | `Limits.StartupTimeout` (not configurable from the environment) |
| A node in a workflow | 10 min | `FLOW_NODE_TIMEOUT` (Go duration, `0` disables it). Does not apply if the caller already has a deadline |
| A cron-scheduled run | 1 h | — |
| `POST /api/plugins/execute` | 30 s | `timeout_ms` in the request, at most 10 min |
| Process CPU | 60 s **cumulative** | `Limits.CPUSeconds` |

What happens on expiry:

- **subprocess**: the host stops waiting, kills the process (the stdio
  would otherwise be desynchronized) and the call fails with `plugin ... interrotto,
  processo terminato`. The `ctx` that `serve.Serve` passes to `Execute` is
  `context.Background()`: the plugin does not see the deadline. To respond with
  a readable error before being killed, the plugin gives itself its own timeout,
  from the config (`timeout_ms`), shorter than the node's.
- **`.so`**: `ctx` carries the deadline. The host calls `Execute` directly and
  waits for its return: a `.so` that ignores `ctx` stalls the run.

The CPU limit applies to the process's lifetime, not per call: a plugin
that uses a lot of CPU is killed after 60 s of total CPU (even spread across
many calls) and restarts on the next call with a fresh budget. The
call in progress at that moment fails.

## Rules specific to the `.so`

- It runs in the host's process, without isolation and with the host's full
  environment: `os.Getenv` sees the database credentials and the tokens.
- Allowed only with `trust=trusted`; via upload it needs a valid signature
  ([07-packaging.md](07-packaging.md)).
- It must be compiled with the **same** Go version, the same versions of the
  shared dependencies and the same flags (for example `-trimpath` on
  both or on neither) as the host, otherwise `plugin.Open` fails with
  `plugin was built with a different version of package ...`. This is why
  `plugincontract` depends only on the standard library.
- It must export `var Plugin plugincontract.Plugin`: the host looks up the
  `Plugin` symbol (`pluginhost.PluginSymbol`).
- A `.so` cannot be unloaded: uninstalling it removes it from the registry, but
  the code stays in memory until the host restarts.
- It cannot have a rootfs: `rootfs` with `runtime=so` is an error.
