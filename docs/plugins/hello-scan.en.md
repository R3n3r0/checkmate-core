# hello-scan

Category `scan`, package `plugins/hello_scan`, binaries `hello_scan`
(subprocess) and `hello_scan.so` (in-process). Needs no system commands.

## What it does

It is the example plugin for anyone writing plugins: it tries an explicit list
of TCP ports on a host, one after another, and reports which ones accept the
connection. For real scans use [port-scan](port-scan.md), which has ranges,
port sets, parallelism, `netguard` and findings.

Its purpose is to show that **a single source file compiles in both
runtimes**, without changing a line:

```
go build -buildmode=plugin -o hello_scan.so ./plugins/hello_scan   # .so, in the host process
go build -o hello_scan ./plugins/hello_scan                        # isolated subprocess
```

As a `.so` the host uses the exported `Plugin` variable; as an executable,
`main()` starts the dialog over stdio. In subprocess mode stdout belongs to
the protocol: logs go to stderr. `make plugins` compiles both. The `.so` runs
without isolation and requires `trust=trusted` and a valid signature (see
[PLUGINS.md](../PLUGINS.md)).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = the string arriving on the `host` input |
| `ports` | list of integers | — | Ports to try. Required |
| `timeout_ms` | integer | 800 | Timeout of each connection |

There are no caps: it is an example, not a tool to expose to anyone writing
workflows.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `host` | Target host as a string (optional if it is in the config) |
| output `open_ports` | `portlist` | Open ports, in order |

The UI is a table with one row per port (`port`, `open`). It emits no findings.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply their config to the node.

### First workflow: open ports and summary

```json
{"host": "192.0.2.40", "ports": [22, 80, 443], "timeout_ms": 800}
```

The smallest flow that passes data along an edge: `open_ports` goes to
[port-report](port-report.md), which writes "N open ports: […]".

```
hello-scan ──open_ports──▶ port-report
```

### Open ports compared with the inventory

```json
{"host": "192.0.2.40", "ports": [22, 80, 443, 3306, 5432], "timeout_ms": 1500}
```

`open_ports` has the same shape as port-scan's, so it also goes to
[baseline-diff](baseline-diff.md) with the inventory from
[import-inventory](import-inventory.md): `drift` is emitted only on the
differences.

```
import-inventory ──baseline──▶ baseline-diff ◀──open_ports── hello-scan
                                    └──drift──▶ alert ──▶ notify
```

## Limits

- One port at a time: with many filtered ports the duration is ports ×
  `timeout_ms`.
- TCP only, no retries, no service recognition.
- The host from the upstream node must be a string: an object (e.g. a CSV row)
  is not read.
- If no port is open, `open_ports` is empty (`null` in the JSON).

## Security

- **Does not pass through `netguard`**: it connects directly, so it does not
  block cloud metadata endpoints or link-local. Do not use it in workflows
  editable by untrusted users; use port-scan.
- As a `.so` it runs in the host process without a sandbox: load it only if
  signed and trusted.
- It opens and closes the connection without sending data.

## Related plugins

- [port-report](port-report.md): the other example plugin, which summarizes
  its output.
- [port-scan](port-scan.md): the real TCP scanner.
- [baseline-diff](baseline-diff.md), [import-inventory](import-inventory.md):
  comparison with the expected ports.
