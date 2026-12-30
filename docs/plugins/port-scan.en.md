# port-scan

Category `scan`, binary `portscan` (`plugins/portscan`), subprocess runtime.
It needs no system commands: a base rootfs is enough.

## What it does

It tries to open a TCP connection (TCP connect, the full handshake) to each
requested port of a host, in parallel, and reports which ones accepted it. It
sends no data and does not identify services: to learn *what* runs on a port
you need [banner-grab](banner-grab.md) or [nmap-scan](nmap-scan.md).

Ports are given as numbers, ranges and predefined sets, in any combination
separated by commas (`top20,8000-8100,9443`). The result is sorted and
deduplicated.

| Set | Ports |
|---|---|
| `top20` | 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080 |
| `top100` | The 100 most common TCP ports (list in `plugins/portscan/main.go`) |
| `web` | 80, 443, 8080, 8443, 8000, 8888 |
| `db` | 1433, 1521, 3306, 5432, 6379, 9200, 27017 |

Connections go through `netguard`: cloud metadata endpoints and link-local are
blocked, and with `NETGUARD_BLOCK_PRIVATE=1` so are loopback and private
networks. A blocked port shows up as closed.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = from the upstream node |
| `host_path` | string | — | Field to read the host from when the input is an object (e.g. `host`, `asset.indirizzo`) |
| `ports` | string | `top20` | Numbers, ranges and sets: `22,80,443`, `8000-8100`, `top100`, `web`, `db`. Ports 1-65535 |
| `concurrency` | integer | 64 | Simultaneous connections, maximum 1024. Never more than the number of ports |
| `timeout_ms` | integer | 800 | Timeout of each connection, maximum 30000 |
| `retries` | integer | 0 | Retries, 0-5, only on ports that timed out: an explicit refusal is final |

Values above the maximum are rejected, not clamped.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to scan (string or object, see `host_path`) |
| output `result` | `scanresult` | `host`, `open`, `open_csv` (e.g. `"22,443"`), `closed`, `scanned`, `duration_ms` |
| output `open_ports` | `portlist` | Only the open ports, as a list of numbers |
| output `findings` | `findings` | One `open-port` finding per open port |

`open_csv` is the same list as a text cell, which `expect` can compare against
a column of an expected-values CSV. The keys of `result` match those of
[nmap-scan](nmap-scan.md): the two scanners are interchangeable downstream.

The UI is a table with one row per probed port (`port`, `open`).

## Findings

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `open-port` | `tcp/<port>` | `info` | The port accepts connections. Evidence: `scanner: tcp-connect` |

Asset: the host. The Key is the same as nmap-scan's, so the finding history
does not change when switching from one scanner to the other. The `findings`
output is always emitted, even when empty.

## Examples

The same examples as the manifest: in the console, the plugin detail view lets
you apply its config to the node.

### A server's most common ports, then banners and CVEs

```json
{"host": "192.0.2.10", "ports": "top100"}
```

It probes the 100 most-used ports. The `result` goes to
[banner-grab](banner-grab.md), which queries only the open ports and derives
their product and version; its `services` output goes to
[cve-lookup](cve-lookup.md).

```
port-scan ──result──▶ banner-grab ──services──▶ cve-lookup ──findings──▶ …
```

### Web and database ports of a list of hosts

```json
{"host_path": "host", "ports": "web,db", "timeout_ms": 1500, "retries": 1}
```

A [csv](../PLUGINS.md) node with a `host` column iterates row by row, so
`port-scan` runs once per host. A wider timeout and one retry reduce false
"closed" results on slow networks. `collect` gathers the findings and
[markdown-report](markdown-report.md) turns them into a single report.

```
csv (host) ──out──▶ port-scan ──findings──▶ collect ──▶ markdown-report
```

### Open ports compared against the expected ones

```json
{"host": "203.0.113.5", "ports": "1-1024", "concurrency": 128}
```

`open_ports` goes to [baseline-diff](baseline-diff.md) together with the
inventory from [import-inventory](import-inventory.md): `drift` is emitted
only if there is an extra open port or an expected one missing, and `alert` →
`notify` deliver it.

```
import-inventory ──baseline──▶ baseline-diff ◀──open_ports── port-scan
                                    └──drift──▶ alert ──▶ notify
```

## Limitations

- TCP only: no UDP.
- A filtered port (timeout) and a closed one (refusal) both show up as "not
  open"; `closed` contains both.
- If no port responds, not even by refusing the connection, the host is
  considered unreachable: `result.reachable` is `false` and the `findings`
  output is missing, so the `open-port` findings from the previous run stay
  open instead of being marked resolved. A single port that responds (open or
  refused) is enough for the scan to count as done.
- The worst case lasts about ports ÷ `concurrency` × `timeout_ms` ×
  (`retries` + 1): 65535 filtered ports with the defaults is about 14 minutes,
  beyond the node's 10-minute timeout. For wide ranges, raise `concurrency` or
  narrow the ports.
- It does not identify services or versions.

## Security

- It opens and immediately closes the connection: no application data is sent.
- Connections go through `netguard`: cloud metadata and link-local always
  blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`.
- Caps on concurrency, retries and timeout prevent a workflow from exhausting
  the plugin's descriptors or keeping it busy for hours.
- Scan only hosts you have the right to check.

## Related plugins

- [nmap-scan](nmap-scan.md): same result shape, with services and versions
  (requires nmap).
- [banner-grab](banner-grab.md): product and version of the open ports,
  without nmap.
- [baseline-diff](baseline-diff.md), [import-inventory](import-inventory.md):
  comparison against the expected ports.
- [port-report](port-report.md): a textual summary of `open_ports`.
- [hello-scan](hello-scan.md): the teaching version of this plugin.
