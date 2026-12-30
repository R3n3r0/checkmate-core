# nmap-scan

Category `scan`, binary `nmap-scan` (`plugins/nmapscan`), subprocess runtime.
It requires `nmap` in the plugin's rootfs (`Requires: nmap`): nothing is
installed on the host. The rootfs is prepared with
`make rootfs NAME=nmap-scan CMDS=nmap`; without nmap the plugin is not loaded.

## What it does

Runs nmap on a host and parses its XML output. Compared to
[port-scan](port-scan.md) it brings into the flow, for each open port, the
service, the product, the version and the CPEs recognized by nmap: it is the
data that [cve-lookup](cve-lookup.md) uses to look up CVEs.

The command line is built only from typed options and validated values, with
no free text:

```
nmap -sT -oX - -T<timing> [-Pn] [-p <porte> | -p-] [-sV [--version-intensity N]] [-O] [-6] -- <host>
```

- `-sT` (TCP connect) and not `-sS`: the SYN scan wants raw sockets, which do
  not exist in the isolated rootfs.
- `--` closes the options: the host cannot be read as a flag.
- `-6` is added automatically when the target is an IPv6 address or CIDR.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP, hostname, CIDR or octet range (`192.0.2.1-20`). At most 65536 addresses (/16 IPv4, /112 IPv6). Empty = from the upstream node |
| `host_path` | string | — | Field to read the host from when an object arrives as input |
| `ports` | string | nmap's 1000 most common ports | nmap syntax: `22,80,443`, `1-1024`. Only digits, `,`, `-`, `:`, `T`, `U` allowed |
| `all_ports` | boolean | `false` | `-p-`: all 65535 ports. Wins over `ports`. Slow |
| `detect_versions` | boolean | `true` in the module, `false` if absent | `-sV`: this is what fills in product, version and CPE |
| `version_intensity` | integer | nmap's (7) | `--version-intensity`, 0-9. Applies only with `detect_versions`. 0 is much faster on services nmap does not recognize |
| `detect_os` | boolean | `false` | `-O`. Requires network privileges (`PLUGIN_UID=0`), otherwise nmap skips it |
| `no_ping` | boolean | `true` in the module, `false` if absent | `-Pn`: skips discovery, needed on hosts that do not answer ping |
| `timing` | integer | 4 | nmap timing template, 1-5 (`-T1` … `-T5`) |
| `timeout_ms` | integer | 120000 | Maximum duration of the whole nmap execution |

`detect_versions` and `no_ping` have `true` as their default in the schema, so
the console module proposes them active; in a hand-written config a missing
field counts as `false`. In the examples they are always explicit.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to scan (string or object, see `host_path`) |
| output `result` | `scanresult` | `host`, `hostname`, `state` (`up`/`down`), `open`, `open_csv`, `closed`, `services`, `services_csv`, `os`, `os_accuracy`, `duration_ms`, `warning`, `detail` |
| output `services` | `any` | One row per open port: `port`, `protocol`, `state`, `service`, `product`, `version`, `banner` (product + version), `extra_info`, `tunnel`, `cpe` |
| output `open_ports` | `portlist` | Only the open ports |
| output `findings` | `findings` | One `open-port` finding per open port |

The keys `host`, `open`, `open_csv`, `closed` match those of port-scan.
`services_csv` summarizes the services in a single cell
(`22:OpenSSH 9.2p1,443:nginx 1.24.0`), comparable with a CSV of expected ones.

If nmap exits with an error but produces a valid XML (host down, name not
resolved) the node does not fail: `result` reports `state` and `warning`. The
`findings` output is emitted only if the host comes back `up`: a host being
down does not mean the ports closed.

The UI is a table with `port`, `state`, `service`, `product`, `version`.

## Findings

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `open-port` | `<protocol>/<port>` (e.g. `tcp/22`) | `info` | Open port. Title with service and version; evidence `service`, `product`, `version`, `extra_info`, `tunnel`, `cpe` |

Asset: the address seen by nmap. The Key does not contain the version: a
service upgrade shows up as a modified finding, not as one port closed and one
opened. It is the same Key as port-scan.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### A server's services and versions, with the known CVEs

```json
{"host": "192.0.2.20", "detect_versions": true, "no_ping": true}
```

The 1000 most common ports with version detection. The `result` goes to
[cve-lookup](cve-lookup.md), which reads the CPEs; [finding-filter](finding-filter.md)
lets through only the serious CVEs and `notify` delivers them.

```
nmap-scan ──result──▶ cve-lookup ──findings──▶ finding-filter ──kept──▶ notify
```

### Quick scan of a few ports

```json
{"host": "app.example.com", "ports": "22,80,443,8080", "detect_versions": true,
 "version_intensity": 0, "no_ping": true, "timeout_ms": 60000}
```

Only the ports of interest, with intensity 0: much faster on services nmap
does not recognize, at the cost of a few missing versions. Suited to a
frequent check. The findings go to [risk-score](risk-score.md) and
[remediation-advisor](remediation-advisor.md), which turns them into a
remediation plan.

```
nmap-scan ──findings──▶ risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
```

### All ports, compared with the inventory

```json
{"host": "198.51.100.7", "all_ports": true, "no_ping": true, "timing": 4, "timeout_ms": 540000}
```

All 65535 TCP ports, without version detection to stay within the time limit:
the timeout rises to 9 minutes, under the node's 10. `open_ports` goes to
[baseline-diff](baseline-diff.md) with the inventory from
[import-inventory](import-inventory.md).

```
import-inventory ──baseline──▶ baseline-diff ◀──open_ports── nmap-scan
                                    └──drift──▶ alert ──▶ notify
```

## Limits

- **Multiple hosts.** With a CIDR or a range, `result` is that of the first
  host (for compatibility), `result.hosts` contains them all and `services`
  gathers the open ports of all of them, each with its own `host`. Findings
  are emitted for each active host; a host that disappears from the scan (off
  or filtered) sees its `open-port` findings resolved, because nmap does not
  distinguish it from one with no open ports. To keep them separate, iterate
  over the hosts with `split` or `csv`.
- TCP only: `-sT` does not scan UDP, even though `ports` accepts the `U:53`
  syntax.
- `timing: 0` counts as "not given" and becomes 4: the paranoid `-T0` pace
  cannot be requested.
- `timeout_ms` has no maximum of its own, but the node is stopped anyway by
  its own timeout (10 minutes by default, `FLOW_NODE_TIMEOUT`).
- nmap's XML is read up to 64 MiB; beyond that, the execution fails with the
  prompt to narrow the target or ports.
- OS detection without root is skipped and `os` stays empty.

## Security

- No free argument reaches the command line: no NSE scripts, no `-oN` or other
  flags that write files. The host is validated and separated from the options
  with `--`.
- Targets over 65536 addresses are rejected.
- nmap opens the connections itself, so it does **not** pass through
  `netguard`: the plugin does not block cloud metadata, link-local or private
  networks, and `NETGUARD_BLOCK_PRIVATE` has no effect. Whoever can modify the
  workflow can point it at any address reachable from the sandbox.
- Only scan hosts you have the right to check.

## Related plugins

- [port-scan](port-scan.md): dependency-free TCP scanner, same result shape.
- [cve-lookup](cve-lookup.md): CVEs of the CPEs found.
- [banner-grab](banner-grab.md): reads the banners of the ports found.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md):
  priority and remediation plan.
- [baseline-diff](baseline-diff.md), [import-inventory](import-inventory.md):
  comparison with the expected ports.
