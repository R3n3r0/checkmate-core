# import-inventory

Category `inventory`, binary `import-inventory` (`plugins/import_inventory`),
subprocess runtime. Makes no network connections and needs no system
commands: a base rootfs is enough.

## What it does

Declares the expected inventory of a host, that is which ports **should**
be open, and emits it on the `baseline` port. On its own it verifies
nothing: it is the reference point for [baseline-diff](baseline-diff.md),
which compares it with the ports found open by a scan
([port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
[hello-scan](hello-scan.md)).

You configure it once in the flow: on every run it emits the same
inventory, and the downstream comparison tells you whether reality has
drifted from what was expected.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | Host the inventory refers to. Required |
| `expected_ports` | list of integers | — | Ports expected open. For a host that should expose nothing, write `[]` |

There are no other checks: the ports are not validated (neither range
nor duplicates) and the host is not resolved.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| output `baseline` | `inventory` | `{"host": ..., "expected": [ports]}` |

No inputs. The UI shows the baseline as JSON.

## Findings

None. Problems are reported by the downstream comparison node.

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Web server: only 80 and 443

```json
{"host": "192.0.2.10", "expected_ports": [80, 443]}
```

The inventory of a public web server. `port-scan` checks the real ports
of the same host and `baseline-diff` compares them: if port 22 or 3306
appears, or if 443 closes, it emits `drift` and `alert` fires the
notification.

```
import-inventory ──baseline──────┐
                                 ▼
port-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
```

### Mail server with SSH access

```json
{"host": "mail.example.com", "expected_ports": [22, 25, 465, 587, 993]}
```

A mail server must expose SMTP (25), submission (465, 587), IMAPS (993)
and SSH for administration. With `nmap-scan` as the scan, any extra port
(a web panel, a database) or missing one arrives as `drift`.

```
import-inventory ──baseline──────┐
                                 ▼
nmap-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
```

### Host that should expose no port

```json
{"host": "203.0.113.50", "expected_ports": []}
```

For a machine that should look closed from outside: any open port the
scan finds is a `drift`. The list must be written empty (`[]`),
not omitted: without the field the inventory reaches `baseline-diff` with no
expected ports and the comparison fails with "baseline missing".

```
import-inventory ──baseline──────┐
                                 ▼
port-scan ──open_ports──▶ baseline-diff ──drift──▶ alert
```

## Limits

- One host per node: for several hosts you need several nodes, or
  [expect](expect.md) with a CSV of expected values.
- `host` serves only as a label: `baseline-diff` does not check that the
  scan actually covered the same host. Configure the same host in
  both nodes.
- TCP ports only, with no protocol or expected service.
- Expected ports must fall within those scanned: an expected port
  the scan does not test always comes out "closed" (for `port-scan` the
  default is `top20`).

## Security

- Opens no connections and reads no files: it emits only its own
  configuration.
- The inventory ends up in the run result, visible to whoever sees the flow.

## Related plugins

- [baseline-diff](baseline-diff.md): the comparison with the real ports.
- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
  [hello-scan](hello-scan.md): the scans that provide `open_ports`.
- [expect](expect.md): the generic comparison, for several hosts or other columns.
- `alert`: the alert downstream of the `drift`.
