# baseline-diff

Category `diff`, binary `baseline-diff` (`plugins/baseline_diff`), subprocess
runtime. It makes no network connections and needs no system commands: a base
rootfs is enough.

## What it does

It compares two lists of TCP ports:

- the **expected** ports, from the `baseline` of
  [import-inventory](import-inventory.md);
- the **actually open** ports, from `open_ports` of a scan
  ([port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
  [hello-scan](hello-scan.md)).

From this it derives two lists: `unexpected_open`, ports open but not
expected, and `missing_open`, ports expected but found closed. Both in
ascending order.

It is a **conditional** node: it emits on `drift` only if at least one of the
two lists is non-empty, otherwise it emits only `ok`. The engine does not run
the nodes downstream of a port that did not emit, so an `alert` wired to
`drift` only fires when there really is a difference, without a condition node
in between.

## Configuration

None: the behavior depends only on the inputs. The examples all have config
`{}` and differ by the workflow.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `baseline` | `inventory` | `{"host": ..., "expected": [ports]}` from `import-inventory`. Required |
| input `open_ports` | `portlist` | The list of open ports from a scan |
| output `drift` | `alert` | `{"host", "unexpected_open", "missing_open"}`. Only if there is a difference |
| output `ok` | `status` | `true`. Only if everything is compliant |

If the baseline is missing or has no `expected` field (even `null`) the node
fails with "baseline mancante o senza campo 'expected'". If `open_ports` is
missing, all expected ports show as closed.

The UI is JSON: the `drift`, or `{"host", "status": "conforme"}`.

## Findings

None: the result is the `drift`, to be turned into an alarm with `alert`.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply its config to the node.

### Alarm on ports outside the inventory

```json
{}
```

The typical flow. `import-inventory` says which ports to expect, `port-scan`
which ones are really open on the same host. If they match the alarm branch
stays off; if not, `alert` receives host, unexpected ports and missing ports,
and `notify` delivers it.

```
import-inventory ──baseline──────┐
                                 ▼
port-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
```

As a complete flow:

```json
{
  "name": "porte attese",
  "nodes": [
    {"key": "inv", "name": "Inventario", "plugin_id": "import-inventory@subprocess",
     "config": {"host": "192.0.2.10", "expected_ports": [80, 443]}},
    {"key": "scan", "name": "Scansione", "plugin_id": "port-scan@subprocess",
     "config": {"host": "192.0.2.10", "ports": "top100"}},
    {"key": "diff", "name": "Confronto", "plugin_id": "baseline-diff@subprocess"},
    {"key": "alert", "name": "Allarme", "plugin_id": "alert@subprocess",
     "config": {"title": "Porte fuori inventario", "severity": "high"}}
  ],
  "edges": [
    {"from_key": "inv", "from_port": "baseline", "to_key": "diff", "to_port": "baseline"},
    {"from_key": "scan", "from_port": "open_ports", "to_key": "diff", "to_port": "open_ports"},
    {"from_key": "diff", "from_port": "drift", "to_key": "alert", "to_port": "drift"}
  ]
}
```

### Inventory verified with nmap

```json
{}
```

The same comparison with [nmap-scan](nmap-scan.md) instead of `port-scan`,
when the same flow also needs services and versions (for example for
[cve-lookup](cve-lookup.md)). `baseline-diff` uses only the `open_ports`
output of nmap-scan.

```
import-inventory ──baseline──────┐
                                 ▼
nmap-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
            └──result──▶ cve-lookup
```

### First trial flow with hello-scan

```json
{}
```

To see how drift works without configuring a real scan:
[hello-scan](hello-scan.md) probes an explicit list of ports. Adding or
removing a port from the inventory shows the `alert` branch turning on and off
between one run and the next.

```
hello-scan ──open_ports──▶ baseline-diff ◀──baseline── import-inventory
                              └──drift──▶ alert
```

## Limits

- It does not check that `baseline` and `open_ports` refer to the same host:
  `host` comes from the baseline and serves only as a label in the `drift`.
- It only compares TCP port numbers: no protocol, service or version. For
  comparisons on other columns or across multiple hosts there is
  [expect](expect.md).
- An expected port that the scan does not probe (outside its port list) always
  shows in `missing_open`: the scan's list must cover the inventory.
- It does not tell a host that is down from a host with all ports closed: if
  the scan emits an empty list, all expected ports show in `missing_open`.
- Each run is independent: a drift that persists re-emits `drift` on every
  execution. How to avoid repeated notifications depends on the `alert`
  configuration.

## Security

- It opens no connections and reads no files: it works only on the input data.
- The `drift` contains host and port numbers, nothing else.

## Related plugins

- [import-inventory](import-inventory.md): the expected inventory.
- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
  [hello-scan](hello-scan.md): the scans that provide `open_ports`.
- [expect](expect.md): the generic comparison against a table of expected
  values.
- `alert` and `notify` ([PLUGINS.md](../PLUGINS.md)): the alarm and its
  delivery.
