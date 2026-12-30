# expect

Category `diff`, binary `expect` (`plugins/expect`), subprocess runtime. It
makes no network connections and requires no system commands: a base rootfs is
enough.

## What it does

It compares two tables row by row:

- `actual`: the real results, usually a list of objects gathered by `collect`
  after a loop (one `port-scan`, one `reach`, one `tls-check` per row), or a
  single object;
- `expected`: the expected table, usually a `csv` node in `table` mode.

The rows are paired by the key column (`key`, and `expected_key` if it is named
differently in the CSV). For each expected row:

- if there is no matching real row, the outcome is `mancante`;
- otherwise each `compare` column is compared: outcome `ok` or `diverso`.

Each real row with no match in the expected rows has outcome `non previsto`.

Values are compared as text, so a number or a boolean produced by a plugin
matches the same thing written in a CSV (`true`, `443`). Lists become
comma-separated lists. With `as_set` a field is compared as a set: `"22,443"`,
`"443, 22"` and the list `[443, 22]` are equal. Fields can be referenced with a
dotted path (`asset.indirizzo`).

It is a **conditional** node: it emits on `drift` only if there is at least one
difference, otherwise on `ok`. The engine does not run the nodes downstream of
a port that did not emit, so an `alert` connected to `drift` fires only when
something does not add up. It is the general case of
[baseline-diff](baseline-diff.md), which can only compare an host's ports
against an inventory.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `key` | string | — | Column that identifies the row, e.g. `host`. Required |
| `expected_key` | string | `key` | Name of the key column in the expected table, if different |
| `compare` | list of strings | — | Columns to compare: `field` if the name matches, `real_field=expected_field` if not. Required, at least one |
| `as_set` | list of strings | — | Fields (name on the real side) to compare as sets: order and spaces do not matter. Separators allowed in a text value: comma, semicolon, space, tab, newline |
| `ignore_missing` | boolean | `false` | An expected row with no real row is not a difference |
| `ignore_extra` | boolean | `false` | An unexpected real row is not a difference |
| `case_insensitive` | boolean | `false` | Ignores case, both in keys and in values |

The node fails if `key` or `compare` is missing, if a `compare` entry is `a=`
or `=b`, if one of the two inputs is missing, or if a row has no key column (or
has it empty).

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `actual` | `any` | Real results: list of objects or a single object. Required |
| input `expected` | `any` | Expected table: list of objects. Required |
| output `drift` | `alert` | `summary` (readable summary, first 4 differences), `differences`, `count`. Only if there is a difference |
| output `ok` | `status` | `"N righe conformi"`. Only if everything matches |
| output `report` | `any` | `rows` (all comparisons), `confrontate`, `differenze`. Always emitted |

The rows are in key order: two runs over the same data produce the same
`drift`. The UI is a table with columns `key`, `esito`, `campo`, `atteso`,
`reale`.

## Findings

None: the result is the `drift`, to be turned into an alert with `alert`.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply their config to the node.

### Open ports of several hosts against an inventory CSV

```json
{"key": "host", "compare": ["open=porte"], "as_set": ["open"]}
```

A `csv` with the list of hosts runs [port-scan](port-scan.md) once per host
(with `host_path: "host"`, since it receives the CSV row); `collect` gathers
the `result` values (`{"host", "open": [...]}`) and sends them on `actual`. A
second `csv`, in `table` mode, holds the expected rows:

```
host,porte
192.0.2.10,"80,443"
192.0.2.11,"22,443"
```

`as_set` makes the order irrelevant: `[443, 80]` and `"80,443"` are equal.
`drift` fires for each host with different ports, expected but not scanned, or
scanned but not expected.

```
csv (host) ──▶ port-scan ──result──▶ collect ──▶ expect.actual
csv (expected, mode table) ─────────────────────▶ expect.expected
expect ──drift──▶ alert ──▶ notify
```

### Reachability of the expected domains

```json
{"key": "target", "expected_key": "dominio", "compare": ["reachable=raggiungibile"], "ignore_extra": true}
```

[reach](reach.md) checks each domain in the list (with `target_path` on the
CSV column) and `collect` gathers the `result` values (with `target` and
`reachable`). The expected CSV has columns `dominio` and `raggiungibile`:

```
dominio,raggiungibile
www.example.com,true
intranet.example.com,false
```

A site that goes down, or an internal service that becomes reachable from
outside, is a `diverso` row. With `ignore_extra`, a domain that is checked but
absent from the CSV does not count.

```
csv (dominio) ──▶ reach ──result──▶ collect ──▶ expect.actual
csv (expected, mode table) ─────────────────────▶ expect.expected
expect ──drift──▶ alert ──▶ notify
```

### Negotiated TLS version for each site

```json
{"key": "host", "compare": ["tls_version=tls"], "case_insensitive": true}
```

[tls-check](tls-check.md) runs for each site (with `host_path: "host"`) and
reports in `result` the negotiated version (`"TLS 1.3"`). The expected CSV has
columns `host` and `tls`; with `case_insensitive`, even `tls 1.3` typed by hand
matches. A site that drops to TLS 1.2 shows as a `diverso` row.

```
csv (host) ──▶ tls-check ──result──▶ collect ──▶ expect.actual
csv (expected, mode table) ─────────────────────▶ expect.expected
expect ──drift──▶ alert
```

In the tls-check `result`, `host` is just the name, without port or scheme: in
the expected CSV it must be written the same way.

## Limits

- Comparison by text equality: no thresholds, ranges or regular expressions
  (`status` 200 or 301 cannot be expressed with one row).
- Keys must match exactly (except for case with `case_insensitive`):
  `example.com` and `example.com:443` are different rows.
- If two rows have the same key, the last one wins: the earlier ones are
  ignored without warning.
- A missing field and an empty field compare the same way (empty text); in the
  UI they show as `—`.
- An empty table (no real row, or an expected CSV with no rows) makes the node
  fail with "nessuna riga", instead of producing a `drift`.
- `actual` must contain all the run's results: without `collect` downstream of
  the loop, `expect` would run once per row and every other expected row would
  come out `mancante`.

## Security

- It opens no connections and reads no files: it works only on the input data.
- `drift` and `report` report the compared values: if a column contains
  sensitive data, it ends up in the alert and in the run result.

## Related plugins

- [baseline-diff](baseline-diff.md): the special case, an host's ports against
  [import-inventory](import-inventory.md).
- [port-scan](port-scan.md), [reach](reach.md), [tls-check](tls-check.md):
  typical producers of `actual`.
- `csv`, `collect`, `alert`, `notify` ([PLUGINS.md](../PLUGINS.md)): the
  expected table, the loop gathering, the alert and its delivery.
