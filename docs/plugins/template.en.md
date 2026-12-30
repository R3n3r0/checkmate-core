# template

Category `transform`, binary `template` (`plugins/template`), subprocess
runtime. It opens no connections and has no secrets: a base rootfs is enough.

## What it does

Builds a **text** by inserting the values of the input data in place of the
placeholders in braces. `{host}` becomes the `host` field, `{porte.open_csv}`
the `open_csv` field inside `porte`, `{services.0.port}` the port of the first
service: the same dotted path as [extract](extract.md).

Useful wherever you need sentences rather than objects: the body of a
notification, the title of a ticket, the body of an [http](http.md) call.

A number is written without pointless decimals (`8080`, not `8080.000000`), a
boolean as `true`/`false`, a list as `[22 443]`. A missing or null field
becomes the text of `missing` (default: nothing).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `template` | text | — | Required. The text with the `{path}` placeholders |
| `missing` | text | empty | What to write in place of a missing field |

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The data to take the fields from (required) |
| output `out` | report | The composed text |

### Before and after

`{"template": "Scansione di {host}: {scanned} porte controllate, aperte: {open_csv}", "missing": "nessuna"}`
on the result of `port-scan`:

```json
{"host": "192.0.2.10", "open": [22, 443], "open_csv": "22,443", "scanned": 100}
```

```
Scansione di 192.0.2.10: 100 porte controllate, aperte: 22,443
```

`{"template": "{target} non raggiungibile: {detail}", "missing": "motivo sconosciuto"}`
on the `down` output of `reach`:

```json
{"target": "shop.example.com", "reachable": false, "detail": "DNS: no such host"}
```

```
shop.example.com non raggiungibile: DNS: no such host
```

## Examples

Summary of a scan: `port-scan ──result──▶ template ──out──▶ notify`.

Message for unexpected ports, only when there is a difference:

```
port-scan ──open_ports──▶ baseline-diff ──drift──▶ template ──out──▶ notify
  template: "{host}: porte aperte non previste {unexpected_open}, porte attese chiuse {missing_open}"
```

A message for an unreachable site, inside a loop:
`csv ──▶ reach ──down──▶ template ──▶ notify`.

Two branches in the same text: [merge](merge.md) first, then
`"{porte.host}: porte {porte.open_csv}"`.

## Limits

- No conditions or loops in the text: for a different message depending on
  the data, put several templates behind [filter](filter.md).
- Lists come out in the form `[22 443]`: for `22,443` it is better to use an
  already-joined field (such as `open_csv` from `port-scan`).
- It does no escaping: a field with Markdown or HTML characters passes through
  as is. For findings, which may contain text written by the scanned host, it
  is safer to use [markdown-report](markdown-report.md).

## See also

[merge](merge.md) to quote two branches, [map-fields](map-fields.md) for an
object instead of text, [markdown-report](markdown-report.md) for a report of
findings.
