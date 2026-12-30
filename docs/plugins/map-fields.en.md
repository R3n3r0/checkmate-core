# map-fields

Category `transform`, binary `mapfields` (`plugins/mapfields`), subprocess
runtime. Opens no connections and has no secrets: a base rootfs is enough.

## What it does

Builds a **new object** with only the fields that are needed, taken from the
input data and named the way the next node wants them. It is the adapter between
two nodes that use different names or shapes: the columns of an export named "IP
Address" instead of `host`, the body of a webhook that must have certain names,
two nested fields to surface.

Each entry of `fields` is `output name → input path`, with the same dotted path
as [extract](extract.md) (`host`, `data.version`, `services.0.port`). A field
that is not there is omitted, or, with `strict`, makes the node fail.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `fields` | object | — | Required. Output name → path, e.g. `{"host": "drift.host"}` |
| `strict` | boolean | false | Fails if a path does not exist instead of omitting the field |

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The data (required) |
| output `out` | any | The recomposed object |

### Before and after

`{"fields": {"asset": "host", "porte_aperte": "open", "durata_ms": "duration_ms"}}`
on the result of `port-scan`:

```json
{"host": "192.0.2.10", "open": [22, 443], "closed": [80], "open_csv": "22,443", "scanned": 3, "duration_ms": 412}
```

```json
{"asset": "192.0.2.10", "porte_aperte": [22, 443], "durata_ms": 412}
```

`{"fields": {"versione": "data.version", "stato": "data.status.health"}}`:

```json
{"data": {"version": "2.4.1", "status": {"health": "degraded", "since": "2026-11-20"}}}
```

```json
{"versione": "2.4.1", "stato": "degraded"}
```

## Examples

A compact body for a webhook:

```
port-scan ──result──▶ map-fields ──out──▶ http (POST)
```

Inventory columns with different names:

```
csv ──out──▶ map-fields {"fields": {"host": "Indirizzo IP", "owner": "Responsabile"}, "strict": true} ──out──▶ port-scan ──▶ collect ──▶ markdown-report
```

Two fields of an API response, to decide on afterward:
`http ──▶ map-fields ──▶ filter {"path": "stato", "op": "equals", "value": "degraded"} ──▶ notify`.

## Limits

- `fields` is an object: in the console form you do not fill it in field by
  field, you write it as JSON (or start from an example).
- It works on one object at a time. To reduce each element of a list there is
  [list-ops](list-ops.md) with `select`.
- The output names are flat: nested objects are not built.

## See also

[extract](extract.md) for a single field, [list-ops](list-ops.md) for lists,
[template](template.md) for a text instead of an object, [merge](merge.md) to
join two branches.
