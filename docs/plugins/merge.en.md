# merge

Category `transform`, binary `merge` (`plugins/merge`), subprocess runtime.
It opens no connections and holds no secrets: a base rootfs is enough.

## What it does

Merges the data from **several branches** of a workflow, up to six, into a
single object with one field per branch, for nodes that need all of them but
have only one input: a [template](template.md) that references open ports, a
certificate and headers in the same message, an [http](http.md) call that
sends several outcomes together.

The inputs are named `a`, `b`, `c`, `d`, `e`, `f`; in the resulting object the
fields take the names chosen in `name_a` ... `name_f` (defaulting to the port
name). Unconnected ports, and branches that emit nothing, do not appear: merge
stays useful even when a single branch arrives.

The engine keeps a single value per port: two edges on the same port do not
add up, only one of them arrives. To merge three branches, use `a`, `b` and
`c`.

Nodes that work on findings (risk-score, compliance-map and the other
analysis nodes) do not need merge: they already have the `findings_b` and
`findings_c` inputs.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `name_a` | text | `a` | Field name for the first input |
| `name_b` | text | `b` | Field name for the second input |
| `name_c` | text | `c` | Field name for the third input |
| `name_d` | text | `d` | Field name for the fourth input |
| `name_e` | text | `e` | Field name for the fifth input |
| `name_f` | text | `f` | Field name for the sixth input |

Each name is at most 64 characters long, with no line breaks. Two ports with
the same name (even by default: `{"name_b": "a"}`) make the node fail, because
one branch would silently overwrite the other.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| inputs `a` ... `f` | any | One branch per port, all optional |
| output `out` | any | `{name_a: a, name_b: b, ...}`, only with the ports that arrived |

### Before and after

`{"name_a": "porte", "name_b": "tls"}`, with the result of `port-scan` on `a`
and that of `tls-check` on `b`:

```
a: {"host": "192.0.2.10", "open_csv": "22,443"}
b: {"host": "192.0.2.10", "days_left": 12}
```

```json
{"porte": {"host": "192.0.2.10", "open_csv": "22,443"}, "tls": {"host": "192.0.2.10", "days_left": 12}}
```

A downstream template can write `{porte.host}: porte {porte.open_csv}`.

## Examples

Ports and certificate in the same message:

```
port-scan ──result──▶ merge.a
tls-check ──result──▶ merge.b      {"name_a": "porte", "name_b": "tls"}
merge ──out──▶ template ──out──▶ notify
```

Two outcomes for the same site in a single request:

```
tls-check ──result──▶ merge.a
http-headers ──result──▶ merge.b   {"name_a": "tls", "name_b": "header"}
merge ──out──▶ http (POST)
```

Three checks in a single summary, without two merge nodes in a row:

```
port-scan ──result──▶ merge.a
tls-check ──result──▶ merge.b      {"name_a": "porte", "name_b": "tls", "name_c": "header"}
http-headers ──result──▶ merge.c
merge ──out──▶ template ──out──▶ notify
```

## Limits

- Six inputs at most: beyond that, chain two merge nodes.
- Fields are not fused: each branch stays under its own name, even if the
  objects share the same fields.
- merge starts when the connected branches have finished; a branch that emits
  nothing (a [filter](filter.md) that lets nothing through) is simply missing
  from the object.

## See also

[map-fields](map-fields.md) to reduce the merged object,
[template](template.md) to turn it into text.
