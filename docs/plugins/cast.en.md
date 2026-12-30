# cast

Category `transform`, binary `cast` (`plugins/cast`), subprocess runtime. It
opens no connections and has no secrets: a base rootfs is enough.

## What it does

It converts a value from one type to another. It is useful when two helpful
nodes pass the same data in different shapes: a list written as text that a
node wants as a list, a JSON that arrived as text inside a response, an object
that a channel only accepts as text.

| `to` | From | To |
|---|---|---|
| `number` | text or number | number (`"8443"` → `8443`) |
| `string` | anything | text (`8443` → `"8443"`, `true` → `"true"`) |
| `bool` | `true`/`false`, `1`/`0` as text | boolean |
| `list` | separated text | list of texts, without surrounding spaces and without empty pieces. A list stays as it is |
| `json` | anything | the value written as JSON text |
| `object` | JSON text | the decoded value. A value that is not text stays as it is |

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `to` | `number` \| `string` \| `bool` \| `list` \| `json` \| `object` | — | Required. The destination type |
| `path` | text | empty | Dotted path of the value to convert. Empty = the whole data. The output is only the converted value |
| `separator` | text | `,` | For `list`. `\n` splits by lines |

A value that does not convert (`"abc"` to number, a text that is not JSON to
object) makes the node fail with an error that reports the value.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The data (required) |
| output `out` | any | The converted value |

### Before and after

`{"to": "list", "separator": ","}`:

```json
"192.0.2.10, 192.0.2.11, 192.0.2.10"
```

```json
["192.0.2.10", "192.0.2.11", "192.0.2.10"]
```

`{"to": "object", "path": "data"}`, with an API that puts the JSON inside a
text:

```json
{"data": "[{\"host\": \"www.example.com\"}]"}
```

```json
[{"host": "www.example.com"}]
```

`{"to": "json"}` on the result of `port-scan`:

```json
{"host": "192.0.2.10", "open": [22]}
```

```json
"{\"host\":\"192.0.2.10\",\"open\":[22]}"
```

## Examples

A hand-written list, without duplicates, one scan per address:

```
constant ──▶ cast {"to": "list"} ──▶ list-ops {"op": "dedup"} ──▶ split ──▶ port-scan
```

A response with nested JSON as text:

```
http ──out──▶ cast {"to": "object", "path": "data"} ──out──▶ split ──out──▶ tls-check
```

The result of a scan as text for a channel that only accepts text:
`port-scan ──result──▶ cast {"to": "json"} ──▶ notify`.

## Limits

- `number` uses the dot as the decimal separator: `"1,5"` is not a number.
- `bool` accepts the Go forms (`true`, `false`, `1`, `0`, `t`, `f`…), not
  `sì`/`no`.
- `list` splits on an exact text, not on a regular expression.
- It does not convert the elements of a list one by one: for that you need
  [split](split.md) followed by cast and [collect](collect.md).

## See also

[extract](extract.md) to take a field without converting it,
[map-fields](map-fields.md) to recompose an object,
[template](template.md) to compose a text from multiple fields.
