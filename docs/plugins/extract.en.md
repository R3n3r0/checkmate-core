# extract

Category `transform`, binary `extract` (`plugins/extract`), subprocess runtime.
It opens no connections and has no secrets: a base rootfs is enough.

## What it does

It takes **a single field** from the input data and passes it on. It is useful
when the upstream node produces a rich object and the downstream one wants only
a part: the host inside a drift, the list of hosts inside an API response, the
resolved addresses of a name.

The field is referenced with a **dotted path**: `host`, `data.hosts`,
`services.0.port` (the numbers index into the lists, starting from 0).

If the field is not there, extract emits nothing and the following nodes **do
not start**: it is a way to build a conditional branch. With `required` the node
fails instead, useful when the data is genuinely needed downstream and its
absence is an error to see.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `path` | text | — | Required. Dotted path of the field |
| `required` | boolean | false | If the field is missing, fail instead of not emitting |

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `in` | any | The data (required) |
| output `out` | any | The extracted field; absent if the field is missing |

### Before and after

`{"path": "data.hosts"}`:

```json
{"data": {"hosts": ["192.0.2.10", "192.0.2.11"], "total": 2}}
```

```json
["192.0.2.10", "192.0.2.11"]
```

`{"path": "host"}` on the drift of `baseline-diff`:

```json
{"host": "192.0.2.10", "unexpected_open": [3389], "missing_open": []}
```

```json
"192.0.2.10"
```

## Examples

Investigate with nmap only the host that has unexpected ports:

```
port-scan ──open_ports──▶ baseline-diff ──drift──▶ extract {"path": "host", "required": true} ──out──▶ nmap-scan.host
```

`baseline-diff` emits `drift` only when there is a difference: in the other
runs extract and nmap-scan do not start.

The list of hosts inside a CMDB response:

```
http (GET) ──out──▶ extract {"path": "data.hosts"} ──out──▶ split ──out──▶ port-scan
```

The addresses behind a name: `reach` (mode `dns`) reports the IPs in
`resolved`; `reach ──result──▶ extract {"path": "resolved"} ──▶ split ──▶ port-scan`.

## Limits

- One field per node: for more fields there is [map-fields](map-fields.md).
- Field names that contain a dot cannot be referenced.
- A field that is present but null is emitted as is (`null`): to discard it, add
  [filter](filter.md) with `exists`.

## See also

[map-fields](map-fields.md) for more fields, [filter](filter.md) to decide on a
field without extracting it, [split](split.md) to iterate over the extracted
list.
