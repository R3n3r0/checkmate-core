# list-ops

Category `transform`, binary `listops` (`plugins/listops`), subprocess runtime.
Opens no connections and has no secrets: a base rootfs is enough.

## What it does

Works on a **whole list in one shot**, without iterating it: filters it, takes
some of its columns, removes duplicates, sorts it, trims it or counts it. Use it
to reduce a list before [split](split.md) (fewer rounds, less time), after
[collect](collect.md) or before a report.

One operation per node:

| `op` | What it does | Fields used |
|---|---|---|
| `where` | Keeps the elements for which the condition is true (like [filter](filter.md), but element by element) | `key`, `cmp`, `value` |
| `select` | Takes only some fields of each element. With a single column it outputs a list of plain values | `fields` |
| `dedup` | Removes duplicates, keeps the first | `key` (optional) |
| `sort` | Sorts: numbers by value, severities by rank, the rest as text | `key` (optional), `desc` |
| `reverse` | Reverses the order | — |
| `slice` | Keeps the elements from `from` (inclusive) to `to` (exclusive) | `from`, `to` |
| `count` | The number of elements | — |

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `op` | see above | — | Required |
| `path` | text | empty | Path of the list within the data. Empty = the data is the list |
| `key` | text | empty | Element field for `where`, `dedup`, `sort`. Empty = the whole element |
| `cmp` | `exists` \| `not_empty` \| `equals` \| `contains` \| `gt` \| `gte` \| `lt` \| `lte` | `not_empty` | `where` condition, as in [filter](filter.md#cosa-fa) |
| `value` | text | — | Comparison term for `where`: for `gt`, `gte`, `lt`, `lte` a number (`0.5`) or a severity (`high`) |
| `fields` | object | — | For `select`: output name → path within the element |
| `from` | integer | 0 | For `slice` |
| `to` | integer | 0 = to the end | For `slice` |
| `desc` | boolean | false | For `sort` |

An unknown operation or data that is not a list makes the node fail.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The list, or the object that contains it (required) |
| output `out` | any | The resulting list, or the number for `count` |

### Before and after

`{"op": "where", "key": "version", "cmp": "not_empty"}` on the `services` of
`nmap-scan`:

```json
[{"port": 80, "service": "http", "product": "nginx", "version": "1.18.0"},
 {"port": 8080, "service": "http", "product": "nginx", "version": ""}]
```

```json
[{"port": 80, "service": "http", "product": "nginx", "version": "1.18.0"}]
```

`{"op": "select", "fields": {"host": "name"}}` on the `subdomains` of
`subdomain-enum`:

```json
[{"name": "www.example.com", "addresses": ["192.0.2.20"]}, {"name": "api.example.com"}]
```

```json
["www.example.com", "api.example.com"]
```

With two columns, for example `{"host": "name", "ip": "addresses.0"}`, a list of
reduced objects comes out instead.

## Examples

Search for CVEs only where the version is known:

```
nmap-scan ──services──▶ list-ops {"op": "where", "key": "version", "cmp": "not_empty"} ──out──▶ cve-lookup ──findings──▶ risk-score
```

The subdomain names, one TLS check per name:

```
subdomain-enum (iterate off) ──subdomains──▶ list-ops {"op": "select", "fields": {"host": "name"}} ──▶ split ──▶ tls-check ──▶ collect
```

Repeated hosts in an inventory: `csv (table) ──▶ list-ops {"op": "dedup",
"key": "host"} ──▶ split ──▶ port-scan`.

At most 20 hosts per execution: `http ──▶ list-ops {"op": "slice",
"from": 0, "to": 20} ──▶ split ──▶ nmap-scan ──▶ collect`.

Only CVEs with EPSS at least 0.5 become tickets (`key` is a dotted path within
the finding):

```
cve-lookup ──findings──▶ epss-score ──findings──▶ list-ops {"op": "where", "key": "evidence.epss.epss", "cmp": "gte", "value": "0.5"} ──out──▶ jira-ticket
```

Only the serious new ones, with severity compared by rank:

```
nmap-scan ──findings──▶ finding-events ──new──▶ list-ops {"op": "where", "key": "severity", "cmp": "gte", "value": "high"} ──out──▶ notify
```

Highest risks first: `risk-score ──prioritized──▶ list-ops {"op":
"sort", "key": "score", "desc": true} ──▶ markdown-report`. The comparison is
numeric, so `15.75` comes before `9`.

## Limits

- `sort` sorts by number only if the values are numbers (or numeric text like
  `"10"`); versions (`1.18.0`) stay text. In a mixed list numbers come first,
  then severities, then text.
- `where` has the same conditions as [filter](filter.md): a `value` invalid for
  `gt`, `gte`, `lt`, `lte` makes the node fail.
- `fields` is an object: in the console form it is written as JSON.

## See also

[filter](filter.md) to decide on the whole data, [split](split.md) to iterate
the reduced list, [map-fields](map-fields.md) for a single object.
