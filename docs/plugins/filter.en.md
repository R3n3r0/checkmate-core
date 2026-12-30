# filter

Category `transform`, binary `filter` (`plugins/filter`), subprocess runtime.
It opens no connections and has no secrets: a base rootfs is enough.

## What it does

It lets the data through **only if a condition is true**. If it is not, it
emits nothing and the following nodes **do not start**: this is how you build a
branch that fires only in certain cases ("notify only if there are open ports",
"scan only the production rows").

The data passes through whole: filter decides, it does not transform.

| `op` | True if the field referenced by `path`… |
|---|---|
| `exists` | is there and is not null |
| `not_empty` (default) | is there and is not empty: not an empty text, an empty list or object, `false` or `0` |
| `equals` | as text is equal to `value` (`8080` equals `"8080"`, `false` equals `"false"`) |
| `contains` | if it is a list, one of the elements equals `value`; otherwise the text contains `value` |
| `gt`, `gte`, `lt`, `lte` | is greater (`>`), greater or equal (`>=`), less (`<`), less or equal (`<=`) than `value` |

In the order comparisons `value` is a number (`0.5`, `10`) or a severity
(`info`, `low`, `medium`, `high`, `critical`):

- with a number, the field must be a number or a numeric text (`"7"`); a text, a
  list or a missing field do not pass;
- with a severity, the field is compared by rank (`info` < `low` < `medium` <
  `high` < `critical`), case-insensitively: with
  `{"path": "severity", "op": "gte", "value": "high"}` both `high` and
  `critical` pass. A number against a severity does not pass.

A `value` that is neither a number nor a severity (`"alto"`, `"0,5"`, empty)
always makes the node fail, even when the field is missing: it is the config
that is wrong, not the data.

Inside a loop ([split](split.md), [csv](csv.md)) filter decides round by round:
the discarded rounds do not reach the [collect](collect.md).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `path` | text | empty | Dotted path of the field to examine. Empty = the whole data |
| `op` | `exists` \| `not_empty` \| `equals` \| `contains` \| `gt` \| `gte` \| `lt` \| `lte` | `not_empty` | The condition |
| `value` | text | — | Comparison term: a text for `equals` and `contains`, a number or a severity for `gt`, `gte`, `lt`, `lte` |

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `in` | any | The data (required) |
| output `out` | any | The same data, only if the condition is true |

### Before and after

`{"path": "open", "op": "contains", "value": "3389"}`:

| Input | Output `out` |
|---|---|
| `{"host": "192.0.2.10", "open": [22, 3389]}` | the same object |
| `{"host": "192.0.2.11", "open": [22, 443]}` | nothing: the downstream nodes do not start |

## Examples

Notify only if there are open ports:

```
port-scan ──result──▶ filter {"path": "open", "op": "not_empty"} ──out──▶ template ──out──▶ notify
```

Only the production rows of an inventory:

```
csv ──out──▶ filter {"path": "ambiente", "op": "equals", "value": "prod"} ──out──▶ nmap-scan ──findings──▶ collect ──▶ markdown-report
```

A dedicated alert if RDP is exposed, alongside the ordinary report:

```
port-scan ──result──▶ filter {"path": "open", "op": "contains", "value": "3389"} ──▶ template ──▶ notify
     └──findings──▶ markdown-report ──▶ notify
```

Only if a site does not respond:
`reach ──result──▶ filter {"path": "reachable", "op": "equals", "value": "false"} ──▶ notify`.

An alert only when the open ports are more than ten: [list-ops](list-ops.md)
with `count` gives a number, filter compares it.

```
port-scan ──result──▶ list-ops {"op": "count", "path": "open"} ──out──▶ filter {"op": "gt", "value": "10"} ──▶ template ──▶ notify
```

## Limits

- One condition per node; for "and" you put two filters in a row.
- `equals` compares texts: for "greater than" and "less than" there are `gt`,
  `gte`, `lt`, `lte`. Versions (`1.18.0`) are not numbers and do not compare.
- To filter the **elements** of a list instead of the whole data there is
  [list-ops](list-ops.md) with `where`; for findings,
  [finding-filter](finding-filter.md).

## See also

[list-ops](list-ops.md) to filter inside a list, [extract](extract.md) which
skips the branch when a field is missing, [llm-router](llm-router.md) to let a
model decide the branch.
