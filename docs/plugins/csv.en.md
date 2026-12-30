# csv

Category `transform`, binary `csv` (`plugins/csv`), subprocess runtime.
It opens no connections and has no secrets: a base rootfs is enough.

## What it does

It reads a CSV table and, in the default mode (`iterate`), makes the following
nodes run **once per row**. Each row arrives as an object, with the column names
taken from the header: it is the simplest way to scan an inventory of hosts. The
scanners read the target from the row with their `*_path` field (`host_path`,
`domain_path`, `target_path`).

The text can be in the configuration (`text`, it can be loaded from a file) or
arrive from an upstream node, for example a CSV downloaded with
[http](http.md).

In `table` mode the rows are not iterated: the whole table comes out at once, as
a list of objects. It serves when the CSV is a term of comparison (the expected
ports of each host for `expect`), not a list of jobs.

To close the loop and get a single result, use [collect](collect.md).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `text` | text (multiline area) | — | The CSV. Empty = from the upstream node |
| `separator` | text | `,` | A single character: `,`, `;`, `\t` (or `tab`) |
| `no_header` | boolean | false | The first row is already data: the columns are named `col0`, `col1`… |
| `parse_numbers` | boolean | false | Numeric values become numbers instead of text |
| `mode` | `iterate` \| `table` | `iterate` | One row per pass, or the whole table |

Rows with a number of fields different from the header do not make the file
fail; the leading spaces of the fields are removed. An empty or unreadable CSV
(unclosed quotes) makes the node fail.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The CSV text, if it is not in `text` |
| output `out` | any | One row per pass (`iterate`) or the list of all the rows (`table`) |

The saved outcome also contains `conteggio`, the number of rows.

### Before and after

```csv
host,ambiente
192.0.2.10,prod
192.0.2.11,test
```

With `mode: iterate`, two passes; on the `out` port arrives first
`{"host": "192.0.2.10", "ambiente": "prod"}`, then
`{"host": "192.0.2.11", "ambiente": "test"}`.

With `mode: table`, only once:

```json
[{"host": "192.0.2.10", "ambiente": "prod"}, {"host": "192.0.2.11", "ambiente": "test"}]
```

A field with commas must be in quotes: `192.0.2.10,"22,443"`.

## Examples

Inventory of hosts, one scan per host, a single report:

```
csv ──out──▶ port-scan {"host_path": "host"} ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
```

Only the production hosts: `csv ──▶ filter {"path": "ambiente", "op":
"equals", "value": "prod"} ──▶ nmap-scan ──▶ collect ──▶ markdown-report`.

Expected ports against real ports:

```
csv (iterate, the hosts) ──▶ port-scan ──result──▶ collect ──out──▶ expect.actual
csv (table) ──out──▶ expect.expected        text: host,open_csv / 192.0.2.10,"22,443"
expect ──drift──▶ alert ──▶ notify          expect: {"key": "host", "compare": ["open_csv"]}
```

Domains with the semicolon as separator:
`csv {"separator": ";"} ──▶ dns-mail {"domain_path": "dominio"} ──▶ collect ──▶ markdown-report`.

## Limits

- At most 1000 rows per loop in `iterate` mode: beyond that, the run is
  `FAILED`, but the first 1000 are processed.
- The separator is a single character.
- Repeated column names: the last column wins.
- `parse_numbers` also converts the codes that look like numbers (`0123`
  becomes `123`): better to leave it off for postal codes, ID numbers and the
  like.

## See also

[split](split.md) to iterate over a list that is not a CSV,
[collect](collect.md) to close the loop, [filter](filter.md) to skip some
rows, [map-fields](map-fields.md) to rename the columns.
