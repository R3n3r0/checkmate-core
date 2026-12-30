# split

Category `transform`, binary `split` (`plugins/split`), subprocess runtime.
It opens no connections and holds no secrets: a base rootfs is enough.

## What it does

Takes a list and runs the downstream nodes **once per element**: with three
addresses coming in, the `port-scan` wired downstream runs three times, each
time with a single address. It is the way to say "for each host, do this".

The list can arrive:

- ready-made, from an upstream node (the open ports of a scan, the
  subdomains, the hosts of a CMDB read with [http](http.md));
- inside a larger object: `path` says where (`hosts`, `data.items`);
- as text, for example `"192.0.2.10, 192.0.2.11"`: `separator` says how to
  split it. Whitespace around the pieces and empty pieces are removed.

The iteration is done by the flow engine: split returns the elements and the
nodes reachable from it are re-run for each one, up to the first
[collect](collect.md), which reunites the results and continues just once.
For a CSV there is [csv](csv.md), which does the same thing row by row.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `path` | text | empty | Dotted path to the list inside the data (`hosts`, `data.0.items`). Empty = the data itself |
| `separator` | text | — | Only if the data is text: what to split it on (`,`, `;`, `\n` for one entry per line). Required with text |

A nonexistent path, or data that is neither a list nor text, makes the node
fail with an error that says so.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The list, the object containing it, or the text to split (required) |
| output `out` | any | One element per iteration |

The saved result also shows `conteggio`, the number of elements; during the
loop the downstream nodes receive only the current element.

### Before and after

With `{"path": "hosts"}`:

```json
{"hosts": [{"name": "www.example.com"}, {"name": "api.example.com"}]}
```

becomes two iterations; on the `out` port arrives first

```json
{"name": "www.example.com"}
```

and then `{"name": "api.example.com"}`. A `tls-check` with `host_path: "name"`
checks one host per iteration.

With `{"separator": ","}` the text `"192.0.2.10, 192.0.2.11, 192.0.2.12"`
becomes three iterations: `"192.0.2.10"`, `"192.0.2.11"`, `"192.0.2.12"`.

## Examples

A scan for each host in a list, then a single report:

```
constant ──out──▶ split ──out──▶ port-scan ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
  value: "192.0.2.10, 192.0.2.11, 192.0.2.12"     split: {"separator": ","}
```

The hosts of a CMDB, one TLS check per host:

```
http (GET) ──out──▶ split {"path": "hosts"} ──out──▶ tls-check {"host_path": "name"} ──findings──▶ collect ──▶ markdown-report
```

One domain per line (`{"separator": "\\n"}` in the config, that is the
sequence `\n` written in the form):
`constant ──▶ split ──▶ dns-mail ──▶ collect ──▶ markdown-report`.

## Limits

- At most 1000 elements per loop: beyond that, the run is `FAILED`, but the
  first 1000 are processed. For long lists it is better to trim them first
  with [list-ops](list-ops.md) (`where`, `dedup`, `slice`).
- An empty list starts no iteration: the downstream nodes do not run and the
  `collect` is reported as skipped (in the subprocess runtime).
- The separator is exact text, not a regular expression.
- An error in one iteration interrupts that iteration, not the others; the
  run is reported as `FAILED` all the same.

## See also

[collect](collect.md) to close the loop, [csv](csv.md) to iterate the rows of
a table, [list-ops](list-ops.md) to filter the list first,
[extract](extract.md) to take the list from a larger object.
