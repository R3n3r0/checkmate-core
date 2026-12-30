# collect

Category `transform`, binary `collect` (`plugins/collect`), subprocess
runtime. It opens no connections and has no secrets: a base rootfs is enough.

## What it does

It closes a loop. When [split](split.md), [csv](csv.md) or
[subdomain-enum](subdomain-enum.md) make the following nodes run once per
element, each pass would reach the end on its own: fifty hosts, fifty reports,
fifty notifications. collect instead **waits for the end of all the passes**
and sends forward a single list, with one value per pass, in element order.
From there on the workflow runs only once.

The manifest declares `collects`: it is the engine that treats it as the
boundary of the loop and runs it at the end. Outside a loop, collect receives a
single value and passes it as a one-element list, so the workflow stays valid
even without iteration.

It can keep a single field (`path`) of each pass and discard the empty values
(`skip_empty`).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `path` | text | empty | Field to keep of each collected value (`target`, `result.host`). Empty = the whole value |
| `skip_empty` | boolean | false | Removes null values, empty strings, empty lists and objects, and with `path` the passes in which the field is missing |

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | One value per pass (required) |
| output `out` | any | The list of collected values |
| output `count` | number | How many values |

A pass in which the upstream node emitted nothing (for example a
[filter](filter.md) that let nothing through) does not appear in the list.

### Before and after

Three passes of `reach` connected on the `down` output (emitted only for the
sites that do not respond), `{"path": "target", "skip_empty": true}`:

```
pass 0: (nothing: the site responds)
pass 1: {"target": "shop.example.com", "reachable": false, "detail": "DNS: no such host"}
pass 2: (nothing)
```

becomes, only once:

```json
{"out": ["shop.example.com"], "count": 1}
```

Connected to a scanner's `findings` output, `out` is a list of lists of
findings: the nodes that read findings ([markdown-report](markdown-report.md),
[risk-score](risk-score.md), [jira-ticket](jira-ticket.md)…) accept it as is.

## Examples

A single report for all the hosts of an inventory:

```
csv ──out──▶ port-scan ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
```

List of the unreachable sites, in a single message:

```
csv ──out──▶ reach ──down──▶ collect {"path": "target", "skip_empty": true} ──out──▶ notify
```

All the subdomains assessed together:

```
subdomain-enum ──subdomain──▶ tls-check ──findings──▶ collect ──out──▶ risk-score ──findings──▶ jira-ticket
```

A comparison against a table of expected values: `collect` gathers the
`result` outputs of `port-scan`, a second `csv` in `table` mode gives the
expected values, and `expect` compares them only once. The nodes beyond collect
can also receive data from outside the loop; the complete rules of loops are in
[Iterations](../plugin-dev/02-contract.md#iterazioni-items-itemsport-e-collects).

## Limits

- It collects only the passes of the loop of which it is the boundary: two
  nested loops require two collect nodes.
- If the iteration starts no pass (empty list), in the subprocess runtime
  collect turns out skipped instead of running with an empty list: if an
  outcome is needed even at zero elements, a branch reaching it from outside the
  loop must be provided.

## See also

[split](split.md) and [csv](csv.md) to open the loop,
[list-ops](list-ops.md) to work on the collected list,
[markdown-report](markdown-report.md) to turn it into a report.
