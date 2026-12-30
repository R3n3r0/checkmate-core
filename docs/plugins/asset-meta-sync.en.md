# asset-meta-sync

Category `inventory`, node built into the host: ID `asset-meta-sync@builtin`
(`services/assetmetasync`). It is not an installable plugin nor a binary: it
appears in the plugin list like [sla-breaches](sla-breaches.md) and
[findings-report](findings-report.md) and runs in the host process, because it
**writes** to the host metadata table (the **Asset** page), which an isolated
plugin does not see and must not be able to touch.

## What it does

It writes host owner, tags and criticality from the rows of upstream nodes: a
CSV exported from the CMDB, a CMDB or an inventory read with [http](http.md),
and later `cmdb-import`. This way [finding-events](finding-events.md),
[sla-breaches](sla-breaches.md) and [risk-score](risk-score.md) carry real
owner and criticality without anyone copying them into the console by hand.

For each row the node finds the host (with the same normalization as findings:
`http://10.0.0.5:8080/` and `10.0.0.5` are the same host), reads the metadata
the host already has and computes the new values:

- it touches **only the fields listed in `fields`**; notes stay with the
  console;
- an empty or missing field in the row **does not clear** the saved value,
  unless `clear_empty` is set;
- every value goes through the same validation as the Asset page (owner at
  most 200 characters, at most 20 tags of 50 characters, criticality
  `low`/`medium`/`high`/`critical`): an invalid row is **discarded and
  reported**, not written half way;
- a repeated host is applied with its first row; the later ones are discarded
  with the reason (two rows that disagree are a source problem, not to be
  resolved at random).

Then it saves all the changes in **one transaction** (all or nothing) and
records in the **audit log** an event per changed host, with the workflow and
run that made it. With `dry_run` it computes and shows the changes without
saving anything: this is how you try out a new source.

The node emits no findings.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `fields` | list | — | **Required.** The fields to write: `owner`, `tags`, `criticality` |
| `host_field` | text | `host`, then `asset`, then `ip` | The row field with the host (IP, name, CIDR network or URL); use a dot for a nested field, e.g. `ci.ip` |
| `owner_field` | text | `owner` | The field with the owner |
| `tags_field` | text | `tags` | The field with the tags: a list or text separated by commas, semicolons or spaces |
| `criticality_field` | text | `criticality` | The field with the criticality (text or number) |
| `criticality_map` | object | — | Source value → criticality, e.g. `{"1": "critical", "2": "high"}`, at most 50 entries, case-insensitive. Values that are already valid pass through as they are |
| `tags_mode` | `merge` \| `replace` | `merge` | `merge` adds the row's tags to the host's; `replace` replaces them |
| `clear_empty` | boolean | false | A field present but empty in the row clears the saved value |
| `create_missing` | boolean | true | Creates metadata for hosts that do not have it yet. With false it only updates existing ones; a host discovered by a run and not yet confirmed counts as new |
| `confirm` | boolean | false | The source is an inventory (a CMDB): created hosts are confirmed, and discovered ones become confirmed. Asset triggers only scan confirmed hosts. Without it, new hosts enter unconfirmed and the state of the others does not change. An excluded host stays excluded |
| `dry_run` | boolean | false | Computes and shows the changes without writing |
| `max_rows` | integer | 1000 | 1–5000. Beyond that, the node fails without writing |
| `max_changes` | integer | 200 | 1–5000. Hosts to create or update: beyond that, the node fails without writing. With `dry_run` it becomes a warning |

Field names allow letters, digits, `_`, `.` and `-` (at most 100 characters).
Unknown fields and out-of-range values are rejected, and the config is checked
when the workflow is saved.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `rows` | any | **Required.** A list of objects, the list of lists from [collect](collect.md) or a single object |
| output `result` | `assetsync` | `rows`, `hosts`, `created`, `updated`, `unchanged`, `rejected`, `dry_run`, `confirm`, `fields`, `max_changes`, `warning` (with dry_run beyond max_changes) |
| output `changes` | any | One entry per changed host (or one that would be) and per discarded row, in row order: `row`, `host`, `action` (`created`, `updated`, `would_create`, `would_update`, `rejected`), `owner`, `tags`, `criticality`, `previous` (the earlier values), `reason` |

In the console the node shows as a table: host, action, new values and the
reason for a discard (the first 500 entries).

### Before and after

With `{"fields": ["owner", "criticality"], "owner_field": "team",
"criticality_field": "livello", "criticality_map": {"1": "critical", "2": "high"}}`
and the rows:

```json
[{"host": "10.0.0.5", "team": "rete", "livello": "1"},
 {"host": "https://shop.example.com/", "team": "e-commerce", "livello": "2"},
 {"host": "10.0.0.5", "team": "altro"},
 {"host": "non è un host", "team": "x"}]
```

the node writes owner `rete` and criticality `critical` on `10.0.0.5`, owner
`e-commerce` and criticality `high` on `shop.example.com`, and discards the
third row ("host already in row 1") and the fourth ("not a host").

## Findings

None: the node writes metadata, it does not emit the `findings` output.

## Examples

Owners and criticality from a CSV, run as a dry run first:

```
csv ──rows──▶ collect ──▶ asset-meta-sync {"fields": ["owner", "criticality"], "owner_field": "team", "dry_run": true}
```

With `dry_run` removed, the same workflow with a cron trigger keeps the Asset
page in sync.

Environment tags from an inventory API, with the token in an environment
variable bound to the API host:

```
http {"url": "https://cmdb.example.com/api/v2/servers", "method": "GET", "bearer_token_env": "CMDB_TOKEN"}
  ──out──▶ extract {"path": "servers"} ──out──▶ asset-meta-sync {"fields": ["tags"], "host_field": "ip", "tags_field": "labels", "tags_mode": "replace"}
```

Updates only, with nested fields and clearing of owners removed from the
source:

```json
{"fields": ["owner"], "host_field": "ci.fqdn", "owner_field": "ci.support_group",
 "create_missing": false, "clear_empty": true}
```

The rest of the chain uses the metadata just written: `asset-meta-sync` in one
workflow, and `nmap-scan → cve-lookup → risk-score` in another, with
risk-score taking the criticality from the Asset page.

## Limits

- It only writes owner, tags and criticality: notes and deleting a host from
  the Asset page stay with the console.
- A host repeated in the source is applied only once, with its first row.
- Without `dry_run` it writes only inside a workflow run: from
  `POST /api/plugins/execute` it fails.
- It runs one sync at a time; two workflows that write the same hosts take
  turns and the last one wins.
- A change from the console between the read and the write makes the node fail
  without writing anything: just re-run it.

## Security

- It is a sink that modifies shared data: `fields` is required, the
  `max_rows` and `max_changes` caps stop a wrong source before it rewrites the
  whole table, and the transaction avoids half-done syncs.
- Every change ends up in the audit log (`Method` `SYNC`, `Role` `workflow`,
  actor `workflow N, run M`, host as `TargetID`); without the audit log the
  node does not write.
- Whoever can edit a workflow can change host owner and criticality: it is the
  same role (operator) that can do it from the Asset page.
- Source values are untrusted data: they go through the console validation,
  and messages report at most 80 characters of a discarded host.

## Related plugins

[http](http.md) with secrets from environment variables and [csv](csv.md) as
sources, [extract](extract.md) and [map-fields](map-fields.md) to shape the
rows, [collect](collect.md) to gather them; downstream, in later runs,
[risk-score](risk-score.md), [finding-events](finding-events.md),
[sla-breaches](sla-breaches.md) and [findings-report](findings-report.md) use
the metadata written.
