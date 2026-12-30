# sla-breaches

Category `diff`, a node built into the host: ID `sla-breaches@builtin`
(`services/slabreach`). It is not an installable plugin or a binary: it appears
in the plugin list like the [agent](agent.md) node and runs in the host's
process, because it reads the finding history in the database, which an isolated
plugin cannot see.

## What it does

It emits as `sla-breach` findings the findings **open past the deadline** of the
SLA policy. The policy gives, for each severity, how many days there are to
fix a finding from the first time it was seen (`first_seen`):

| Severity | Default |
|---|---|
| critical | 7 days |
| high | 30 days |
| medium | 90 days |
| low | 180 days |
| info | no deadline |

The policy is changed in **Settings → SLA Deadlines** (administrators
only; `GET`/`PUT`/`DELETE /api/settings/sla`). It applies to the whole
console: the same deadlines give the `due_at` and `overdue` fields of the findings,
the "Overdue" filter of the Findings page (`GET /api/findings?overdue=true`),
and the Dashboard counter (`overdue_total`). A change takes effect immediately,
even for findings already open: the deadlines are not stored, they are computed.

Findings that a person has marked in the console as **accepted
risk** (not expired) or **false positive** are never overdue and the
node does not emit them (see "Triage" in
[03-findings](../plugin-dev/03-findings.md#il-triage)).

With a cron trigger and [notify](notify.md) downstream, the workflow alerts every
day (or every week) about the overdue fixes.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `min_severity` | string | — | Only the breaches from this severity up |
| `workflow_id` | integer | 0 | Only the findings of that workflow. 0 = all |
| `kind` | string | — | Only that kind, e.g. `cve`. Not `sla-breach` |
| `host` | string | — | Only that host, as in the Findings page |
| `max_findings` | integer | 500 | 1–5000. Beyond that, the node does not emit `findings` (below) |

Values beyond the maximum are rejected, not reduced; unknown fields
likewise. The config is verified when the workflow is saved.

## Inputs and outputs

The node has no inputs: it is a source, to be started with a trigger.

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | One `sla-breach` finding per overdue finding, from the most severe. Empty list if there is no breach. **Absent** if the breaches are more than `max_findings` |
| `result` | `slasummary` | `overdue`, `by_severity`, `policy`, `oldest_due_at`, `truncated`, `max_findings`, `warning` |

The node's table has one line per breach: `asset`, `severity`, `title`,
`kind`, `workflow_id`, `finding_id`, `fingerprint`, `first_seen`, `due_at`, `owner`,
`days_overdue`.

## Findings

- `kind`: `sla-breach`
- `asset`: that of the source finding
- `key`: the **fingerprint** (`fingerprint`) of the source finding
- `severity`: that of the source finding
- `title`: `SLA superato: <title of the source finding>`
- `detail`: source kind and key, the first-seen date, the days
  granted, and the deadline
- `port`, `protocol`: those of the source finding
- `evidence`: `fingerprint`, `finding_id`, `workflow_id`, `kind`, `key`,
  `first_seen`, `due_at`, `sla_days`, `members` (the source fingerprint, like the
  derived kinds of [finding-correlate](finding-correlate.md))
- `references`: the first five of the source finding
- `owner`, `tags`, `criticality`: the metadata of the source finding's host
  (Asset page), empty but present if the host has none. They are not part of the
  finding (ingest ignores them, the fingerprint does not change): they serve the downstream nodes
  to route, for example [list-ops](list-ops.md) with `where owner equals
  team-web` before the team's notify. The table too has the `owner` column

The days overdue are **not** in the finding, only in the table: otherwise
the breach would show as "changed" at every run.

The breach is a derived kind with its own identity, saved in the workflow that
contains the node. It is born at the first run that sees it, stays open as long as the
source finding is open and overdue, and resolves at the first successful run in
which it no longer is: fixed (the scanner resolved it), or the policy
grants it more time. The source finding stays the property of the scanner that produced it.

The `sla-breach` findings do not themselves have a deadline: they do not appear among
the breaches, do not count in the Dashboard counter, and the node does not re-read them.

With more than `max_findings` breaches the node does not emit `findings`: a
partial list would resolve the breaches left out. It says so in
`result.warning`; the breaches already open stay open.

## Examples

The same examples as the manifest: in the console, the plugin's detail
view lets you apply its config to the node. Every workflow must be started by a
cron trigger.

### Daily alert of the overdue fixes

```json
{"min_severity": "high"}
```

With a `0 8 * * *` trigger the node reads the high and critical findings open
past the deadline; [notify](notify.md) sends the breach summary, with
`only_if_any` so it writes nothing when there are none.

```
sla-breaches ──findings──▶ notify
```

### Ticket for a workflow's overdue CVEs

```json
{"workflow_id": 3, "kind": "cve", "max_findings": 200}
```

Only the `cve` findings of workflow 3. [jira-ticket](jira-ticket.md) opens an
issue for each overdue CVE, without duplicates: the fingerprint of the
`sla-breach` finding is the same at every run.

```
sla-breaches ──findings──▶ jira-ticket
```

### Weekly report of the breaches

```json
{"max_findings": 1000}
```

All the breaches; [finding-filter](finding-filter.md) removes the accepted
risks, [markdown-report](markdown-report.md) summarizes them by severity and
asset, [notify](notify.md) delivers them.

```
sla-breaches ──findings──▶ finding-filter ──kept──▶ markdown-report ──report──▶ notify
```

## Limits

- The deadline starts from `first_seen`: a finding resolved and then reopened
  keeps the first-seen date, so it can go overdue again right away.
- The policy is a single one for the whole console, by severity: it does not
  distinguish more or less critical assets (for that there is
  [risk-score](risk-score.md)).
- The derived kinds of other nodes (`risk`, `correlation`, `compliance`) too
  have a deadline: to exclude them use `kind` or
  [finding-filter](finding-filter.md).
- The node reads the state at the time of the run: a finding fixed but not
  yet re-scanned stays overdue until the scanner resolves it.

## Security

- It only reads: it does not modify findings, policy, or workflow.
- It sees the findings of all workflows (or of the one given): whoever can create a
  workflow with this node can make the titles and assets of the overdue findings of
  the whole console come out through notify. It is the same access that role
  already has from the Findings page.
- The policy is changed only by the administrator (`middleware.SettingsAdmin`),
  and every change ends up in the log and in the audit.
- The database errors stay in the host's log: the run only receives that
  the read failed.

## Related plugins

- [notify](notify.md), [jira-ticket](jira-ticket.md),
  [github-issue](github-issue.md), [siem-forward](siem-forward.md):
  they deliver the breaches.
- [finding-filter](finding-filter.md): risks accepted by rule, to be
  removed before delivery; those accepted case by case in the
  console (triage) the node already excludes on its own.
- [markdown-report](markdown-report.md): a report of the breaches.
- [risk-score](risk-score.md): per-asset priority, complementary to the
  per-severity deadlines.
