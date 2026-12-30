# findings-report

Category `transform`, a node built into the host: ID `findings-report@builtin`
(`services/findingsreport`). It is neither an installable plugin nor a binary:
it appears in the plugin list like [agent](agent.md) and
[sla-breaches](sla-breaches.md), and runs inside the host process, because it
reads the current state of the findings in the database, which an isolated
plugin cannot see.

## What it does

It composes the findings report **as they are now**, with the config's filters,
and emits it in three forms:

- `report`: a Markdown summary to send with [notify](notify.md) (email, Slack,
  Teams): totals by severity with a comparison to N days ago, new and resolved
  for the period, findings overdue on the SLA, the most exposed hosts, the 10
  most severe findings;
- `html`: the full report, the same as **Findings → Export report → HTML**
  (`GET /api/reports/findings.html`);
- `attachment`: the report as a file (PDF by default, or HTML or CSV) in
  base64, to connect to notify's `attachment` input for the email channel.

With a cron trigger the workflow `findings-report → notify(email)` sends the
weekly report in PDF. In the console the **Scheduled reports** dialog of the
Findings page creates the workflow and the trigger with the current filters.

The node is a **view**: it does not emit the `findings` output, so it does not
open, resolve or become the owner of any finding (see
[Findings](../plugin-dev/03-findings.md#i-quattro-modelli)).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `title` | string | `Report dei finding` | Report and message title (at most 200 characters) |
| `workflow_ids` | list of integers | — | Only the findings of these workflows (at most 100). Empty = all |
| `hosts` | list of strings | — | Only these hosts, as in the Finding page; `-` for findings with no host (at most 100) |
| `kind` | string | — | Only that kind, e.g. `cve` |
| `min_severity` | string | — | Minimum severity: `info`, `low`, `medium`, `high`, `critical` |
| `tag` | string | — | Only hosts with this tag (Asset page) |
| `owner` | string | — | Exact host owner; `-` for hosts without one |
| `criticality` | string | — | Minimum host criticality: `low` … `critical`; `-` for hosts without one |
| `overdue` | boolean | `false` | Only findings open past the SLA deadline |
| `triage` | string | `active` | `active` excludes findings suppressed by [triage](../plugin-dev/03-findings.md#il-triage) (accepted risks not yet expired and false positives), like the console's default view; `all` keeps them; `suppressed` only those; or a state (`none`, `acknowledged`, `accepted_risk`, `false_positive`, `fixed_pending_verification`). Applies to totals, comparison and attachment |
| `include_resolved_days` | integer | 0 | 0–365. Adds the findings resolved in the last N days. Not with `overdue` |
| `compare_days` | integer | 7 | 1–365. The comparison period and the new/resolved window |
| `max_findings` | integer | 500 | 1–5000. Findings listed in the HTML and PDF, most severe first |
| `attachment` | string | `pdf` | `pdf`, `html`, `csv` or `none` |
| `max_attachment_bytes` | integer | 5242880 | 1024–10485760 (10 MiB). Cap on the attachment and the HTML, before base64 |

The filters are those of `GET /api/findings` (the console's list, export and
report), with multiple workflows and multiple hosts at once. Out-of-range
values are rejected, not clamped; unknown fields too. The config is checked when
the workflow is saved.

## Inputs and outputs

The node has no inputs: it is a source, to be started by a trigger.

| Port | Type | Content |
|---|---|---|
| `report` | `report` | The Markdown summary |
| `alert` | `alert` | The same summary as an alert: `title` (`<title>: N open findings`), `severity` (the highest among the open ones, `info` if there are none), `summary`. For notify's `alert` input: provides the email subject and the Slack emoji |
| `html` | `html` | The full HTML report. **Absent** beyond `max_attachment_bytes` |
| `attachment` | `attachment` | `filename` (`findings-report-YYYY-MM-DD.pdf`), `content_type`, `base64`, `size`. **Absent** with `attachment: none` or beyond `max_attachment_bytes` |
| `result` | `reportsummary` | `open`, `open_by_severity`, `open_before`, `open_delta`, `compare_days`, `new`, `new_previous`, `resolved`, `overdue`, `report_total`, `report_shown`, `report_truncated`, `hosts`, `attachment_format`, `attachment_bytes`, `warning` |

The node's rendering in the console is the Markdown summary.

### The summary

```
**Report settimanale**
Generato il 2026-11-30 08:00 UTC
Filtri: Stato: aperti · Gravità minima: Media

**42 finding aperti** (+5 rispetto a 7 giorni fa, quando erano 37)
- Critica: 3 (7 giorni fa: 2, +1)
- Alta: 11 (7 giorni fa: 9, +2)
...

- Nuovi negli ultimi 7 giorni: 8 (nei 7 giorni prima: 3)
- Risolti negli ultimi 7 giorni: 4
- In ritardo sullo SLA: 6

**Host più esposti**
1. `10.0.0.5`: 12 finding, massima Critica, criticità Alta
...

**I 10 finding più gravi**
1. [CRITICAL] OpenSSH vulnerabile a CVE-2024-6387, `10.0.0.5:22/tcp` (`cve`) (in ritardo)
...
```

Only bold and lists, no tables or headings: it reads the same way in an email
body, in Teams and in Slack (where the double asterisks stay visible). Titles,
assets and hosts come from whoever was scanned: the titles pass through
Markdown escaping, assets, hosts and kinds sit in a code span without
backticks, and `@` and `#` are neutralized.

- **Open and comparison**: the open findings now and N days ago, by severity,
  with the same filters (except `overdue`). The past is reconstructed from
  `first_seen` and `resolved_at` as in `GET /api/findings/trend` (below,
  *Limits*).
- **New and resolved**: the `new` and `resolved` events of the last N days, and
  the new ones of the previous N days, over the findings that match the filters.
- **Overdue on the SLA**: the open findings past the SLA policy deadline
  (Settings → SLA deadlines).
- **Most exposed hosts** and **most severe findings**: the first rows of the
  report (5 hosts and 10 findings), in the same order.

### Sizes

The PDF and the HTML list at most `max_findings` findings; beyond that, the
report says itself that it is truncated (the totals count everything). The CSV
is instead the full list, like the console's export (up to 50000 rows). If the
file exceeds `max_attachment_bytes`, the `attachment` port (or `html`) is not
emitted and `result.warning` says so: the summary goes out anyway.

The node's output is saved in the run history like any other: a 5 MiB report
weighs about 7 MiB in the database per run. For a weekly report it is best to
stay on the defaults; for a daily report, a lower `max_findings` or
`attachment: none`.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node. Each workflow must be started by a cron trigger.

### Weekly report in PDF by email

```json
{"title": "Report settimanale", "min_severity": "medium", "compare_days": 7, "attachment": "pdf"}
```

Trigger `0 8 * * 1` (Monday at 8, server time). Two connections to the same
[notify](notify.md) with `channel: email`: `alert → alert` for the body and
subject, `attachment → attachment` for the PDF.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

### Daily Slack summary of critical hosts

```json
{"min_severity": "high", "criticality": "critical", "compare_days": 1, "attachment": "none"}
```

Trigger `0 8 * * *`. Only `alert → alert` to notify with `channel: slack`:
Slack and Teams receive the text, notify ignores any attachment.

```
findings-report ──alert──▶ notify (channel: slack)
```

### Monthly report for a team with the resolved ones

```json
{"title": "Team web, ultimo mese", "owner": "team-web", "include_resolved_days": 30, "compare_days": 30, "attachment": "csv"}
```

Trigger `0 8 1 * *`. The findings of the hosts owned by `team-web`, including
the ones resolved in the last 30 days, and the full CSV as an attachment.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

## Limits

- **The past is reconstructed.** The history does not save the state of the
  findings day by day: "open N days ago" means `first_seen` before then and not
  yet resolved then. A finding resolved and then reopened loses the resolution
  date (`resolved_at` becomes empty again), so it shows as open even in the
  period when it was resolved; and it counts with the current severity even in
  the days when it had another.
- The `sla-breach` findings (from the [sla-breaches](sla-breaches.md) node) are
  findings like any other and count in the totals: to exclude them, a report by
  `kind` or by `workflow_ids` without the breaches workflow.
- There are no triage exclusions in the history: an accepted risk via
  [finding-filter](finding-filter.md) changes only the view of the nodes
  downstream of that workflow, and here it still counts. To exclude it the
  filters remain (`workflow_ids`, `hosts`, `kind`, `owner`).
- The node reads the state at the time of the run: a finding that is fixed but
  not yet rescanned stays open until the scanner resolves it.

## Security

- It only reads: it does not change findings, policy or workflows.
- It sees the findings of all workflows (or of the indicated ones): whoever can
  create a workflow with this node can, through notify, get out titles and
  assets of the findings of the whole console. This is the same access that
  role already has from the Finding page (export and report); creating the
  workflow requires the operator or admin role.
- The HTML is that of the console's report: the plugins' text passes through
  `html/template`, the page has no scripts or external resources.
- Database errors stay in the host log: the run only learns that the read
  failed.

## Related plugins

- [notify](notify.md): delivers the summary (email, Slack, Teams, webhook)
  and, for email, the attachment.
- [sla-breaches](sla-breaches.md): one finding per breach, for tickets; here
  there are only the counts.
- [markdown-report](markdown-report.md): a report of the findings of a run,
  rather than of the history.
