# markdown-report

Turns a list of findings into a text report, in Markdown or plain text, to send
to `notify`, to an email, to an LLM or to read in the console. Opens no
connections and has no secrets.

The node does **not** emit a `findings` output: it would only repeat it, and the
host would consider this node the owner of those findings.

## Input

Port `findings` (type `findings`), required: as in
[jira-ticket](jira-ticket.md#ingresso).

## The report

1. **Title** and a summary line: how many findings, over how many assets, with
   what threshold.
2. **Summary**: a table with the number of findings per severity, from the
   threshold up, and the total.
3. **Most serious**: the first `top_n` findings, with severity, asset, port,
   title and kind.
4. **Per asset**: one paragraph per asset, from the most serious (maximum
   severity, then number of findings, then name), with the list of its findings
   and, with `include_detail`, the detail truncated to 300 characters.

With `format: text` the tables are space-aligned and the titles underlined.

```markdown
# Report dei finding

4 finding su 2 asset (gravità minima: info).

## Riepilogo

| Gravità | Finding |
|---|---:|
| CRITICAL | 1 |
| HIGH | 1 |
...
```

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `format` | `markdown` \| `text` | `markdown` | |
| `title` | string | `Report dei finding` | ≤ 200 characters |
| `min_severity` | severity | `info` | |
| `top_n` | integer | 10 | At most 100; `-1` removes the section |
| `group_by_asset` | boolean | true | |
| `max_assets` | integer | 50 | At most 500. Beyond that, a line says how many are missing |
| `max_per_asset` | integer | 20 | At most 200 |
| `include_detail` | boolean | false | |

## Outputs

| Port | Content |
|---|---|
| `report` | The text (type `report`, like `port-report` and `template`) |
| `summary` | `total`, `by_severity`, `assets`, `below_threshold`, `discarded`, `duplicates`, `overflow`, `format` |

The UI shows the report as text. The report is deterministic: for the same
findings, the same text.

## Untrusted fields

Assets, titles, keys and details come from what was scanned (banners, headers,
names in certificates). In Markdown every field goes through an escape of the
CommonMark/GFM special characters, so a title like
`![x](http://attaccante/p.png)` or `<img src=x onerror=…>` stays text: no images
loaded by the reader, no links, HTML, extra table headers or columns. Line
breaks become spaces. In plain text only the control characters are removed.

`@` and `#` are not neutralized: if the report ends up in a system that
interprets mentions (a GitHub issue), better to use `github-issue`, which does
it.

## Workflow examples

```
port-scan ──findings──▶ markdown-report ──report──▶ notify (channel: email)
```

Weekly report of an inventory: [collect](collect.md) closes the loop and the
report is a single one.

```
csv ──out──▶ nmap-scan ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
  {"title": "Report settimanale delle vulnerabilità", "min_severity": "low"}
```

Only the serious problems, in plain text for a chat that does not show Markdown:
`{"format": "text", "min_severity": "high", "top_n": 5, "group_by_asset": false}`.

Full report for the audit, archived with [http](http.md):

```
subdomain-enum ──subdomain──▶ tls-check ──findings──▶ collect ──out──▶ markdown-report ──report──▶ http
  {"title": "Esposizione TLS dei sottodomini", "include_detail": true, "max_assets": 200, "max_per_asset": 50}
```

## Limits

- The report describes the findings of this run: it does not compare with the
  previous run (new, resolved). The history is on the findings page.
- The sections are fixed; for a short, tailored message there is
  [template](template.md), which however does not escape the fields.
- A very large report can exceed the limit of the destination channel (Slack,
  email): it is better to set `min_severity`, `top_n` and `max_assets` lower.

## See also

[collect](collect.md) for a single report after a loop,
[finding-filter](finding-filter.md) to remove the accepted risks,
[risk-score](risk-score.md) and [remediation-advisor](remediation-advisor.md)
for priority and plan, [llm-triage](llm-triage.md) for a summary written by a
model.
