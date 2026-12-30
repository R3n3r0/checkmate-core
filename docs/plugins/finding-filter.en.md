# finding-filter

Category `transform`, binary `finding-filter` (`plugins/findingfilter`),
subprocess runtime. It makes no network connections. A base rootfs is enough.

## What it does

It applies **suppression** and **accepted-risk** rules to the findings arriving
from upstream nodes, and passes the filtered list to downstream nodes
(`notify`, `risk-score`, `remediation-advisor`...):

| Action | Effect on the finding |
|---|---|
| `suppress` | Removed from the list, reported in `suppressed` with reason, owner and expiry |
| `set_severity` | Severity changed; the original one in `evidence.original_severity` |
| `tag` | Tags added in `evidence.tags` |

The rules are applied in order. For each finding, the first valid `suppress`
that matches removes it; otherwise the first valid `set_severity` changes its
severity, and all valid `tag` rules add their tags. The rules applied to a kept
finding are in `evidence.filter_rules` (index, action, reason, owner, expiry).
The incoming findings are not modified: the work is done on copies.

**Expiry.** `expires` (`YYYY-MM-DD`, UTC) is required for `suppress` (an
accepted risk must be reviewed) and optional for the other actions. A rule
holds up to and including the expiry day. From the next day it **no longer
applies** and ends up in `expired_rules`, with how many findings it would have
touched in this run: the finding returns to the list and a node connected to
`expired_rules` (a `notify`) alerts whoever must renew or close the exception.

**Rule or triage.** The filter is a workflow rule, written before seeing the
findings, that changes the list for downstream nodes (notifications, tickets).
To decide on a specific finding, after looking at it, there is the console
triage (accepted risk with expiry, false positive), which changes the
dashboard, SLA deadlines and `sla-breaches` but not the run's list: see "Triage"
in [03-findings.md](../plugin-dev/03-findings.md#il-triage).

## Why the list goes out on `kept` and not on `findings`

The host reads the findings only from the port named `findings`, and whoever
emits it becomes the owner of the fingerprints it contains (see
[03-findings.md](../plugin-dev/03-findings.md#plugin-che-arricchiscono-o-analizzano-i-finding)).
If the filter emitted the filtered list there:

- **suppression**: the suppressed findings would appear "not seen" by the
  filter; those the filter owned would be **resolved as if they were fixed**;
- **raised severity**: the finding would pass to the filter (at equal
  fingerprint the higher severity wins), which from then on would decide its
  resolution. In a run where the scanner does not look (host down) but the
  filter emits `findings`, the finding would resolve;
- **lowered severity**: it would never reach the history, because the higher
  severity wins, the scanner's.

With `kept` the history stays the scanners': suppression is a view for
downstream nodes, not a change to the history. A suppressed finding stays open
(and visible) on the findings page, with the scanner's severity; it is the
branch downstream of the filter (notifications, scores, plans) that does not
see it. The `TestSemanticaHost` test verifies this with the host's real store,
together with the counter-check: a filter that emitted `findings` would take
over the CVE and resolve it on the first run in which the scanner does not look.

The `kept` port is of type `findings`, so it connects to the inputs of the
analysis plugins. A downstream node that re-emitted those findings on its own
`findings` output would become their owner, with the consequences above:
`risk-score`, `finding-correlate` and `compliance-map` emit only their own
kinds, `remediation-advisor` and `llm-triage` emit no findings.

## Configuration

| Field | Type | Description |
|---|---|---|
| `rules` | JSON list (or text containing it) | The rules, at most 500 (together with those from the `rules` port). Required if the `rules` port is not connected |

A rule:

```json
{
  "match": {"asset": "*.lab.example.com", "kind": "http-header", "min_severity": "low"},
  "action": "suppress",
  "reason": "ambiente di laboratorio, non raggiungibile da Internet",
  "expires": "2026-12-31",
  "owner": "team-web"
}
```

| Field | Meaning |
|---|---|
| `match.kind`, `match.key`, `match.asset` | A glob or a list of globs (`*`, `?`), case-insensitive. `asset` is also compared against the host of the URL |
| `match.severity` | A severity or a list |
| `match.min_severity`, `match.max_severity` | Severity range |
| `action` | `suppress`, `set_severity`, `tag` |
| `severity` | For `set_severity`: the new severity |
| `tags` | For `tag`: from 1 to 10 tags |
| `reason` | Required, at most 500 characters |
| `expires` | `YYYY-MM-DD`; required for `suppress` |
| `owner` | Who decided the exception, at most 200 characters |

`match` must have at least one criterion: a rule with no criteria would match
every finding. Unknown fields, unknown actions, dates in another format, and
`suppress` without an expiry or without a reason are rejected with an error
that names the rule.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `findings` | `findings` | Findings to filter (required) |
| input `findings_b`, `findings_c` | `findings` | Other branches |
| input `rules` | `rules` | Rules produced by another node, for example `vex_rules` from [csaf-advisory](csaf-advisory.md) (the vendor's VEX statements). Same shape and same validation as the config ones (reason required, expiry for `suppress`); they are applied after them |
| output `kept` | `findings` | The filtered list |
| output `suppressed` | `suppressed` | The suppressed findings (with `fingerprint`) and `suppressed_rule`, `suppressed_reason`, `suppressed_owner`, `suppressed_expires` |
| output `expired_rules` | `rules` | The expired rules: `rule` (index), `action`, `reason`, `owner`, `expires`, `match`, `would_match`. **Absent** if no rule has expired |
| `summary` | — | `in`, `kept`, `suppressed`, `expired_rules`, `discarded` |

The UI is a table of the suppressed findings and the expired rules.

## Finding

None on the `findings` port, for the reasons above.

## Workflow examples

Notifications only for what is not an accepted risk, and an alert on expired
exceptions:

```
nmap-scan ──findings──▶ finding-filter ──kept──▶ risk-score ──assets──▶ template ──▶ notify
                             └──expired_rules──▶ notify (security team channel)
```

Accepted risk with reduced severity for the remediation plan:

```json
{"rules": [{"match": {"kind": "tls-protocol", "key": "tls1.1", "asset": "legacy-pos.example.com"},
            "action": "set_severity", "severity": "low",
            "reason": "terminale POS non aggiornabile, sostituzione a marzo", "expires": "2027-03-31", "owner": "it-negozi"}]}
```

Accepted risk: no ticket for the old TLS of a server being decommissioned,
until the expiry.

```
tls-check ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

```json
{"rules": [{"match": {"kind": "tls-protocol", "asset": "legacy.example.com"}, "action": "suppress",
            "reason": "Server in dismissione, sostituito entro giugno 2027 (change CHG-1234)",
            "expires": "2027-06-30", "owner": "team-infra"}]}
```

Tags on serious production CVEs, before the GitHub issues:
`{"match": {"kind": "cve", "asset": "*.prod.example.com", "min_severity": "high"}, "action": "tag", "tags": ["prod", "priorita-alta"], "reason": "Asset di produzione esposti ai clienti"}`.

In the form `rules` is a text field: the list is written as JSON. The examples
in the plugin detail already contain it in this shape.

## Limits

- Suppression does not touch the host's finding history: the findings page keeps
  showing them. A "silenced" history would need a host feature.
- Today's date is the host's, in UTC.

## See also

[risk-score](risk-score.md), [markdown-report](markdown-report.md),
[jira-ticket](jira-ticket.md), [github-issue](github-issue.md) and
[siem-forward](siem-forward.md), the nodes to place after `kept`;
[filter](filter.md) and [list-ops](list-ops.md) for data that is not findings.
