# remediation-advisor

Category `transform`, binary `remediation-advisor` (`plugins/remediation`),
subprocess runtime. It makes no network connections: it works on the findings
arriving from the upstream nodes. A base rootfs is enough.

## What it does

For each finding it selects an entry from an embedded knowledge base
(`plugins/remediation/kb.json`) with the remediation steps in Italian, the
estimated effort and the references (vendor documentation, CIS, Mozilla
guidelines for TLS, OpenSSH and web, CISA KEV...). Then it groups the findings
into **actions** (one per asset and entry: two CVEs to fix on the same host
are a single action) and orders the plan.

**Choosing the entry.** Among the entries of the same kind, the most specific
one wins:

1. an entry with a `key` (a glob on the finding's Key), and among these the
   one with the most precise pattern;
2. an entry with `evidence_kev: true`, which applies only to findings with
   `evidence.kev` true (actively exploited CVEs have their own steps);
3. the generic entry for the kind.

On a tie, the first in order wins (user entries first, then the bundled ones).
Every kind in the catalog in
[03-findings.md](../plugin-dev/03-findings.md#catalogo-dei-kind) has a generic
entry; a test verifies it. Findings of a kind without an entry end up in
`without_kb` and in the report, with the finding's title and detail.

**Plan order.** An action's impact is the highest severity among its findings.
Actions fall into four groups:

| Group | Effort | Impact |
|---|---|---|
| `quick-win` | low | medium or higher |
| `major` | medium or high | high or critical |
| `planned` | medium or high | up to medium |
| `fill-in` | low | low or info |

In order: quick wins, major actions, to be planned, minor ones. Within a
group: decreasing impact, then the KEV entries, then increasing effort, then
the actions with more findings, then id and asset. The assets in `by_asset`
are in order of maximum impact.

Derived kinds (`risk`, `correlation`, `compliance`) are ignored: the remedy is
that of their members, which come from the scanners.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `min_severity` | text | `low` | Findings below this severity do not enter the plan (counted in `below_min_severity`) |
| `kb` | JSON list (or text containing one) | — | Additional entries, at most 100. An `id` matching a bundled entry replaces it |

An entry:

```json
{"id": "hsts-interno", "kind": "http-header", "key": ["strict-transport-security"],
 "title": "Attivare HSTS sul proxy aziendale", "effort": "low",
 "steps": ["Aggiungere l'header nel template del proxy (ticket NET-123)."],
 "references": ["https://wiki.example.com/proxy"]}
```

`id` lowercase with hyphens; `kind`, `title` and 1 to 20 `steps` required;
`effort` one of `low`, `medium`, `high`; `references` http(s) URLs only;
`evidence_kev` optional.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `findings` | `findings` | Findings to process (required). The `prioritized` output of `risk-score` also works |
| input `findings_b`, `findings_c` | `findings` | Other branches |
| output `plan` | `plan` | `by_asset` (per host: `asset`, `max_impact`, `actions`), `by_priority` (all actions in order, with `asset`), `groups` (counts per group), `without_kb`, `below_min_severity` |
| output `report` | `report` | The plan as markdown text, in Italian |

An action has `id`, `title`, `effort`, `impact`, `group`, `steps`,
`references`, `findings` (up to 100, with `fingerprint`, `asset`, `kind`,
`key`, `severity`, `title`) and `finding_count`. The UI is a table with
`group`, `impact`, `effort`, `asset`, `title`, `findings`.

## Findings

None. A plan is not an observation about an asset but a view over the findings
of other nodes: if it emitted any, a change to the knowledge base or to the
order would produce "new" and "resolved" events that correspond to nothing on
the asset, and re-emitting the upstream findings would take them away from the
scanners (see
[03-findings.md](../plugin-dev/03-findings.md#plugin-che-arricchiscono-o-analizzano-i-finding)).
The plan is recomputed on every run, and it is in the run history.

## Workflow examples

From the port scan to the plan, delivered via notify:

```
nmap-scan ──findings──────────────▶ risk-score.findings     (expected_inputs: 2)
    └──result──▶ cve-lookup ──findings──▶ risk-score.findings_b
risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
```

Only the accepted exceptions removed from the plan:

```
http-headers ──findings──▶ finding-filter ──kept──▶ remediation-advisor ──report──▶ notify
```

## Limitations

- The effort is a generic estimate per type of intervention, not per
  environment.
- The steps are generic per product (nginx, Apache, Postfix, vsftpd,
  OpenSSH): for other platforms they must be adapted, or replaced with entries
  in `kb`.

## See also

[risk-score](risk-score.md) for the priority order on input,
[finding-filter](finding-filter.md) to remove accepted risks,
[llm-triage](llm-triage.md) for a summary to pair with the plan.
