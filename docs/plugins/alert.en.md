# alert

Prepares a structured alert (title, severity, summary, fingerprint) from
any data, and lets it through only if the severity is
at least `min_severity`. **It sends nothing**: the alert must be connected to
[notify](notify.md), which delivers it via webhook, Slack or email.

Below the threshold the node does not emit the `alert` output: the engine considers the
downstream branch not activated, and the notification does not start at all.

## When it is needed, and when not

- **For findings it is not needed.** They already have a severity: you connect the
  `findings` output of the scanner directly to the `findings` port of `notify` and
  choose `min_severity` there. The message lists the findings one by one;
  going through `alert` they would become a JSON block in the summary.
- **It is needed for data without severity**: a drift from `baseline-diff`, an outcome
  of `expect`, a response from `http`, the output of `llm-router`. Here it is
  `alert` that decides how serious it is (fixed `severity` or `severity_path` from the
  data) and gives a stable fingerprint from one run to the next.
- It stays valid in already-saved flows that do `scan → alert → notify`.

## Input

Port `drift` (type `any`), required. The name was kept so as not to break
saved flows, but it accepts any data.

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `title` | string | `Allarme` | |
| `severity` | severity | `high` | Fixed severity |
| `severity_path` | string | — | Path to read the severity from in the data, e.g. `risultato.livello`. Wins over `severity`; if it does not lead to a valid severity, `severity` is used |
| `summary_path` | string | — | Path of the readable line. Empty = `[SEVERITY] title → <JSON of the data, ≤ 300 characters>` |
| `min_severity` | severity | `info` | Below this threshold the node does not emit `alert` |
| `fingerprint_path` | string | — | Field that identifies the alert across different runs. Empty = hash of the content (sorted keys) |

## Outputs

| Port | Content |
|---|---|
| `alert` | `{"title", "severity", "summary", "fingerprint", "details"}`, where `details` is the input data. Absent below the threshold |
| `severity` | The assigned severity, always present |

The UI shows the severity and the summary.

## Examples

### Alert on port drift

```json
{"title": "Porte diverse dal previsto", "severity": "high", "summary_path": "host", "fingerprint_path": "host"}
```

[baseline-diff](baseline-diff.md) emits `drift` only if the open ports
differ from the expected inventory. The fingerprint on the host makes the
same alert recognizable from one round to the next.

```
import-inventory ─┐
port-scan ────────┴▶ baseline-diff ─drift─▶ alert ─alert─▶ notify
```

### Alert on differences from an expected table

```json
{"title": "Risultati diversi dagli attesi", "severity": "medium", "min_severity": "medium"}
```

After [expect](expect.md), the notification starts only if some row differs
from what was expected.

```
csv ─▶ reach ─▶ collect ─▶ expect ─drift─▶ alert ─alert─▶ notify
```

## Workflow examples

A port drift against the baseline:

```
baseline-diff ──drift──▶ alert (severity: high) ──alert──▶ notify (channel: slack)
```

The comparison with an expected inventory:

```
csv ──▶ nmap-scan ──▶ collect ──▶ expect ──▶ alert (severity_path: livello, min_severity: medium) ──▶ notify
```

For findings, instead, without `alert`:

```
nmap-scan ──findings──▶ notify (min_severity: high)
```
