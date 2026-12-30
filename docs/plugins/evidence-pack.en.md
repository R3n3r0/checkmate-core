# evidence-pack

Category `transform`, node built into the host: ID `evidence-pack@builtin`
(`services/evidencepack`). It is neither an installable plugin nor a binary:
it appears in the plugin list like [findings-report](findings-report.md) and
runs in the host process, because it reads from the database the finding
history, the accepted risks, the SLA policy, the runs and the inventory, and
signs the pack with a key that never leaves the host.

## What it does

It assembles the **evidence pack for an audit** of one of four frameworks, as
a ZIP archive:

| File | Contents |
|---|---|
| `LEGGIMI.txt` | Framework, period, scope, disclaimer and verification instructions |
| `sintesi.pdf` | Summary for the auditor: period KPIs, SLA adherence by severity, control table, SHA-256 of the files (Noto Sans, like the reports) |
| `controlli.csv` | Each control of the framework with status, findings, assets, maximum severity and the **source** of the status |
| `finding-aperti.csv` | The findings open at generation time, with SLA due date, triage, owner and an excerpt of the evidence |
| `storico-risolti.csv` | The findings resolved in the period, with `first_seen`, `resolved_at` and due date |
| `rischi-accettati.csv` | The accepted risks still open, with reason, expiry, who accepted them and when |
| `aderenza-sla.csv` | Per severity: policy days, open, open overdue, resolved in the period, resolved within the due date, percentage |
| `run.csv` | Per workflow: runs in the period, succeeded, failed, last run |
| `copertura.csv` | The inventory hosts (Asset page) with the last finding seen in the period, and the hosts seen outside the inventory |
| `manifest.json` | Format `checkmate-evidence-pack/1`: framework, period, scope, SHA-256 and size of each file, key ID |
| `manifest.sig` | **ed25519** signature of `manifest.json` (64 raw bytes) |

The frameworks are ISO/IEC 27001:2022 (Annex A), NIS2 (art. 21(2)), DORA
(EU Regulation 2022/2554, art. 8-10 and 24-25) and PCI DSS v4.0.1. The control
titles are summaries written here in English, not the text of the regulations.

### Where a control's status comes from

- **Findings-linked controls** (most of them): from the indicative mapping of
  [compliance-map](compliance-map.md). If the `compliance` input carries the
  run's compliance-map report, the status comes from there (source
  "compliance-map (current run)"). Otherwise from the open `compliance`
  findings in the scope's history (source "history"). If neither is present,
  the controls stay "not evaluated" and the pack says so. Statuses:
  `under review` (with counts), `no mapped open finding`, `not evaluated`.
- **Activity controls** (NIS2 21(2)(f), DORA 24(1) and 25(1), PCI 11.3.1 and
  11.3.2): from the runs in the period. With at least one successful run the
  status is "evidence: N successful runs out of M"; without one, the control
  is under review.
- **DORA 24(5)** (remediation of issues found in testing): from the SLA
  adherence and the overdue open findings.

compliance-map now also has the `dora` framework (art. 8-10), with an entry
for each kind in the mapping: a new kind should add its own.

### SLA adherence

Over the findings resolved in the period that have a due date (the policy in
Settings → SLA Due Dates), the share resolved within `due_at`. The derived
kinds (`compliance`, `risk`, `correlation`, `sla-breach`, `root-cause`,
`attack-path`, `ssvc`, `risk-quant`, `fp-candidate`, `ioc-match`) do not count:
the findings they summarize are already counted. The overdue open findings
exclude accepted risks and false positives, as in the console.

The node is a **view**: it does not emit the `findings` output, so it does not
open, resolve or become the owner of any finding (see
[Findings](../plugin-dev/03-findings.md#i-quattro-modelli)).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `framework` | string | — | **Required**: `iso27001`, `nis2`, `dora` or `pci` |
| `period_days` | integer | 90 | 1–366. History, runs, SLA adherence and coverage over the last N days |
| `title` | string | `Pacchetto di evidenze <framework>` | At most 150 characters, on a single line |
| `workflow_ids` | list of integers | — | Scope: only the findings and runs of these workflows (at most 100) |
| `tag` | string | — | Scope: only the hosts with this tag (Asset page). Applies to findings and inventory, not to runs |
| `max_findings` | integer | 5000 | 1–20000. Rows of each findings CSV; the totals count everything |
| `evidence_bytes` | integer | 2048 | 0–2048. A finding's evidence in the CSVs is truncated here ("…[troncata]"); 0 removes it |
| `max_attachment_bytes` | integer | 5242880 | 1024–10485760 (10 MiB, the notify cap). Beyond that, the ZIP is not emitted |

Unknown fields and out-of-range values are rejected, not clamped. The config
is checked when the workflow is saved.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| `compliance` (input, optional) | `report` | The `report` port of compliance-map. A value that is not that report is ignored with a warning |
| `attachment` | `attachment` | `filename` (`evidence-pack-<framework>-AAAA-MM-GG.zip`), `content_type` `application/zip`, `base64`, `size`. **Absent** beyond `max_attachment_bytes` |
| `report` | `report` | Markdown summary: controls under review, open, new and resolved, SLA adherence, overdue, accepted risks, runs, coverage, manifest SHA-256, warnings |
| `result` | `evidencesummary` | `framework`, `framework_name`, `period_from`, `period_to`, `controls`, `controls_in_question`, `open_findings`, `resolved_in_period`, `accepted_risks`, `new_events`, `resolved_events`, `runs`, `inventory_hosts`, `inventory_hosts_seen`, `hosts_outside_inventory`, `sla_adherence_percent`, `manifest_sha256`, `key_id`, `filename`, `zip_bytes`, `attachment`, `partial`, `warning` |

### Verifying a pack

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://checkmate.example/api/evidence-pack/public-key \
  | jq -r .pem > chiave.pem          # key_id must match the one in manifest.json
openssl pkeyutl -verify -pubin -inkey chiave.pem -rawin -in manifest.json -sigfile manifest.sig
jq -r '.files[] | "\(.sha256)  \(.name)"' manifest.json | sha256sum -c
```

`GET /api/evidence-pack/public-key` returns `algorithm`, `key_id` (the first
16 hex characters of the key's SHA-256), `pem` and `base64`.

## Examples

### Quarterly NIS2 pack to the CISO

```json
{"framework": "nis2", "period_days": 90}
```

Trigger `0 7 1 1,4,7,10 *`. `attachment → attachment` and `report → alert`
toward [notify](notify.md) with `channel: email`.

```
evidence-pack ──attachment─▶ notify (channel: email, to: ciso@…)
              └─report─────▶ (alert input: the email body)
```

### DORA with the current run's mapping

```json
{"framework": "dora", "period_days": 90, "title": "Evidenze DORA, resilienza operativa"}
```

```
nmap-scan ─findings─▶ compliance-map(frameworks: [dora]) ─report─▶ evidence-pack ─attachment─▶ notify
tls-check ─findings─▶ ┘
```

### PCI DSS only on the CDE hosts

```json
{"framework": "pci", "period_days": 92, "tag": "pci", "evidence_bytes": 1024}
```

## Limits

- It is **audit support, not a certification**: every file, the PDF and the
  summary say so. The mapping of findings onto controls is indicative, and a
  control "with no findings" is not a satisfied control: the scanner only sees
  what it scans.
- The counts read at most 50000 findings in the scope and 300000 runs; beyond
  that, `result.partial` is true and the pack says so.
- With `tag`, `compliance` findings with `control` granularity (asset
  `workflow`, without a host) fall outside the scope: for the status from
  history you need compliance-map with `granularity: asset`, or the
  `compliance` input.
- Coverage considers a host seen if it has at least one finding (even `info`)
  in the period: a host scanned without any finding shows as not seen.
- The signing key **derives from the secrets key** (`CHECKMATE_SECRET_KEY` or
  `secret.key`): if this changes, the packs' key changes too. Keep the public
  key (and its `key_id`) with the archived packs.
- The node's output is saved in the run history: a 5 MiB ZIP weighs about
  7 MiB in the database per run. It is a quarterly node.

## Security

- The ed25519 key is **dedicated**: seed = `ChiaveDerivata("evidence-pack/ed25519")`
  (HMAC-SHA256 of the secrets key), separate from the approval-link key and
  from the keys that sign the plugins (`plugins/keys`). The private key does
  not enter the pack, the outputs, the logs or the API responses; the signer's
  errors do not reach the run.
- Titles, assets and evidence come from what was scanned: in the CSVs the
  cells starting with `= + - @` are neutralized (leading apostrophe), in the
  PDF the text is only text. The evidence is truncated to 2 KiB per finding.
- The `compliance` input is untrusted data: at most 500 controls are read,
  with identifiers and titles sanitized and truncated.
- The pack's recipients are those of the notify config: decide and save them
  with an administrative account, and restrict who can modify the workflow.
  The pack contains the list of the scope's open findings: treat it as a
  confidential document.
- No network: the node only reads the host's database.

## Related plugins

- [compliance-map](compliance-map.md): the mapping of findings onto controls,
  DORA included; its `report` feeds the `compliance` input.
- [notify](notify.md): sends the ZIP by email (`application/zip` allowed on the
  `attachment` input).
- [findings-report](findings-report.md) and [exec-brief](exec-brief.md): the
  periodic reports on the state of the findings, without a signature.
- [sla-breaches](sla-breaches.md): the overdue findings, one by one.
