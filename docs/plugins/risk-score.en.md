# risk-score

Category `transform`, binary `risk-score` (`plugins/riskscore`), subprocess
runtime. It makes no network connections: it works on the findings that arrive from the
upstream nodes. A base rootfs is enough.

## What it computes

A score for each finding and one for each asset, with the breakdown of the
factors. The formula is fixed and deterministic: for the same input and config
the output is identical, in the same order.

```
score(finding) = weight(severity) × exploitability × exposure × criticality(asset)
```

| Factor | Value | Notes |
|---|---|---|
| weight | info 0, low 1, medium 4, high 7, critical 10 | Replaceable with `severity_weights` |
| exploitability | 1, ×`kev_factor` (2) if `evidence.kev` is true, otherwise ×`exploit_factor` (1.5) if `evidence.exploit_public` is true; then ×(1 + EPSS) if `evidence.epss` is present | `kev` is true for `true`, `"true"`, `"yes"`, a number ≠ 0, or a non-empty object (the KEV catalog details). `exploit_public` is set by [exploit-intel](exploit-intel.md) when a public exploit exists (Exploit-DB, Metasploit, PoC on GitHub): it counts less than KEV, which says the CVE is already exploited, and it does not add to KEV. `epss-score` is a 0–1 probability; a value between 1 and 100 counts as a percentage; an object with `score` or `epss` is accepted. The factors multiply |
| exposure | ×`exposure_internet` (2) if on the same host there is an `internet-exposure` finding without a port or on the same port; otherwise ×`exposure_open_port` (1.5) if there is an `open-port` on the same port of the same host; otherwise ×1 | The highest factor is taken, not the product |
| criticality | from `asset_criticality`; without a pattern, from the host criticality in the Asset page (weighted with `asset_meta_weights`); otherwise `default_criticality` (1) | The most specific pattern wins, see below |

An **asset**'s score (the host) is the highest score among its
findings plus a tenth of the sum of the others:

```
score(asset) = max + 0.1 × (sum - max)
```

This way an asset with a critical problem always beats one with many minor
problems, but for the same main problem, the one with others weighs more. The
asset's severity comes from the thresholds (`thresholds`): ≥ 30 critical, ≥ 10
high, ≥ 4 medium, ≥ 1 low, otherwise info. With the default weights a medium
or high finding alone gives a medium asset, a critical alone gives high, a high
in KEV or exposed on the Internet gives high; for critical it takes a critical that is
exploited and exposed, or several serious problems together.

All values are rounded to two decimals. The order of `prioritized` is:
descending score, then severity, host, kind, key, asset.

**Assets and ports.** Findings from different plugins on the same target
end up under the same host: `https://web.example.com` and `web.example.com`
are the same asset. A finding without `port` but with a URL asset takes the
port from the URL (explicit, or 443/80 from the scheme): an `http-header` on
`https://web.example.com` meets the `open-port` `tcp/443` of the same host.

**Criticality.** `asset_criticality` maps an asset or a glob (`*` any
sequence, `?` one character, case-insensitive) to a weight between 0 and 100. The
pattern is matched both against the asset as it is and against its host; among several
matching patterns the one with more literal characters wins (the exact
name beats `10.0.0.*`), ties broken by alphabetical order. A weight of 0
zeroes the asset's score (for example a lab).

**Criticality from the Asset page.** The plugin asks the host for the
`asset_meta` context (see
[02-contract.md](../plugin-dev/02-contract.md#contesto-asset_meta)): it receives
owner, tags, and criticality that the operator, or
[asset-meta-sync](asset-meta-sync.md) from a CMDB, gave to the hosts of the
input findings. For a host **without a pattern** in `asset_criticality` the
criticality is `asset_meta_weights` (default low 0.5, medium 1, high 2,
critical 3) and `criticality_rule` becomes `asset_meta:<criticality>`; a host
without criticality stays at `default_criticality`. The config always wins: a
pattern that matches takes precedence over the Asset page. With
`use_asset_meta: false` the plugin ignores the Asset page. Outside a
workflow (`POST /api/plugins/execute`) the context is absent and only the
config counts.

**Example.** With `asset_criticality: {"10.0.0.*": 2, "10.0.0.5": 3}`, a high
CVE in KEV with EPSS 0.5 on the open port 22 of 10.0.0.5:

```
high (7) × KEV ×2 × EPSS 0.5 ×1.5 × open port 22 ×1.5 × criticality 3 (10.0.0.5) = 94.5
```

This line is the `explanation` field of the entry in `prioritized`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `asset_criticality` | object | — | Asset or glob → weight (0–100), at most 500 entries |
| `default_criticality` | number | 1 | Weight of the assets without an entry and without criticality in the Asset page (0–100) |
| `use_asset_meta` | boolean | true | Uses the criticality of the Asset page for the hosts without a pattern |
| `asset_meta_weights` | object | low 0.5, medium 1, high 2, critical 3 | Asset page criticality → weight (0–100); only the four criticalities |
| `severity_weights` | object | see above | Severity → weight (0–100) |
| `kev_factor` | number | 2 | 1–10 |
| `exploit_factor` | number | 1.5 | 1–10. For CVEs with a public exploit that are not in KEV |
| `exposure_open_port` | number | 1.5 | 1–10 |
| `exposure_internet` | number | 2 | 1–10 |
| `thresholds` | object | low 1, medium 4, high 10, critical 30 | Asset score thresholds; they must increase from low to critical |
| `expected_inputs` | integer | 1 | Inputs that must arrive for the node to emit `findings` (0–3) |
| `top` | integer | 1000 | Rows of `prioritized` (1–10000) |

Unknown fields and out-of-range values are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `findings` | `findings` | Findings to evaluate (required) |
| input `findings_b`, `findings_c` | `findings` | Other branches, without needing `merge` |
| output `prioritized` | `prioritized` | The findings (with `fingerprint`) in score order, with `rank`, `score`, `factors` (`severity_weight`, `kev`, `exploit_public`, `epss`, `exploitability`, `exposure`, `exposure_reason`, `criticality`, `criticality_rule`) and `explanation` |
| output `assets` | `riskassets` | One line per host: `asset`, `score`, `severity`, `findings`, `criticality`, `top_kind`, `top_key`, `top_score`, `owner` (from the Asset page, empty if absent) |
| output `findings` | `findings` | One `risk` finding per asset |

Each input accepts a list of findings, the list of lists from `collect`, or
the object from `merge`. Duplicates are removed with the host rule (for the same
fingerprint the highest severity wins). Incoming `risk` findings (from another
`risk-score`) are ignored, as are the `root-cause` of
[llm-root-cause](llm-root-cause.md) and the `risk-quant` of
[fair-quant](fair-quant.md), which are the same risk in currency.

The UI is a table of the first 100 entries: `score`, `severity`, `asset`,
`kind`, `key`, `explanation`.

## Findings

Kind `risk`, Asset the host, Key `asset-score`: one per asset that has at least one
input finding.

| Field | Content |
|---|---|
| `severity` | From the thresholds on the asset score |
| `title` | `Rischio <severity> per <host>`: the score is absent, so a one-decimal fluctuation does not produce a "changed" event |
| `detail` | Score, number of findings, and the most relevant finding with its explanation |
| `evidence` | `score`, `findings`, `top` (the 5 highest entries with `fingerprint`, `kind`, `key`, `severity`, `score`), `criticality`, `criticality_rule`, `thresholds` |

**Ownership.** The node emits only its own `risk` findings: the upstream
findings are not re-emitted and stay the property of whoever produced them. A
`risk` finding is resolved when the asset no longer has input findings.

**When the `findings` output is absent.** If fewer inputs than
`expected_inputs` arrive, or if there are more than 10000 findings on input, the node
emits `prioritized` and `assets` but not `findings`, and says so in
`status.warning`: without an upstream branch the scores would be lower than
the true ones, and the `risk` findings would change or resolve without
reason. With a single branch connected `expected_inputs` can stay 1: if that branch
does not fire, the node does not start.

## Workflow examples

A host's open ports and CVEs, score, remediation plan, notification:

```
nmap-scan ──findings──────────────────────────▶ risk-score.findings   (expected_inputs: 2)
    └──result──▶ cve-lookup ──findings─────────▶ risk-score.findings_b
risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
```

`prioritized` contains complete findings: `remediation-advisor` reads it as
a list of findings (the extra fields are ignored) and orders the actions by
impact and effort. Alternatively you connect to `remediation-advisor` the same
`findings` output of the scanners.

Many hosts from a CSV, with per-asset criticality:

```
csv ──▶ nmap-scan ──findings──▶ collect ──out──▶ risk-score ──assets──▶ template ──▶ notify
        config risk-score: {"asset_criticality": {"*.prod.example.com": 3, "10.0.9.*": 0}}
```

With the enrichers upstream (`kev-check`, `epss-score`, `exploit-intel`),
which set `evidence.kev`, `evidence.epss`, and `evidence.exploit_public` on the
CVEs:
`cve-lookup ──findings──▶ kev-check ──findings──▶ exploit-intel ──findings──▶ risk-score`.
A high CVE with a Metasploit module, outside KEV, on an open port:

```
high (7) × public exploit ×1.5 × open port 80 ×1.5 = 15.75
```

## Limits

- The formula uses only what is in the findings: a service exposed on
  the Internet that no plugin reports as `internet-exposure` counts as
  "open port" (or not at all, without `open-port`).
- `internet-exposure` is emitted by [shodan-host](shodan-host.md), one finding
  per port that Shodan sees open (key `tcp/443`): to get the
  ×`exposure_internet` factor you connect its `findings` output to `findings_b` (or
  `findings_c`). Without shodan-host, or without its API key, the exposure
  comes only from `open-port`.
- The criticality comes from the config (`asset_criticality`), not from the Asset
  page of the console: the hosts' metadata does not reach the plugins.
- The score is relative: it serves to order, it is not a probability or a
  CVSS value.

## See also

[kev-check](kev-check.md), [epss-score](epss-score.md), and
[exploit-intel](exploit-intel.md) for the exploitation data, [remediation-advisor](remediation-advisor.md) for the plan,
[finding-correlate](finding-correlate.md) for the issues before the score,
[finding-filter](finding-filter.md) for the exceptions.
