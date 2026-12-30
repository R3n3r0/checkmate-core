# epss-score

Category `scan`, binary `epss-score` (`plugins/epss`), subprocess runtime.
Requires no system commands and no keys: a base rootfs and HTTPS access to
`api.first.org` are enough.

It enriches the CVE findings arriving from upstream with FIRST's **EPSS**
(Exploit Prediction Scoring System): the estimated probability that the CVE
will be exploited in the next 30 days, and its percentile among all CVEs.
CVEs with an EPSS equal to or above the threshold are raised to at least the
configured severity.

API: `GET https://api.first.org/data/v1/epss?cve=CVE-…,CVE-…`, in blocks of
100 CVEs per request, without a key.

It is an enrichment plugin: it passes all the input findings downstream. The
rules (when `findings` comes out, who becomes the owner of the findings, the
limits) are in
[kev-check: Finding passthrough and ownership](kev-check.md#passaggio-dei-finding-e-proprietà).

## Which findings it concerns

Like `kev-check`: `kind: cve` with key `CVE-AAAA-NNNN`, `kind: package-vuln`
whose key ends with a CVE ID, and `scanner-vuln`, `vendor-advisory` and
`ssvc` with the CVEs in `evidence.cves`. With multiple CVEs the most likely
to be exploited counts: its EPSS decides the threshold and `evidence.epss.cve`
says which it is. The others pass through unchanged.

## Input

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | The list of findings to enrich (required) |

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `threshold` | number | 0.5 | 0–1. EPSS ≥ threshold → severity at least `severity` |
| `percentile_threshold` | number | — | 0–1, optional. A percentile ≥ threshold also raises the severity. Absent or 0 = not used |
| `severity` | `critical` \| `high` \| `medium` \| `low` | `high` | Minimum severity beyond threshold. Never lowers |
| `max_cves` | integer | 1000 | 1–5000. Distinct CVEs per execution: beyond, error |
| `timeout_ms` | integer | 120000 | Maximum 120000 |

## Outputs

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | All the findings; each CVE with a score receives `evidence.epss`. Absent if even a single block failed |
| `matched` | `findings` | Only the CVEs beyond threshold |
| `unchecked` | `findings` | The input findings unchanged, only when `findings` is missing |
| `result` | `any` | One row per scored CVE: `cve`, `epss`, `percentile`, `date`, `over_threshold` (`si`/`no`), `assets` |
| `summary` | `any` | `input`, `discarded`, `cves`, `scored`, `matched`, `requests`, `threshold`, `source_ok`, `warnings` |

## Enrichment

- `evidence.epss`: `epss`, `percentile` (numbers 0–1), `date` (the model's
  day), `threshold`. All CVEs with a score receive it, even below threshold;
- beyond threshold, `severity` = the highest between the incoming one and
  the config's `severity`;
- `references`: `https://www.first.org/epss/` is added;
- asset, kind, key and title do not change.

A CVE that FIRST does not know (too recent, or rejected) has no score: it
passes through unchanged and the check still counts as done.

The `epss` evidence is saved in the finding only when the severity rises (see
the limits in kev-check). Below threshold it stays in the node's output and
in the downstream nodes.

## Request limits

FIRST does not publish a precise limit for public access. The plugin makes at
most 30 requests per minute, i.e. 3000 CVEs, shared across the executions of
the same process. A 429 or a failed block stops the check: no `findings`.

Caps: 2 MiB per response. Scores outside 0–1 or non-numeric make the response
invalid.

`EPSS_SCORE_URL` overrides the API URL. It exists for tests and is not in the
node's config.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Exploitation probability of the CVEs found

```json
{}
```

With the default config each CVE receives EPSS and percentile in evidence,
and those with EPSS ≥ 0.5 rise to at least `high`. A CVE that is `medium` by
CVSS but with EPSS 0.93 becomes `high`; if it is also in the KEV it is
already `critical` and stays so.

```
nmap-scan ──result──▶ cve-lookup ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ markdown-report
```

### Cautious threshold with the percentile

```json
{"threshold": 0.1, "percentile_threshold": 0.95, "severity": "high"}
```

For an Internet-exposed scope. Most CVEs have a very low EPSS: a threshold of
0.1, together with the 95th percentile (the 5% most likely of all CVEs),
brings many more CVEs to `high` than the default threshold.

```
shodan-host ──findings──▶ epss-score ──findings──▶ finding-filter ──kept──▶ notify
```

[shodan-host](shodan-host.md) gives the CVEs that the Internet sees,
[finding-filter](finding-filter.md) removes the accepted risks before the
alert.

### Only the most likely CVEs toward the tickets

```json
{"threshold": 0.7, "severity": "critical"}
```

The `matched` port carries only the CVEs beyond threshold: connected to
[jira-ticket](jira-ticket.md) it opens an issue only for those, while
`findings` continues with the full list.

```
cve-lookup ──findings──▶ epss-score ──matched──▶ jira-ticket
```

## Limits

- EPSS estimates the exploitation probability **in general**, not on the
  asset: a service not exposed to the Internet has a lower risk.
- The score updates every day. A threshold close to a CVE's value can make it
  rise and fall between one run and the next, and each time the finding turns
  out "changed".
- Beyond `max_cves` distinct CVEs the node fails: filter upstream or raise the
  limit.

## Security

- It does not contact the assets. Only the CVE IDs reach FIRST, never assets,
  hosts or other finding data.
- Requests go through `netguard`; redirects to another host are rejected. The
  API URL is not configurable from the node.

## Related plugins

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [shodan-host](shodan-host.md): the sources of the CVE findings.
- [kev-check](kev-check.md): the actively exploited CVEs, to put in the chain
  before or after.
- [risk-score](risk-score.md): uses EPSS and KEV to rank the findings.
- [jira-ticket](jira-ticket.md), [markdown-report](markdown-report.md),
  `notify`: tickets, reports and alerts.
