# vuln-priority-intel

Category `transform`, binary `vuln-priority-intel` (`plugins/vulnpriority`),
subprocess runtime. It needs no system commands: it requires HTTPS access to
`raw.githubusercontent.com` (CISA Vulnrichment), to `www.cisa.gov` (KEV
catalog) and, if VulnCheck KEV is used, to `api.vulncheck.com` and to the
storage from which VulnCheck serves the backup.

## What it does

Decides the **priority** of the CVEs found upstream with CISA's
[SSVC](https://www.cisa.gov/ssvc) tree, per asset: **Track**, **Track\***,
**Attend** or **Act**. It is what is missing between "this CVE exists" and
"who has to act, and when".

The tree has four decision points:

| Point | Values | Source |
|---|---|---|
| Exploitation | `none`, `poc`, `active` | CISA's ADP in [Vulnrichment](https://github.com/cisagov/vulnrichment); becomes `active` if the CVE is in the **CISA KEV** catalog or in **VulnCheck KEV** |
| Automatable | `yes`, `no` | CISA's ADP |
| Technical Impact | `partial`, `total` | CISA's ADP |
| Mission & Well-being | `low`, `medium`, `high` | the asset: `asset_mission`, the criticality of the Asset page, or `mission_impact` |

The table of the 36 combinations is the one from the *CISA SSVC Guide*
(November 2022), the same as certcc/SSVC's "CISA Coordinator" tree. A CVE that
CISA has not enriched (no ADP, or ADP without the SSVC metric) has decision
**`none`**: without Automatable and Technical Impact the tree does not apply,
and the plugin does not make them up.

For each CVE the plugin also says whether it is used in **ransomware
campaigns** (`knownRansomwareCampaignUse: Known` in one of the two KEVs): it is
`evidence.ransomware`, the point where the roadmap's `ransomware-cve` idea
converges.

Which findings it looks at: those from which `enrich.CVEsDi` derives a CVE
(`cve`, `package-vuln` with the CVE at the end of the key, `scanner-vuln` and
`vendor-advisory` with `evidence.cves`). A finding with multiple CVEs enters
each one. Incoming `ssvc` findings, its own or from another node, are ignored.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `min_decision` | `track` \| `track*` \| `attend` \| `act` | `attend` | Minimum decision to emit an `ssvc` finding. Below the threshold the CVE stays in the `decisions` table |
| `mission_impact` | `low` \| `medium` \| `high` | `medium` | Mission & Well-being of assets with no pattern or criticality |
| `asset_mission` | object or string | — | `"*.prod.example.com=high, 10.20.*=low"`, at most 200 patterns (glob on asset or host, case-insensitive). The most specific wins |
| `use_asset_meta` | boolean | true | Uses the criticality of the Asset page (context `asset_meta`): `critical` and `high` become `high`, `medium` `medium`, `low` `low` |
| `use_cisa_kev` | boolean | true | Uses the CISA KEV catalog |
| `vulncheck_token_env` | string | — | **Name** of the environment variable with the VulnCheck token (to be listed in `PLUGIN_ENV_ALLOW`). Activates VulnCheck KEV |
| `expected_inputs` | integer | 1 | 0–3. Below this number of inputs arrived the node does not emit `findings` |
| `max_cves` | integer | 500 | 1–5000. Distinct CVEs assessable in one execution; beyond that, the check is not complete |
| `cache_ttl_minutes` | integer | 1440 | 1–2880. Validity of the cache of records and catalogs |
| `timeout_ms` | integer | 120000 | Maximum 120000 |

Unknown fields and out-of-range values are an error. A `vulncheck_token_env`
that names an empty variable makes the node fail: going on without VulnCheck
would change the decisions without saying so.

### Sources and cache

- **Vulnrichment**: one record per CVE
  (`<year>/<thousands>xxx/CVE-….json`, at most 2 MiB), 6 downloads in
  parallel, cached for `cache_ttl_minutes` (up to 50000 records). A 404 means
  "not enriched" and is not an error.
- **CISA KEV**: the whole catalog (≤ 32 MiB), cached; if the update fails a
  copy less than 7 days old is used, with a warning.
- **VulnCheck KEV**: the daily **backup** (`/v3/backup/vulncheck-kev`), not a
  request per CVE. The API responds with a time-signed URL to a zip archive:
  the plugin downloads it **without** the token (it is a different host),
  verifies the announced `sha256` and reads the JSON (archive ≤ 64 MiB,
  expanded JSON ≤ 256 MiB, 200000 entries). Same cache and same fallback copy
  as CISA's KEV.

`VULN_PRIORITY_INTEL_VULNRICHMENT_URL`, `VULN_PRIORITY_INTEL_KEV_URL` and
`VULN_PRIORITY_INTEL_VULNCHECK_URL` replace the source URLs. They exist for
tests: they are not in the node config, where they would allow the CVEs and the
token to be sent to any server.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| `findings` (input) | `findings` | Required: the findings with CVEs (cve-lookup, osv-lookup, container-scan, nuclei-scan, shodan-host). Also accepts lists of lists (`collect`) and the object from `merge` |
| `findings_b`, `findings_c` (input) | `findings` | Other branches, with no need for `merge` (see `expected_inputs`) |
| `findings` | `findings` | The `ssvc` findings derived above `min_decision`. Absent if a source does not respond, beyond `max_cves`, or with fewer inputs than `expected_inputs` |
| `decisions` | `prioritized` | One row per asset and CVE, from the most urgent: `decision`, `severity`, `asset`, `cve`, `exploitation`, `exploitation_source`, `automatable`, `technical_impact`, `mission`, `mission_source`, `ransomware`, `cisa_kev`, `vulncheck_kev`, `members`, `emitted`, `fingerprint` |
| `matched` | `findings` | The source findings of the CVEs above the threshold, with `evidence.ssvc`. The host does not collect it |
| `unchecked` | `findings` | The input findings unchanged, when `findings` is missing because a source is down or because of `max_cves` |
| `summary` | `any` | `input`, `ports`, `discarded`, `without_cve`, `cves`, `assets_cves`, `sources` (status of each source), `decisions` (counts), `without_adp`, `emitted`, `min_decision`, `source_ok`, `cisa_kev_version`, `attribution`, `warnings` |

The UI shows the `decisions` table.

## Findings

A finding derived per asset and CVE with a decision of at least `min_decision`:

| Field | Value |
|---|---|
| `kind` | `ssvc` |
| `asset` | the asset of the source findings |
| `key` | the CVE identifier, e.g. `CVE-2024-6387` |
| `severity` | Act `critical`, Attend `high`, Track\* `medium`, Track `low`; never below the highest severity of the members |
| `title` | `SSVC Act: CVE-2024-6387 su 10.0.0.5` |
| `port`, `protocol` | those of the first member that has them |
| `evidence` | `decision`, `exploitation`, `exploitation_source` (`adp`, `cisa-kev`, `vulncheck-kev`), `adp_exploitation`, `automatable`, `technical_impact`, `mission_wellbeing`, `mission_source`, `ransomware`, `cisa_kev`, `vulncheck_kev`, `cves`, `ssvc_version`, `ssvc_timestamp`, `members` (fingerprints, at most 200), `member_count`, `attribution` if VulnCheck contributed |
| `references` | CISA's SSVC page, Vulnrichment, the KEV catalog, VulnCheck KEV if used |

It is the first of the [four models](../plugin-dev/03-findings.md#i-quattro-modelli):
derived kind, the members stay the scanner's. The key is the CVE and does
**not** change with the decision: when the decision changes (CISA updates the
ADP, the CVE enters the KEV) the title changes and the finding shows up as
"changed", not resolved and reopened. When the decision drops below
`min_decision`, or the CVE disappears from the members, the `ssvc` finding is
resolved.

The plugin never lowers a severity: it emits a kind of its own, and the
severity of the `ssvc` finding does not drop below that of the members.
`kev-check`, `epss-score` and `exploit-intel` recognize the `ssvc` kind (the
key is the CVE) and apply to it too.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### SSVC priority of the CVEs found by nmap

```json
{}
```

```
nmap-scan ─result─▶ cve-lookup ─findings─▶ vuln-priority-intel ─findings─▶ finding-filter (min high) ─kept─▶ notify (pagerduty)
```

Each CVE from cve-lookup gets the SSVC decision for its host, with Mission &
Well-being `medium` or that of the Asset page. Only Act and Attend become
`ssvc` findings: finding-filter keeps them from high up and notify sends them
to on-call. The `decisions` table also shows the Tracks.

### High-impact production, with VulnCheck KEV

```json
{"asset_mission": "*.prod.example.com=high, *.lab.example.com=low", "vulncheck_token_env": "VULNCHECK_TOKEN", "min_decision": "attend"}
```

```
nmap-scan ─▶ cve-lookup ─findings─▶ vuln-priority-intel ─findings─▶ risk-score ─▶ remediation-advisor
```

Production hosts weigh more, lab ones less. With the VulnCheck token (free
community account, token in `VULNCHECK_TOKEN`, listed in `PLUGIN_ENV_ALLOW`)
the exploited CVEs that CISA does not yet have in its catalog also come in.
VulnCheck KEV's terms of use ask for attribution: the plugin writes it in
`summary.attribution`, in `evidence.attribution` and in the detail of every
finding VulnCheck contributed to ("Data: VulnCheck KEV").

### Dependencies of an application: Track\* too

```json
{"min_decision": "track*", "expected_inputs": 2, "mission_impact": "high"}
```

```
lockfile-inventory ─packages─▶ osv-lookup ─findings────▶ vuln-priority-intel ─findings─▶ markdown-report
container-scan ─────────────────────────────findings_b─┘
```

The package vulnerabilities with a CVE (osv-lookup after
[lockfile-inventory](lockfile-inventory.md), container-scan on the image) get
the SSVC decision; with `min_decision: track*` the ones to watch closely also
become findings. With `expected_inputs: 2`, if one of the two branches does not
arrive the node does not emit `findings` and the `ssvc` findings stay open.

## Limits

- **Missing ADP, decision `none`.** Vulnrichment covers mostly the CVEs
  published from 2024 and a portion of the earlier ones. For the rest there
  remains `kev-check`, which flags active exploitation without the tree.
- **Mission & Well-being is an estimate** by whoever configures the node or the
  Asset page: the tree knows nothing about the real impact on the
  organization.
- **Track and Track\***: CISA distinguishes them for surveillance, not for
  urgency. The plugin maps them to `low` and `medium` for the convenience of
  filters.
- **The decision can change** from one run to the next (new ADP, CVE entered
  the KEV): this is expected, the key stays and the title changes. Whoever
  wants an alert only on what is new puts [finding-events](finding-events.md)
  downstream.
- A Vulnrichment record is downloaded per CVE: with a high `max_cves` the first
  run makes many requests to GitHub; later ones use the process cache.

## Security

- It does not contact the assets. Only the CVE identifier reaches Vulnrichment
  (in the file path); nothing reaches the KEVs.
- All requests go through `netguard`. The source URLs are not configurable from
  the node.
- The VulnCheck token is read by environment variable name, goes only to
  VulnCheck's API (redirects to other hosts rejected) and never to the signed
  backup URL. Neither the token nor the signed URL appear in errors, warnings
  or outputs.
- The VulnCheck backup is verified with the announced `sha256` and read with
  caps on the archive and the expanded JSON.
- The texts of the sources that end up in evidence are truncated.

## Related plugins

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [container-scan](container-scan.md), [nuclei-scan](nuclei-scan.md),
  [shodan-host](shodan-host.md): the sources of the CVEs.
- [kev-check](kev-check.md), [epss-score](epss-score.md),
  [exploit-intel](exploit-intel.md): they enrich the `ssvc` findings too.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md): they read the `ssvc` findings like the
  others.
- [finding-filter](finding-filter.md), [notify](notify.md): to route Act and
  Attend.
- [lockfile-inventory](lockfile-inventory.md): the dependencies of the
  applications.
