# threat-intel

Category `scan`, binary `threat-intel` (`plugins/threatintel`), subprocess
runtime. It needs no system commands: a base rootfs with the CA certificates
is enough. It requires an abuse.ch Auth-Key (free) or the key of another
source (OTX, AbuseIPDB, VirusTotal Premium), see [Keys](#chiavi).

## What it does

Looks up public IPs and domains in threat intelligence sources:

| Source | Request | What it looks for |
|---|---|---|
| `urlhaus` | `POST https://urlhaus-api.abuse.ch/v1/host/` (`host=<asset>`) | Malware distribution URLs observed on the host |
| `threatfox` | `POST https://threatfox-api.abuse.ch/api/v1/` (`{"query":"search_ioc","search_term":<asset>}`) | IOCs: botnet C&C, payload delivery and others |
| `otx` (optional) | `GET https://otx.alienvault.com/api/v1/indicators/<IPv4\|IPv6\|domain>/<asset>/general` | AlienVault OTX pulses that cite the indicator |
| `abuseipdb` (optional) | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=<n>` | IP reputation from abuse reports (scanning, brute force, spam). **IP only** |
| `virustotal` (optional, **Premium only**) | `GET https://www.virustotal.com/api/v3/ip_addresses/<ip>` or `/domains/<domain>` | Engine verdicts from the latest analysis (`last_analysis_stats`) |

AbuseIPDB and VirusTotal are the roadmap's "reputation-intel": instead of a
separate plugin, which would overlap with threat-intel and
[dnsbl-check](dnsbl-check.md), they are two more sources of the same node, with
the same inputs, the same outputs and the same rules on findings. Talos has no
public API and is not supported.

AbuseIPDB is queried without `verbose`: the list of individual reports carries
the free-text comments of those who report, which may contain personal data
and are not needed for the finding. Domains are not sent to it: their row has
`status` `not-applicable`, which does not make the check incomplete.

## Keys

**URLhaus and ThreatFox require an abuse.ch Auth-Key**, in the `Auth-Key`
header. You get one for free at <https://auth.abuse.ch/>. Without a key the
APIs respond 401. OTX wants its key in the `X-OTX-API-KEY` header, AbuseIPDB in
the `Key` header (the free plan allows 1000 checks per day), VirusTotal in the
`x-apikey` header.

**VirusTotal only with a Premium key.** The terms of the Public API (free)
forbid use in commercial products or services and in enterprise workflows,
which is exactly what a continuous scanner is. The plugin cannot tell on its
own which kind of key it is: with the `virustotal` source the operator must set
`virustotal_premium: true`, declaring that the key comes from a Premium
contract. Without the declaration the node fails before any request, even if
the source comes from the default because `virustotal_key_env` is set.

Keys are given by **name** of environment variable:

1. set the variables on the host, e.g. `THREAT_INTEL_ABUSECH_KEY=…`,
   `THREAT_INTEL_OTX_KEY=…`;
2. authorize them: `PLUGIN_ENV_ALLOW=THREAT_INTEL_*` (or the exact names);
3. in the node, `auth_key_env: THREAT_INTEL_ABUSECH_KEY` and, if needed,
   `otx_key_env: THREAT_INTEL_OTX_KEY`, `abuseipdb_key_env:
   THREAT_INTEL_ABUSEIPDB_KEY`, `virustotal_key_env:
   THREAT_INTEL_VIRUSTOTAL_KEY` (with `virustotal_premium: true`).

If a selected source has no key, or the variable is empty, the node fails. A
rejected key (401/403) makes the check incomplete. No key appears in errors,
and redirects to a different host are rejected, because the headers would
follow them.

## Input

| Port | Type | Content |
|---|---|---|
| `assets` | `any` | IPs or domains, in the forms of [dnsbl-check](dnsbl-check.md#ingresso) |
| `findings` | `findings` | Findings to take the assets from. They pass downstream unchanged |

Non-public IPs are never sent to the sources. Names are not resolved: they are
looked up as domains.

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `sources` | list of `urlhaus`, `threatfox`, `otx`, `abuseipdb`, `virustotal` | `urlhaus`, `threatfox`, plus `otx`, `abuseipdb` and `virustotal` if their key is set | At least one |
| `auth_key_env` | string | — | Name of the variable with the abuse.ch Auth-Key. Required with `urlhaus` or `threatfox` |
| `otx_key_env` | string | — | Name of the variable with the OTX key. Required with `otx` |
| `abuseipdb_key_env` | string | — | Name of the variable with the AbuseIPDB key. Required with `abuseipdb` |
| `abuseipdb_max_age_days` | integer | 90 | 1–365: window of reports (`maxAgeInDays`). Only with `abuseipdb` |
| `abuseipdb_min_score` | integer | 25 | 0–100: `abuseConfidenceScore` from which the IP becomes a finding. Only with `abuseipdb` |
| `virustotal_key_env` | string | — | Name of the variable with the VirusTotal Premium key. Required with `virustotal` |
| `virustotal_premium` | boolean | false | Required to be `true` with `virustotal`: declares that the key is Premium |
| `virustotal_min_detections` | integer | 2 | 1–20: engines with a `malicious` verdict from which the asset becomes a finding. Only with `virustotal` |
| `max_assets` | integer | 25 | 1–200. Beyond that, error |
| `timeout_ms` | integer | 120000 | Maximum 120000 |

## Outputs

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | The input findings plus the `threat-intel` findings. Absent if a source did not respond for even a single asset |
| `matched` | `findings` | Only the `threat-intel` findings, emitted only if there is at least one |
| `unchecked` | `findings` | The input findings unchanged, only when `findings` is missing |
| `result` | `any` | One row per asset and source: `asset`, `source`, `status` (`listed`, `clean`, `error`, `not-checked`, `not-applicable` for a domain on AbuseIPDB), `severity`, `summary` |
| `summary` | `any` | `assets`, `invalid`, `skipped`, `sources`, `requests`, `listed`, `source_ok`, `warnings` |

## Findings

- `kind`: `threat-intel`
- `key`: `<source>/<indicator type>`: `urlhaus/ip`, `urlhaus/domain`,
  `threatfox/ip`, `threatfox/domain`, `otx/ip`, `otx/domain`,
  `abuseipdb/ip`, `virustotal/ip`, `virustotal/domain`
- `asset`: the IP or domain in canonical form

| Source | Severity | Evidence |
|---|---|---|
| `urlhaus` | **high** if at least one URL is `online`, otherwise medium | `urls`, `online`, `threats`, `tags`, `sample_urls` (5), `last_added`, `blacklists` |
| `threatfox` | **high** if an IOC is `botnet_cc` or `payload_delivery` with confidence ≥ 50, otherwise medium | `iocs`, `threat_types`, `malware`, `tags`, `max_confidence`, `first_seen`, `last_seen`, `sample_iocs` (5) |
| `otx` | medium | `pulses`, `sample_pulses` (5), `malware_families` |
| `abuseipdb` | **high** with score ≥ 75, otherwise medium. No finding below `abuseipdb_min_score`, without reports in the window or with the IP in the AbuseIPDB whitelist | `abuse_confidence_score`, `total_reports`, `distinct_reporters`, `max_age_days`, `last_reported_at`, `is_tor`, `country`, `usage_type`, `isp`, `network_domain` |
| `virustotal` | **high** with at least 5 `malicious` engines, otherwise medium. No finding below `virustotal_min_detections` or for an asset never seen (404) | `malicious`, `suspicious`, `harmless`, `undetected`, `reputation`, `sample_engines` (5), `verdicts`, `last_analysis_date` |

The titles contain no counts or malware names, which change from one run to
the next: `<asset> distribuisce malware secondo URLhaus`, `<asset> compare
tra gli IOC di ThreatFox`, `<asset> compare negli indicatori di AlienVault
OTX`, `<asset> ha segnalazioni di abuso su AbuseIPDB`, `<asset> e' segnalato
come malevolo su VirusTotal`.

The ThreatFox search is broad (`exact_match: false`), because an IP appears in
IOCs of type `ip:port`. The results are filtered here: only the IOCs whose
host is exactly the asset count (`198.51.100.9:443` for `198.51.100.9`, not
`198.51.100.99:443`).

The input findings pass through unchanged. The pass-through rules are in
[kev-check: Finding pass-through and properties](kev-check.md#passaggio-dei-finding-e-proprietà).

## Request limits

At most 2 requests per second to abuse.ch (URLhaus and ThreatFox together), 2
to OTX, 2 to AbuseIPDB and 2 to VirusTotal, shared across executions. A 429
(AbuseIPDB daily quota exhausted, VirusTotal contract quota) makes the check
incomplete. With the two abuse.ch sources, 25 assets cost about 25 seconds.
Responses of at most 4 MiB.

The variables `THREAT_INTEL_URLHAUS_URL`, `THREAT_INTEL_THREATFOX_URL`,
`THREAT_INTEL_OTX_URL`, `THREAT_INTEL_ABUSEIPDB_URL` and
`THREAT_INTEL_VIRUSTOTAL_URL` replace the source URLs. They exist for tests
and are not in the node config: there, whoever edits the workflow could send
the keys to a server of their own.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node. The variables cited must be set on the host and
listed in `PLUGIN_ENV_ALLOW`.

### Scan host on URLhaus and ThreatFox

```json
{"auth_key_env": "THREAT_INTEL_ABUSECH_KEY"}
```

The assets come from the findings of [nmap-scan](nmap-scan.md) on the
`findings` port and are looked up on the two abuse.ch sources. One of your own
assets that appears as C&C or malware distributor is almost always
compromised: the finding is `high` and also comes out on `matched`, which
emits only if there is something, so `notify` runs only when needed.

```
nmap-scan ──findings──▶ threat-intel ──matched──▶ notify (porta findings)
```

### Subdomains also on AlienVault OTX

```json
{"auth_key_env": "THREAT_INTEL_ABUSECH_KEY", "otx_key_env": "THREAT_INTEL_OTX_KEY"}
```

[subdomain-enum](subdomain-enum.md) sends one subdomain at a time. Without
`sources`, with `otx_key_env` set, all three sources are used. The table has
one row per name and source, with `status` `listed` or `clean` and a summary
(number of malware URLs, IOCs or pulses).

```
subdomain-enum ──subdomain──▶ threat-intel (assets) ──matched──▶ notify (porta findings)
```

### List of public IPs on OTX only

```json
{"sources": ["otx"], "otx_key_env": "THREAT_INTEL_OTX_KEY", "max_assets": 100}
```

Without an abuse.ch key: a [csv](../PLUGINS.md) node in `table` mode, with an
`ip` column (`198.51.100.7`, `203.0.113.20`), passes the whole list on the
`assets` port, and only OTX is queried. The `threat-intel` findings end up in
the [markdown-report](markdown-report.md) report.

```
csv (mode: table, colonna ip) ──out──▶ threat-intel (assets) ──findings──▶ markdown-report
```

### AbuseIPDB reputation of exposed IPs

```json
{"auth_key_env": "THREAT_INTEL_ABUSECH_KEY", "abuseipdb_key_env": "THREAT_INTEL_ABUSEIPDB_KEY", "abuseipdb_max_age_days": 30, "abuseipdb_min_score": 50}
```

The public IPs from the findings of [nmap-scan](nmap-scan.md) are looked up on
URLhaus, ThreatFox and AbuseIPDB, with reports from the last 30 days. One of
your own IPs with an abuse score of at least 50 is scanning or attacking other
systems (a compromised host, an open proxy, a NAT with an infected client):
the `abuseipdb/ip` finding is medium, high from 75, and
[risk-score](risk-score.md) brings it to the top.

```
nmap-scan ──findings──▶ threat-intel ──findings──▶ risk-score ──findings──▶ notify
```

With a VirusTotal Premium contract, add `"virustotal_key_env":
"THREAT_INTEL_VIRUSTOTAL_KEY"` and `"virustotal_premium": true`.

## Limits

- The abuse.ch and OTX sources are community contributions: false positives
  possible, especially for shared IPs (hosting, CDN) and for OTX.
- A domain is looked up as is: an IOC on the parent domain does not apply to a
  subdomain, and vice versa.
- AbuseIPDB measures abuse reports, not compromise: a shared egress IP (NAT,
  VPN, proxy) takes on the score of all its clients. Known resolvers and
  crawlers are whitelisted and produce no findings.
- VirusTotal verdicts are those of the last analysis already done: the plugin
  does not request a new scan, which would send the asset to dozens of
  third-party engines.
- The shape of the responses and the status codes are those of the public
  documentation of URLhaus, ThreatFox and OTX as of November 2026: the tests
  use fake servers.

## Security

- No traffic reaches the target: the asset is only sent to the sources, and
  never a non-public IP. Only IPs reach AbuseIPDB.
- No source receives reports: the plugin only reads (no AbuseIPDB `report`, no
  rescan or comments on VirusTotal).
- Keys are given by environment variable name, never by value, and do not
  appear in errors. Redirects to a different host are rejected, because they
  would carry along the headers with the key.
- Requests go through `netguard`: cloud metadata and link-local are always
  blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`.
- The source URLs are not configurable from the node (see
  [Request limits](#limiti-di-richiesta)).

## Related plugins

- [dnsbl-check](dnsbl-check.md), [asn-lookup](asn-lookup.md),
  [shodan-host](shodan-host.md): reputation, network and exposure of the same
  assets, with the same inputs.
- [subdomain-enum](subdomain-enum.md): to discover the names to check.
- [risk-score](risk-score.md), [markdown-report](markdown-report.md): to sort
  the findings and make a report of them.
