# asn-lookup

Category `scan`, binary `asn-lookup` (`plugins/asnlookup`), subprocess
runtime. It needs neither system commands nor API keys: a base rootfs
with the CA certificates is enough, because RIPEstat is over https.

## What it does

Enriches the assets with **ASN, holder, announced prefix and country**, from the
[RIPEstat Data API](https://stat.ripe.net/docs/data-api/), which covers all
the RIRs. For every public IP:

| Data call | What it gives |
|---|---|
| `network-info` | origin ASN and prefix that covers the IP |
| `as-overview` | holder of the AS (cached in memory for 24 hours) |
| `rir-stats-country` | country of registration at the RIR (default) |
| `maxmind-geo-lite` | geolocation country, with `country_source: geo` |

The requests carry `sourceapp=checkmate`, as RIPEstat asks.

Names are resolved (up to 4 IPs each, 5 seconds per name) if
`resolve_hostnames` is on, as it is by default. Non-public IPs (private
networks, loopback, CGNAT, link-local) are not sent to RIPEstat: the row
has `status: not-public`.

The main output is the `result` table. Findings exist only with the
rule "unexpected country or ASN" (`allowed_countries`, `allowed_asns`).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `allowed_countries` | list of strings | — | Two-letter ISO 3166-1 codes (`IT`, `DE`), upper or lower case. Empty = no rule on the country |
| `allowed_asns` | list of integers | — | e.g. `[3269, 12874]`, 1–4294967295. Empty = no rule on the ASN |
| `country_source` | `rir` \| `geo` | `rir` | Country of registration or of geolocation |
| `resolve_hostnames` | boolean | true | For names, checks up to 4 of their IPs. Off, names are skipped (`summary.skipped`) |
| `severity` | `info` \| `low` \| `medium` \| `high` | `medium` | Severity of the findings |
| `max_assets` | integer | 50 | 1–500. Beyond that, error |
| `timeout_ms` | integer | 120000 | Of the whole run, maximum 120000 |

At most 500 countries and 500 ASNs. Unknown fields and out-of-range values are
rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `assets` | `any` | IPs or names, in the forms of [dnsbl-check](dnsbl-check.md#ingresso) |
| input `findings` | `findings` | Findings to take the assets from. They pass downstream unchanged |
| output `result` | `any` | One row per asset and IP: `asset`, `ip`, `asn` (`AS3333`, plus ASNs separated by a space), `holder`, `prefix`, `country`, `status`, `reason` |
| output `findings` | `findings` | The input findings plus the `exposure` findings. Absent if a request failed |
| output `matched` | `findings` | Only the `exposure` findings, emitted only if there is at least one |
| output `unchecked` | `findings` | The input findings unchanged, only when `findings` is absent |
| output `summary` | `any` | `assets`, `invalid`, `skipped`, `requests`, `rule`, `unexpected`, `source_ok`, `warnings` |

At least one of the two inputs is needed.

Values of `status`: `ok`, `unexpected` (out of rule), `unknown-country`
(rule on the country but country unknown), `not-public`, `nxdomain`, `dns-error`,
`error`.

The UI is a table with the columns `asset`, `ip`, `asn`, `holder`, `prefix`,
`country`, `status`.

## Findings

Only if at least one rule is configured. Asset: the asset (IP or name).

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `exposure` | `geo/asn` | `severity` of the config (default `medium`) | At least one IP of the asset is in a disallowed country, announced by a disallowed ASN or by no ASN |

- `title`: `<asset> outside the expected countries or ASNs`;
- `detail`: the out-of-rule IPs with the reason (`paese CN non ammesso`, `ASN
  AS64500 non ammesso`, `nessun ASN annuncia l'indirizzo`);
- `evidence`: `networks` (per IP: `ip`, `asn`, `holder`, `prefix`,
  `country`, `reason`) and `allowed` (the rule).

An asset with several out-of-rule IPs gives a single finding. An IP with an unknown country
does not violate the rule on the country (`status: unknown-country`).

Removing the rule closes the open `exposure` findings at the next run: the
check has been done and finds nothing.

The input findings pass through unchanged. The pass-through rules are in
[kev-check: Finding pass-through and ownership](kev-check.md#passaggio-dei-finding-e-proprietà).

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Who hosts my public addresses

```json
{"max_assets": 100}
```

An inventory: a [csv](../PLUGINS.md) node in `table` mode, with a
`host` column, passes the whole list on the `assets` port in one go. The
table shows for every asset and IP the ASN, the holder of the network, the
prefix and the country. Without rules no finding is born.

```
csv (mode: table, colonna host) ──out──▶ asn-lookup (assets)
```

### Alert for servers outside Europe

```json
{"allowed_countries": ["IT", "DE", "FR", "NL", "IE"], "country_source": "geo", "severity": "high"}
```

[subdomain-enum](subdomain-enum.md) sends one subdomain at a time;
`asn-lookup` resolves it and checks where its IPs are geolocated. An IP
outside the allowed countries opens an `exposure` `high` finding, which comes out also
on the `matched` port: that port emits only if there is something, so
`notify` runs only when needed.

```
subdomain-enum ──subdomain──▶ asn-lookup ──matched──▶ notify (porta findings)
```

With `geo` it counts where the server is; with the default `rir` it would count where the
block of addresses is registered (see Limits).

### Only the networks of authorized providers

```json
{"allowed_asns": [64500, 64501], "severity": "medium"}
```

The assets arrive from the findings of [nmap-scan](nmap-scan.md) on the
`findings` port: every IP must be announced by one of the ASNs of the providers
under contract. The scan findings pass through unchanged, with in addition
the `exposure` ones for the hosts on unexpected networks, and
[markdown-report](markdown-report.md) makes a single report of them.

```
nmap-scan ──findings──▶ asn-lookup ──findings──▶ markdown-report
```

## Limits

- The RIR country is that of the registration of the block, not where the
  server is: a block registered in Ireland can be used anywhere. `geo`
  uses MaxMind GeoLite geolocation, closer to the physical location
  but less reliable for anycast and cloud blocks.
- An IP with no ASN (not announced) with a rule on the ASNs violates the rule.
- RIPEstat asks not to exceed 8 concurrent requests. The plugin makes them
  one at a time, at most 4 per second, shared across runs. Each
  IP costs 2 requests, plus one per ASN not in cache: 50 assets require
  at least 25 seconds. Responses of at most 1 MiB.
- If a request fails the check is incomplete: `findings` is absent and the
  input findings come out on `unchecked`.
- The exact shape of the `rir-stats-country` and `maxmind-geo-lite` responses has
  been verified only against the documentation: the tests use a fake server.

## Security

- No traffic reaches the target: only the IP goes to RIPEstat, and never a non-public
  IP.
- The HTTP requests and the DNS queries go through `netguard`: cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`. Redirects to another host are rejected.
- `ASN_LOOKUP_RIPESTAT_URL` replaces the API base. It exists for the tests and
  is not in the node config, so whoever modifies a workflow cannot
  hijack the requests.

## Related plugins

- [dnsbl-check](dnsbl-check.md), [threat-intel](threat-intel.md),
  [shodan-host](shodan-host.md): reputation and exposure of the same
  assets, with the same inputs.
- [subdomain-enum](subdomain-enum.md): to discover the assets to check.
- [risk-score](risk-score.md), [markdown-report](markdown-report.md): to
  order the findings and make a report of them.
