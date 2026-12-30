# dnsbl-check

Category `scan`, binary `dnsbl-check` (`plugins/dnsbl`), subprocess
runtime. Requires no system commands and no API keys: a base rootfs and a
DNS resolver that the lists accept are enough (see
[Spamhaus and public resolvers](#spamhaus-e-i-resolver-pubblici)).

## What it does

It checks IPs and domains against **DNSBL** (DNS blocklist) lists. For the IP
`192.0.2.1` and the list `zen.spamhaus.org` it resolves
`1.2.0.192.zen.spamhaus.org`: a `127.0.0.x` response means "listed",
NXDOMAIN "not listed".

- **IPv4**: octets reversed.
- **IPv6**: nibble format, i.e. the 32 hexadecimal digits reversed and
  separated by dots (`2001:db8::1` →
  `1.0.0.0.….8.b.d.0.1.0.0.2.<list>`).
- **Domains**: by name on the domain lists (`bad.example.dbl.spamhaus.org`).

DNS queries go through a pure Go `net.Resolver` that connects to the system
DNS servers through the netguard Dialer. Non-public IPs (private networks,
loopback, CGNAT, link-local) are never sent to the lists: skipped, and
reported in `summary.skipped`.

## Input

| Port | Type | Content |
|---|---|---|
| `assets` | `any` | IPs or domains: a string (also multiple values separated by commas or spaces), a list, objects with a `host`, `ip`, `asset`, `domain` or `address` field, the `result` of nmap-scan |
| `findings` | `findings` | Findings to take the assets from (the `asset` field; from a URL the host is taken). They pass downstream unchanged |

At least one of the two is required.

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `ip_lists` | list of strings | `zen.spamhaus.org`, `bl.spamcop.net`, `b.barracudacentral.org` | Maximum 20. An explicit empty list (`[]`) turns off the IP check |
| `domain_lists` | list of strings | `dbl.spamhaus.org` | Maximum 20. `[]` turns off the domain check |
| `resolve_hostnames` | boolean | false | For assets that are names, also checks up to 4 of their IPs on the IP lists |
| `max_assets` | integer | 100 | 1–1000. Beyond, error |
| `concurrency` | integer | 8 | 1–32 queries in parallel |
| `query_timeout_ms` | integer | 3000 | 1–10000 per query |
| `timeout_ms` | integer | 120000 | Maximum 120000 |

## Response codes

| List | Code | Meaning | Severity |
|---|---|---|---|
| `zen.spamhaus.org` | `127.0.0.2` | SBL: verified spam source | high |
| | `127.0.0.3` | SBL CSS: low-volume spam | medium |
| | `127.0.0.4`–`.7` | XBL: compromised or infected host | high |
| | `127.0.0.9` | DROP: hijacked or criminal network | high |
| | `127.0.0.10`, `.11` | PBL: range for end users, not for mail servers | medium |
| `dbl.spamhaus.org` | `127.0.1.2` | spam domain | medium |
| | `127.0.1.4`, `.5`, `.6` | phishing, malware, botnet C&C | high |
| | `127.0.1.102`, `.103` | abused legitimate domain (spam, redirector) | medium |
| | `127.0.1.104`–`.106` | abused legitimate domain (phishing, malware, C&C) | high |
| Other lists | `127.0.0.2`–`127.255.255.254` | listed | medium |

With multiple codes, the highest severity wins. The lists named
`*.zen.dq.spamhaus.net` and `*.dbl.dq.spamhaus.net` (Data Query Service with
a key in the name) use the same tables.

**Errors, never "listed":**

| Response | Meaning |
|---|---|
| `127.255.255.252` | Spamhaus: typo in the zone |
| `127.255.255.254` | Spamhaus: query from a public or open resolver, refused |
| `127.255.255.255` | Spamhaus: too many queries |
| other `127.255.255.x` | list error code |
| `127.0.1.255` on a Spamhaus list | the DBL does not accept queries for IPs |
| `127.0.0.1` | not a listing code |
| an address outside `127.0.0.0/8` | not a DNSBL response: usually a resolver that rewrites NXDOMAIN |

These outcomes, like a timeout or a SERVFAIL, make the check **incomplete**:
the `result` row has `status` `refused` or `error`, and the `findings` output
is missing.

## Outputs

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | The input findings plus the `reputation` findings. Absent if a query failed or was refused |
| `matched` | `findings` | Only the `reputation` findings, emitted only if there is at least one |
| `unchecked` | `findings` | The input findings unchanged, only when `findings` is missing |
| `result` | `any` | One row per asset, IP and list: `asset`, `query` (IP or domain queried), `list`, `status` (`listed`, `not-listed`, `refused`, `error`), `codes`, `severity`, `meaning`, `error` |
| `summary` | `any` | `assets`, `invalid`, `skipped`, `queries`, `listed`, `not_listed`, `refused`, `errors`, `ip_lists`, `domain_lists`, `source_ok`, `warnings` |

## Findings

- `kind`: `reputation`
- `key`: `dnsbl/<list>` (`dnsbl/zen.spamhaus.org`)
- `asset`: the IP or domain in canonical form (normalized IP, lowercased
  domain without trailing dot). For a name with `resolve_hostnames`, the
  name. The listed IPs are in `evidence.ips`
- `severity`: from the table, medium or high
- `title`: `<asset> listed in DNSBL <list>`
- `evidence`: `list`, `codes`, `meaning`, `ips`
- `references`: `https://check.spamhaus.org/` for the Spamhaus lists

Input findings pass through unchanged. The passthrough rules are in
[kev-check: Finding passthrough and ownership](kev-check.md#passaggio-dei-finding-e-proprietà).
A `reputation` finding resolves when a complete run no longer finds it,
i.e. when the asset has been removed from the list.

## Spamhaus and public resolvers

Spamhaus refuses queries that arrive from public resolvers (8.8.8.8, 1.1.1.1,
9.9.9.9) and from high volumes without registration: it responds
`127.255.255.254` or `127.255.255.255`. If the host uses one of those
resolvers, **every run is incomplete** and `findings` never comes out. The
solutions:

- a recursive resolver of your own (unbound, bind) on the machine or in the
  network;
- Spamhaus's Data Query Service (free under certain thresholds), with the
  list `<key>.zen.dq.spamhaus.net`. The key ends up in the query name and
  therefore in the node's config, which is stored in cleartext: consider
  whether that is acceptable;
- removing the Spamhaus lists from `ip_lists` and `domain_lists`.

`b.barracudacentral.org` requires free registration of the resolver's IP with
Barracuda. Without it, it may not respond: queries time out and the check is
incomplete.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Reputation of mail servers

```json
{"ip_lists": ["zen.spamhaus.org", "bl.spamcop.net"], "domain_lists": [], "resolve_hostnames": true}
```

A [csv](../PLUGINS.md) node with a `host` column (`mail.example.com`,
`mx2.example.com`) sends the mail servers one at a time to the `assets`
port. With `resolve_hostnames` each name is resolved and up to 4 of its IPs
are checked on Spamhaus ZEN and SpamCop; `domain_lists: []` turns off the
name check on the DBL. A listed IP opens a `reputation` finding that also
comes out on `matched`, and only then does `notify` run.

```
csv (host column) ──out──▶ dnsbl-check (assets) ──matched──▶ notify (findings port)
```

### Subdomains in phishing and malware lists

```json
{"ip_lists": [], "domain_lists": ["dbl.spamhaus.org"]}
```

[subdomain-enum](subdomain-enum.md) sends one subdomain at a time, and
`dnsbl-check` queries only the Spamhaus DBL: domains used for spam,
phishing, malware or botnet C&C, including legitimate but abused ones. The
table has one row per name, with `meaning` when it is listed.

```
subdomain-enum ──subdomain──▶ dnsbl-check (assets) ──matched──▶ notify (findings port)
```

### Reputation of the hosts from a scan

```json
{"concurrency": 4, "query_timeout_ms": 5000}
```

The assets arrive from the [nmap-scan](nmap-scan.md) findings on the
`findings` port, and are checked against the default lists with fewer queries
in parallel and more time for each, useful with a slow resolver. The scan's
findings pass through unchanged, with the `reputation` ones added, toward
[markdown-report](markdown-report.md).

```
nmap-scan ──findings──▶ dnsbl-check ──findings──▶ markdown-report
```

## Limits

- The lists have no API key: the plugin has no `api_key_env`.
- No reading of the TXT records with the reason for the listing.
- The PBL lists ranges of addresses for end users: for a mail server that is
  a problem, for a web server it is not. The severity is medium.
- Domains are queried with the name as is (`www.example.com` →
  `www.example.com.dbl.spamhaus.org`): which level of the name turns out to
  be listed depends on the list.

## Security

- No traffic reaches the target: the queries go only to the DNS servers, and
  the queried name reveals to the list the IP or domain being checked.
- Non-public IPs are never sent to the lists.
- Connections to the DNS servers go through `netguard`: cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`.
- With Spamhaus's Data Query Service the key is in the list name, and
  therefore in the node's config, stored in cleartext.

## Related plugins

- [asn-lookup](asn-lookup.md), [threat-intel](threat-intel.md),
  [shodan-host](shodan-host.md): network, threats and exposure of the same
  assets, with the same inputs.
- [smtp-check](smtp-check.md) and [dns-mail](dns-mail.md): the configuration
  of the mail servers and mail records.
- [subdomain-enum](subdomain-enum.md): to discover the names to check.
