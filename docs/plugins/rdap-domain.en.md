# rdap-domain

Category `scan`, binary `rdap-domain` (`plugins/rdapdomain`), subprocess
runtime. It needs no system commands: a base rootfs with the CA certificates
is enough, since RDAP servers use https.

## What it checks

It reads a domain's registration via RDAP (RFC 9082/9083), the structured
successor to WHOIS:

- registrar (name from the jCard and IANA Registrar ID);
- creation, last-update and expiry dates;
- EPP statuses (`clientTransferProhibited`, `serverHold`, `pendingDelete`...);
- nameservers;
- DNSSEC (`secureDNS.delegationSigned`).

The registry's RDAP server is found with the **IANA bootstrap**
(`https://data.iana.org/rdap/dns.json`, RFC 9224): the entry with the longest
suffix is chosen, preferring https URLs. The bootstrap is kept in memory in
the plugin process for 24 hours; if the refresh fails, the stale copy keeps
being used. Then `GET <server>/domain/<domain>` is requested.

**The queried domain.** The name is validated (labels of 1–63 characters
`a-z`, `0-9`, `-`, at least two labels, an alphabetic TLD or `xn--`, at most
253 characters; no URLs, IPs, ports, underscores) and IDNs are turned into
punycode. A subdomain is reduced to the registered domain: the longest ICANN
public suffix from the Public Suffix List, plus one label
(`shop.example.co.uk` → `example.co.uk`). The list's private suffixes
(`github.io`, `blogspot.com`) do not count: for the registry
`utente.github.io` is `github.io`.

Requests go through `netguard` (at most 5 redirects, cloud metadata and
link-local blocked). A bootstrap of at most 4 MiB, an RDAP response of at most
1 MiB: beyond that, it is an error.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `domain` | string | — | Domain to check. Empty = from the `domain` port |
| `domain_path` | string | — | Field to read it from when the input is an object |
| `warn_days` | integer | 30 | Days before expiry from which `expiry` becomes `medium`, 1–365 |
| `timeout_ms` | integer | 30000 | For the whole run, maximum 120000 |

Unknown fields, out-of-range values and invalid domains are rejected with an
error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `domain` | `any` | Domain (string or object, see `domain_path`) |
| output `result` | `rdapdomain` | Full result, always emitted |
| output `findings` | `findings` | `domain` findings |

`result` contains `domain` (the registered domain), `queried` (the name given,
if different), `rdap_server` (scheme and host), `found`, `registrar`,
`registrar_iana_id`, `created`, `updated`, `expires`, `days_to_expiry`,
`status` (as the registry reports them), `status_epp` (in EPP form, sorted),
`nameservers` (lowercased, sorted, at most 20), `dnssec` (`true`, `false` or
`null` if not declared), `findings` and `error`.

**When the `findings` output is absent.** If the bootstrap cannot be
downloaded, the TLD has no RDAP server, or the registry responds with an error
other than 404 (429, 5xx, invalid JSON, a response over the limit), the node
does not fail: `result` reports `error` and `findings` is not emitted. A 404,
on the other hand, is a result: the domain is not registered.

The UI is a table with the columns `check`, `value`, `severity`, `detail`.

## Findings

Asset: the registered domain, lowercased and in punycode.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `domain` | `expiry` | `high` | Expired, being deleted (`pendingDelete`, `redemptionPeriod`) or not found in the registry (404) |
| `domain` | `expiry` | `medium` | Expires within `warn_days` days |
| `domain` | `expiry` | `info` | A more distant expiry, or one not published by the registry |
| `domain` | `dnssec` | `low` | `delegationSigned: false` |
| `domain` | `dnssec` | `info` | The registry does not declare `secureDNS.delegationSigned` |
| `domain` | `transfer-lock` | `low` | Neither `clientTransferProhibited` nor `serverTransferProhibited` |

`expiry` is **always** emitted, even when everything is in order: the title
contains the expiry date (`Dominio example.com in scadenza il 2027-03-04`), so
that a renewal shows up as a "changed" finding and does not go unnoticed. The
days remaining live only in `result`, not in the finding, so as not to change
it on every run. Evidence of `expiry`: `expires`, `created`, `registrar`.

A domain signed with DNSSEC and with the transfer lock active produces only
`expiry`.

## Examples

The same examples as the manifest: in the console, the plugin detail view lets
you apply its config to the node.

### Expiry of the company domain

```json
{"domain": "example.com", "warn_days": 60}
```

A periodic check of a domain. `expiry` is always emitted: `info` while expiry
is far off, `medium` in the last 60 days, `high` once the domain is expired or
being deleted. The table reports registrar, dates, statuses, nameservers and
DNSSEC; [markdown-report](markdown-report.md) summarizes the findings by
severity and `notify` delivers the report.

```
rdap-domain ──findings──▶ markdown-report ──report──▶ notify
```

### Expiry dates of a list of domains

```json
{"domain_path": "domain", "warn_days": 45}
```

A [csv](../PLUGINS.md) node with a `domain` column iterates row by row, so
`rdap-domain` runs once per domain, reading the name from the `domain` field;
`collect` gathers the results and [markdown-report](markdown-report.md) turns
them into a single report.

```
csv (colonna domain) ──out──▶ rdap-domain ──findings──▶ collect ──▶ markdown-report
```

### From a site's name to the registered domain

```json
{"timeout_ms": 60000}
```

A `constant` node with `value: "www.example.com"` sends the site's name: the
plugin reduces it to the registered domain (`example.com`, reported in
`result.domain`, with the original name in `queried`) and queries its
registry. The 60-second timeout helps with slow registries; the findings end
up in the report.

```
constant (www.example.com) ──out──▶ rdap-domain ──findings──▶ markdown-report
```

## Limitations

- Only the registry is queried (thin/thick depending on the TLD), not the
  registrar's RDAP server listed in the response links: for TLDs where the
  registry publishes little data, registrar and statuses may be missing.
- Several ccTLDs do not offer RDAP or are not in the IANA bootstrap (e.g.
  `.de`): for them the node reports an error and no findings.
- Some registries do not publish the expiry or the statuses: `expiry` becomes
  `info` "not published" and `transfer-lock` may be a false positive (the
  detail flags this when there are no statuses).
- The Public Suffix List is the one compiled with `golang.org/x/net`: a
  recently added suffix may not be recognized.
- The bootstrap cache lives in the plugin process: it is lost on every
  restart, and it is not shared between plugins.
- Registry rate limits: many domains of the same TLD in quick succession may
  receive a 429. In that run, no findings are emitted.

## Security

- No traffic reaches the domain: only the IANA bootstrap and the registry's
  RDAP server are queried.
- Requests go through `netguard` (at most 5 redirects): cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`.
- The RDAP server is not configurable from the node: the IANA bootstrap
  chooses it (see below).

## Environment variables

`RDAP_DOMAIN_BOOTSTRAP_URL` overrides the URL of the IANA bootstrap (the whole
`dns.json` file) and exists for tests: it is not in the node config, where it
would allow pointing at any RDAP server. It must be listed in
`PLUGIN_ENV_ALLOW`. `NETGUARD_BLOCK_PRIVATE` works as it does for the other
network plugins.

## Related plugins

- [dns-mail](dns-mail.md): the DNS mail and certificate records of the same
  domain.
- [subdomain-enum](subdomain-enum.md): the domain's known subdomains.
- [tls-check](tls-check.md): certificate expiry, the other deadline not to
  miss.
- [markdown-report](markdown-report.md): to turn it into a report.
