# subdomain-enum

Category `scan`, binary `subdomain-enum` (`plugins/subdomains`), subprocess
runtime. It needs no system commands or API keys: a base rootfs with the CA
certificates is enough, because crt.sh is over https.

## What it does

**Passive** enumeration of subdomains from Certificate Transparency logs, via
crt.sh (`https://crt.sh/?q=%25.<domain>&output=json`). Every public
certificate issued for a name makes it known, even if that name is in no
public DNS. No traffic reaches the target, except the optional DNS
resolution.

- The domain is validated strictly: DNS labels, at least one dot, no IP or
  wildcard. It is lowercased, with no trailing dot.
- The names from `name_value` and `common_name` are lowercased, without `*.`
  or a trailing dot. Only the valid hostnames that are the domain itself or
  end with `.<domain>` are kept: so emails, other domains and names like
  `evil-example.com` are dropped.
- The names are deduplicated and sorted, with the certificate count, the
  first `not_before`, the last `not_after` and its issuer.
- With `resolve`, each name is resolved with the system resolver, with a
  concurrency limit and 5 seconds per name (at most 16 addresses). Names that
  do not resolve are kept, with `resolved: false`.

The UI is a table with the columns `name`, `resolved`, `addresses`,
`certificates`, `last_not_after`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `domain` | string | — | e.g. `example.com`. Empty = taken from the `domain` port |
| `domain_path` | string | — | Field to read it from if an object arrives on the input |
| `resolve` | boolean | false | Resolves each name |
| `concurrency` | integer | 10 | 1–50 resolutions in parallel |
| `max_results` | integer | 500 | 1–1000, the engine's iteration limit. Names beyond it are discarded, with a warning |
| `exclude_expired` | boolean | false | Ignores expired certificates (`exclude=expired` on crt.sh) |
| `iterate` | boolean | true | One downstream iteration per subdomain |
| `timeout_ms` | integer | 60000 | For the whole execution, maximum 120000 |

Out-of-range values and invalid domains are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `domain` | `any` | Domain (string or object, see `domain_path`) |
| output `subdomain` | `host` | With `iterate` on: the name of the current iteration (string) |
| output `subdomains` | `any` | All names: `name`, `certificates`, `first_seen`, `last_not_after`, `issuer`, and with `resolve` also `resolved` and `addresses` |
| output `count` | `number` | Number of subdomains |
| output `findings` | `findings` | One finding per name |

With `iterate` on, the engine runs the downstream nodes once per name, and
only the `subdomain` port reaches downstream. The findings are recorded by
the node's result all the same. To pass the whole lists downstream
(`subdomains`, `findings`), set `iterate: false`.

The name arrives as a string, so [nmap-scan](nmap-scan.md),
[tls-check](tls-check.md), [ssh-audit](ssh-audit.md), [reach](reach.md) and
the plugins with an `assets` input ([dnsbl-check](dnsbl-check.md),
[asn-lookup](asn-lookup.md), [threat-intel](threat-intel.md)) use it without
`host_path`.

## Findings

Asset: the queried domain.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `subdomain` | the name, e.g. `api.example.com` | `info` | Name present in the Certificate Transparency logs |

`evidence`: `source`, `certificates`, `first_seen`, `last_not_after`, and
with `resolve` also `resolved` and `addresses`. `references`: the lookup of
the name on crt.sh.

Compared against the previous run, the findings surface the new subdomains:
that is the main use of this plugin in a continuous scan.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### New subdomains to keep an eye on

```json
{"domain": "example.com", "exclude_expired": true, "iterate": false}
```

Only the names with a still-valid certificate, passed downstream all
together. Each name is a `subdomain` `info` finding: a subdomain never seen
before shows up as a new finding compared to the previous run.
[markdown-report](markdown-report.md) summarizes them.

```
subdomain-enum (iterate: false) ──findings──▶ markdown-report
```

### TLS certificates of each subdomain

```json
{"domain": "example.com", "exclude_expired": true, "max_results": 200}
```

Each name goes on its own to [tls-check](tls-check.md), which checks its
certificate, expiry and TLS versions; `collect` gathers the results of all
iterations into a single report.

```
subdomain-enum ──subdomain──▶ tls-check (host) ──findings──▶ collect ──▶ markdown-report
```

### Ports and services of the subdomains

```json
{"domain": "example.com", "resolve": true, "concurrency": 20, "max_results": 100}
```

With `resolve` the table says which names still exist in DNS and with which
addresses. All names pass downstream anyway, even the ones that do not
resolve: [nmap-scan](nmap-scan.md) and [cve-lookup](cve-lookup.md) run once
per name. The limit of 100 names keeps the duration in check, because each
iteration is a scan.

```
subdomain-enum ──subdomain──▶ nmap-scan ──result──▶ cve-lookup ──findings──▶ collect ──▶ markdown-report
```

## Limits

- crt.sh is a free and often overloaded service: a 502/503 or a timeout makes
  the node fail. It should be retried later.
- For very large domains the response may exceed 32 MiB: the plugin keeps
  what it read up to the cap and flags it in `warnings`.
- CT logs contain only the names that have had a public certificate: internal
  names, or ones covered only by a wildcard, do not appear. A wildcard
  `*.example.com` becomes `example.com`.
- A name that does not resolve is not necessarily decommissioned: it may
  exist only in an internal DNS.
- The `subdomains` port has the names in the `name` field: the plugins with
  an `assets` input do not read it, so with `iterate: false` they must be
  wired to the `subdomain` port of a node with `iterate` on.

## Security

- No traffic reaches the target: only crt.sh is queried. With `resolve`, the
  queries go to the system resolver.
- The request to crt.sh goes through `netguard`: cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`.
- `SUBDOMAINS_CRTSH_URL` replaces the crt.sh URL. It exists for the tests and
  is not in the node config.

## Related plugins

- [tls-check](tls-check.md), [nmap-scan](nmap-scan.md),
  [http-headers](http-headers.md): to check the services of the names found.
- [dnsbl-check](dnsbl-check.md), [threat-intel](threat-intel.md),
  [asn-lookup](asn-lookup.md): reputation and network of the names found.
- [rdap-domain](rdap-domain.md), [dns-mail](dns-mail.md): the registration
  and mail records of the domain.
