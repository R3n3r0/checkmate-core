# dns-mail

Category `scan`, binary `dns-mail` (`plugins/dnsmail`), subprocess runtime.
Requires no system commands: a base rootfs is enough. Without a `resolver` in
the configuration, the rootfs needs `/etc/resolv.conf`.

## What it checks

It queries the domain's DNS and checks:

- **MX**: presence. A null MX (`.`, RFC 7505) counts as "the domain does not
  receive mail" and is not a problem;
- **SPF**: exactly one `v=spf1` record, terminated by `-all` or `~all`
  (or delegated with `redirect=`), and no more than 10 DNS lookups;
- **DMARC** on `_dmarc.<domain>`: presence, a single record, policy `p`.
  If the domain has no record, parent domains are walked up as in the
  DMARCbis tree search. For a subdomain the parent's `sp` applies,
  if present, otherwise its `p`;
- **CAA**: presence, walking up the parent domains as CAs do (RFC 8659);
- **MTA-STS**: the TXT `_mta-sts.<domain>` with `v=STSv1`. Checked only if
  the domain receives mail.

Queries go to the system resolver or to the one indicated in `resolver`. The
indicated resolver is a destination chosen by whoever writes the workflow, so
the connection (UDP and TCP) goes through `netguard`. A resolver that netguard
does not allow is rejected at validation time.

`net.Resolver` does not know about CAA records: the CAA query is built by hand
(`golang.org/x/net/dns/dnsmessage`), over UDP with EDNS0, and retried over TCP
if the response is truncated.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `domain` | string | — | Domain. Also accepts a URL (`https://www.example.com/`) or an email address (`info@example.com`), from which the domain is derived. Empty = from the upstream node |
| `domain_path` | string | — | Field to read the domain from if an object arrives as input |
| `resolver` | string | system resolver | `ip:port` or just `ip` (port 53), e.g. `192.0.2.53:53` or `[2001:db8::53]:53`. Hostnames are not allowed |
| `timeout_ms` | integer | 10000 | Timeout for the whole check, all queries included. Maximum 120000 |

The domain is lowercased and stripped of a trailing dot. It must have at least
two labels and cannot be an IP address.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `domain` | `any` | Domain to check (string or object, see `domain_path`) |
| output `result` | `dnsmailresult` | Full result, always emitted |
| output `findings` | `findings` | `dns-mail` finding |

`result` contains these fields:

- `domain`, `resolver`;
- `mx`, i.e. the list of `{host, pref}`;
- `spf` (the records found), `spf_all`, `spf_lookups`;
- `dmarc`, `dmarc_policy`, `dmarc_inherited_from`;
- `caa`, i.e. the list of `{flag, tag, value}`, and `caa_inherited_from`;
- `caa_error`, if the CAA check was not possible;
- `mta_sts`;
- `complete`, `errors`, `findings`.

An "absent record" (NXDOMAIN or empty response) is a result. A DNS **error**
(timeout, SERVFAIL, netguard block) is a different thing: the picture is
incomplete, `complete` is `false`, `errors` reports the failed lookups and
the `findings` output is not emitted. Otherwise a record that did not arrive
would look missing, or the host would close findings that are still valid.

The UI is a table with the columns `check`, `ok`, `severity`, `detail`.

## Findings

Kind always `dns-mail`, asset the domain.

| Key | Severity | Meaning |
|---|---|---|
| `mx` | `info` | No MX: senders fall back to the A record. If the domain does not receive mail, a null MX is preferable |
| `spf` | `medium` | No SPF record |
| `spf` | `medium` | Multiple `v=spf1` records: evaluation yields permerror |
| `spf-all` | `high` | `+all` (or `all` with no qualifier): any server is authorized |
| `spf-all` | `medium` | `?all` (neutral) |
| `spf-all` | `medium` | No `all` and no `redirect=` |
| `spf-lookups` | `medium` | More than 10 DNS lookups (estimate, see Limits) |
| `dmarc` | `medium` | DMARC absent on the domain and its parents |
| `dmarc` | `medium` | Multiple DMARC records on the same name |
| `dmarc` | `medium` | `p=none`: monitoring only |
| `dmarc` | `medium` | `p` tag missing or invalid |
| `dmarc` | `low` | `p=quarantine` or `p=reject` with `pct` below 100 |
| `caa` | `info` | No CAA record on the domain and its parents |
| `mta-sts` | `info` | MTA-STS absent (or multiple records), on a domain that receives mail |

`spf-all` and `spf-lookups` are evaluated only if there is exactly one SPF
record.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Antispoofing protection of a domain

```json
{"domain": "example.com"}
```

Periodic check of a domain with the system resolver. The table has one row
per check, including those that passed.
[markdown-report](markdown-report.md) summarizes the findings (SPF without
`-all`, DMARC with `p=none`...) and `notify` delivers the report.

```
dns-mail ──findings──▶ markdown-report ──report──▶ notify
```

### Domains from a list of email addresses

```json
{"domain_path": "email", "resolver": "192.0.2.53:53"}
```

A [csv](../PLUGINS.md) node with an `email` column iterates row by row:
`dns-mail` derives the domain from the address and queries the indicated
resolver instead of the system one. `collect` gathers the results into a
single report. As a complete flow:

```json
{
  "name": "posta dei domini",
  "nodes": [
    {"key": "elenco", "name": "Contatti", "plugin_id": "csv@subprocess",
     "config": {"text": "email\ninfo@example.com\nsupporto@example.org\n"}},
    {"key": "dns", "name": "DNS posta", "plugin_id": "dns-mail@subprocess",
     "config": {"domain_path": "email", "resolver": "192.0.2.53:53"}}
  ],
  "edges": [
    {"from_key": "elenco", "from_port": "out", "to_key": "dns", "to_port": "domain"}
  ]
}
```

```
csv (email column) ──out──▶ dns-mail ──findings──▶ collect ──▶ markdown-report
```

### Subdomain that sends newsletters

```json
{"domain": "https://news.example.com/", "timeout_ms": 20000}
```

`domain` also accepts a URL, from which the name is taken
(`news.example.com`). If the subdomain has no DMARC record of its own, the
parent's applies, with its `sp` if present: `result.dmarc_inherited_from`
says where it comes from. The 20-second timeout leaves room for an SPF with
many `include`s to follow.

```
dns-mail ──findings──▶ markdown-report
```

## Limits

- **The SPF lookup count is approximate.** `include`, `a`, `mx`, `ptr`,
  `exists` and `redirect` count one each, and `include`/`redirect` are
  followed recursively. However:
  - macros (`%{...}`) are not expanded;
  - "empty" lookups (RFC 7208, 4.6.4) and the limit of 10 names for `mx` and
    `ptr` are not counted;
  - an `include` that does not resolve is counted but not followed;
  - the count stops beyond 20 queries or 10 levels.

  The notes on the approximations end up in the finding's evidence.
- DKIM is not checked: selectors cannot be enumerated from DNS.
- MTA-STS: only the TXT record is checked, not the policy at
  `https://mta-sts.<domain>/.well-known/mta-sts.txt`. TLS-RPT is not checked.
- The DMARC search over parents stops at the second-level domain: without a
  Public Suffix List, for suffixes like `co.uk` it also queries
  `_dmarc.co.uk`.
- CAA: without `resolver` the query goes to the first `nameserver` in
  `/etc/resolv.conf`. Where the file does not exist (e.g. Windows) the CAA
  check is skipped and the reason ends up in `caa_error`. In that case there
  is no finding and the picture stays complete.
- With the system resolver, queries do not go through netguard: the resolver
  is chosen by the operator, not by whoever writes the workflow.
- DNSSEC is not validated: the plugin trusts the resolver.
- Internationalized names must be passed already in punycode (`xn--...`).

## Security

- It only makes DNS queries through the resolver: no connections to the
  domain's mail or web servers, not even for the MTA-STS policy.
- A `resolver` indicated in configuration is reached through `netguard`:
  cloud metadata and link-local are always rejected, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`. A resolver that is not allowed is a validation
  error.
- Errors on a URL do not report it in full: it may contain credentials.

## Related plugins

- [smtp-check](smtp-check.md): the mail server (STARTTLS, open relay).
- [dnsbl-check](dnsbl-check.md): whether the mail servers' IPs are in the
  blocklists.
- [rdap-domain](rdap-domain.md): registration, expiry and DNSSEC of the same
  domain.
- [tls-check](tls-check.md): the certificate of the domain's HTTPS services.
