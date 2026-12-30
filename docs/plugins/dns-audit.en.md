# dns-audit

Category `scan`, binary `dns-audit` (`plugins/dnsaudit`), subprocess runtime.
Requires no system commands: a base rootfs is enough. Without a `resolver` in
the configuration, the rootfs needs `/etc/resolv.conf`.

## What it does

Finds a domain's authoritative nameservers (the apex of a zone) and queries
them directly, one by one.

First of all it checks that the scanner's network does not intercept DNS. Some
routers, VPNs and firewalls with a "DNS proxy" answer every query on port 53
themselves, whatever the destination address: the domain's nameservers would
all look lame, or without AXFR, or with broken DNSSEC. The plugin sends a query
to `192.0.2.53`, an address of the TEST-NET-1 documentation range (RFC 5737)
that does not exist on the Internet. If a response arrives, the network is
intercepting: `result.dns_intercepted` is `true`, no other check runs, the
picture is incomplete and the `findings` output is not emitted. Run it from a
different network.

The checks:

- **delegation** (`delegation`): every nameserver listed in the NS must respond
  with authority (AA flag and zone SOA). A nameserver that responds without
  authority or with REFUSED/SERVFAIL, that does not respond at all, or whose
  name has no addresses is a *lame delegation*. A single nameserver, and
  nameservers all in the same network (same IPv4 /24 or IPv6 /48, without
  consulting the ASN), are also flagged;
- **zone transfer** (`axfr`): an AXFR request over TCP to each authoritative
  nameserver. If the server sends the zone, the plugin counts the records (up
  to `axfr_max_records`) and keeps at most five sample names; the rest is
  neither stored nor reported;
- **open recursive resolver** (`open-resolver`): each nameserver is asked, with
  the RD bit, for the address of a name in another zone (`probe_name`, default
  `example.com`, `example.net` if the domain is `example.com`). If it responds
  with RA and an answer, it resolves for anyone;
- **wildcard** (`wildcard`): the first authoritative nameserver is asked for a
  random name (`checkmate-<16 hex digits>.<domain>`). If it resolves (A, AAAA
  or CNAME), the zone has a wildcard;
- **DNSSEC** (`dnssec`): the DS at the parent (from the resolver), the DNSKEYs
  and the RRSIG signatures of the DNSKEY and the SOA (from the first
  authoritative nameserver, with the DO bit). It verifies that the DS matches a
  DNSKEY (digest and key tag), that the signatures verify cryptographically
  with the zone's keys, that they are within their validity period and that
  they do not expire within `rrsig_warn_hours`.

The "service" queries (the domain's NS, the nameservers' addresses, the DS) go
to the system resolver or to the one in `resolver`; the verification queries go
to the nameservers, on port 53. Truncated UDP responses are retried over TCP.
The queries use `github.com/miekg/dns`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `domain` | string | — | Zone apex. Also accepts a URL or an email address, from which the domain is derived. Empty = from the upstream node |
| `domain_path` | string | — | Field to read the domain from if an object arrives on input |
| `resolver` | string | system resolver | `ip:port` or just `ip` (port 53) of the resolver for the service queries. Hostnames are not allowed |
| `checks` | list | all | Among `delegation`, `axfr`, `open-resolver`, `wildcard`, `dnssec` |
| `probe_name` | string | `example.com` | Name outside the domain used for the recursion test. A name inside the domain is an error |
| `max_nameservers` | integer | 8 | Nameservers checked, in alphabetical order. Maximum 16 |
| `axfr_max_records` | integer | 100000 | Beyond this, the count of a granted transfer stops (`truncated`). Maximum 1000000 |
| `rrsig_warn_hours` | integer | 24 | A signature that expires within these hours is "expiring". Maximum 1440 (60 days) |
| `query_timeout_ms` | integer | 3000 | Timeout of each query. An AXFR can last up to four times as long. Maximum 10000 |
| `timeout_ms` | integer | 60000 | Timeout of the entire audit. Maximum 120000 |

For each nameserver up to four addresses (A and AAAA) are tried, until one
responds with authority.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `domain` | `any` | Domain to check (string or object, see `domain_path`) |
| output `result` | `dnsauditresult` | Full outcome, always emitted |
| output `findings` | `findings` | `dns-audit` findings |

`result` contains:

- `domain`, `resolver` (if given), `ns_total` and `ns_truncated`;
- `nameservers`: a list of `{name, addresses, status, reason}`, with `status`
  among `authoritative`, `lame`, `unreachable` and `unresolved`;
- `axfr`: a list of `{nameserver, server, allowed, reason}` and, if granted,
  `records`, `truncated`, `sample`;
- `open_resolver`: a list of `{nameserver, server, open}`;
- `wildcard`: `true` or `false`;
- `dnssec`: `{enabled, ds, dnskey, signature_expires}`;
- `dns_intercepted`: `true` if the network responds in place of the nameservers
  (above); then there is only this, with `complete` at `false`;
- `complete`, `errors`, `findings`.

An error that prevents drawing conclusions (the resolver not responding or
returning SERVFAIL, no reachable nameserver, a failed wildcard or DNSSEC query,
time running out halfway) makes the picture incomplete: `complete` is `false`,
`errors` says what failed and the `findings` output is not emitted, so the host
does not close findings that are still valid. A refused AXFR or a closed TCP
connection are not errors: they are the expected result.

The UI is a table with the columns `check`, `ok`, `severity`, `detail`.

## Findings

Kind always `dns-audit`, asset the domain. The Keys with `<ns>` carry the
nameserver's name, without the trailing dot.

| Key | Severity | Meaning |
|---|---|---|
| `axfr/<ns>` | `high` | The nameserver grants the zone transfer to anyone. In evidence `records`, `truncated` and at most five `sample_names` |
| `open-resolver/<ns>` | `medium` | The authoritative nameserver also resolves names in other zones: DNS amplification and cache poisoning |
| `lame/<ns>` | `medium` | Nameserver delegated but not authoritative, unreachable or without addresses. The reason is in evidence (`status`, `reason`) |
| `single-ns` | `low` | A single nameserver (RFC 2182 wants at least two) |
| `ns-same-network` | `low` | All the nameservers in the same /24 (or IPv6 /48) |
| `wildcard` | `info` | The zone has a wildcard record. In evidence the tried name and the responses |
| `dnssec` | `low` | DNSSEC not enabled: neither a DS at the parent nor a DNSKEY |
| `dnssec-ds` | `high` | DS at the parent without a DNSKEY in the zone, or a DS that matches no DNSKEY: the zone is bogus |
| `dnssec-ds` | `low` | Zone signed but DS missing at the parent |
| `dnssec-signature` | `high` | RRSIG signatures of the DNSKEY or the SOA expired, not yet valid, missing or not verifiable with the zone's keys |
| `dnssec-signature` | `medium` | Signatures that expire within `rrsig_warn_hours` |

The counts and dates change from one run to the next and are in evidence, not
in the title: the finding becomes "changed" only when the severity changes.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply its config to the node.

### DNS hygiene of a domain

```json
{"domain": "example.com"}
```

All the checks, with the system resolver. The table has one row per check and
per nameserver, including those that passed.
[markdown-report](markdown-report.md) summarizes the findings and `notify`
delivers the report.

```
dns-audit ──findings──▶ markdown-report ──report──▶ notify
```

### Monitoring of DNSSEC signatures

```json
{"domain": "example.com", "checks": ["dnssec", "delegation"], "rrsig_warn_hours": 72}
```

Only DNSSEC and delegation, with the alert three days before the signatures
expire: useful when signing is entrusted to a process that can stop without
anyone noticing. `notify` receives the findings directly on the `findings`
port, with `min_severity` as you like.

```
dns-audit ──findings──▶ notify
```

### Internal zones on a dedicated resolver

```json
{"domain_path": "domain", "resolver": "10.0.0.53:53", "query_timeout_ms": 5000, "max_nameservers": 4}
```

A [csv](../PLUGINS.md) node with a `domain` column sends the zones one at a
time; the service queries go to the internal resolver. `collect` gathers the
results for a single report.

```
csv (domain column) ──out──▶ dns-audit ──findings──▶ collect ──▶ markdown-report
```

## Limits

- The domain must be the apex of a zone: a name without its own NS records
  (e.g. `www.example.com`) gives an incomplete picture, not a finding.
- The AXFR test is without TSIG: a transfer authorized with TSIG does not
  happen and cannot be verified. IXFR is not tried.
- The common network is evaluated by /24 and /48: two different networks of the
  same operator (same ASN) are not recognized. For the ASN use
  [asn-lookup](asn-lookup.md) on the addresses in `result.nameservers`.
- A nameserver that does not respond is flagged as `lame/<ns>` only if at least
  one other nameserver responded: if none responds, it is more likely a network
  problem of the plugin and the picture is incomplete.
- DNSSEC: only the signatures of the DNSKEY and the SOA are verified, not of
  every RRset in the zone; NSEC/NSEC3 (authenticated denial) are not verified. An
  algorithm the library cannot verify gives no finding. The chain above the
  parent is not verified: the DS is taken from the resolver.
- The wildcard is looked for with a single name, for A, AAAA and CNAME: a
  wildcard that is only TXT or MX is not seen.
- The nameservers are queried on port 53 and without recursion: a nameserver
  behind an anycast different from the plugin's viewpoint may respond
  differently elsewhere.
- Internationalized names must be passed already in punycode (`xn--...`).

## Security

- It only makes DNS queries: no login attempt, no writes (no dynamic UPDATEs or
  NOTIFY). The recursion test asks for a single name: by default one from a zone
  reserved for documentation (RFC 2606).
- The connections to the nameservers (UDP and TCP, AXFR included) and to the
  resolver given in the configuration go through `netguard`: cloud metadata and
  link-local are always refused, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`. Not the system resolver: the operator chooses it.
- Of a transferred zone nothing is kept beyond the record count and five sample
  names; no record ends up in the logs.
- A transfer stops at `axfr_max_records` records and at the timeout: a huge
  zone or a slow server do not keep the plugin busy.

## Related plugins

- [dns-mail](dns-mail.md): the mail records of the same domain.
- [rdap-domain](rdap-domain.md): registration and DNSSEC declared by the
  registry.
- [subdomain-enum](subdomain-enum.md): the known subdomains, useful if the zone
  has a wildcard or an open AXFR.
- [change-watch](change-watch.md): an alarm when a domain's NS records change.
