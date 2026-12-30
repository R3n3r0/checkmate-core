# dangling-dns

Category `scan`, binary `dangling-dns` (`plugins/danglingdns`), subprocess
runtime. Requires no system commands: DNS queries, RDAP and TCP probes are
implemented in the plugin. A base rootfs is enough.

Looks for DNS records left pointing at resources that no longer exist and that
someone else can claim: a nameserver whose domain has become available again, a
zone deleted at the DNS provider with the delegation still in place, a mail
server in an expired domain, a released cloud IP. Orphaned CNAMEs are
[subdomain-takeover](subdomain-takeover.md)'s job.

The plugin **produces evidence only**: it does not register domains, create
zones or claim IPs.

## What it does

For each name it runs the checks in `checks` (default `ns` and `mx`).

### `ns`: delegations

If the name is the apex of a delegated zone (the resolver responds with its own
NS records), its nameservers are examined. If the resolver responds `SERVFAIL`
or `REFUSED`, which is exactly what happens when a delegation is broken, the NS
are read from the parent zone's **referral**: it looks for the first ancestor
with its own NS and asks its nameservers, without recursion, for the name's
delegation.

For each nameserver:

1. **Registration of its domain** (the registrable one, for example
   `dead-dns.net` for `ns1.dead-dns.net`). DNS first: if the resolver knows the
   domain (NS in the response, or a `SERVFAIL` from a broken delegation) it is
   registered and RDAP is not needed. Only an `NXDOMAIN` triggers an RDAP
   request to the TLD registry (IANA bootstrap, cached in memory for 24 hours):
   `404` means **not registered**; a response with status `redemption period`,
   `pending delete`, `client hold`, `server hold`, `pending restore` or with
   the expiration date in the past means **expired**. If the TLD registry
   offers no RDAP, the DNS `NXDOMAIN` holds (`confirmed_by: dns`).
2. **Authority**, if the domain is registered: the nameserver is resolved and
   asked for the zone's SOA without recursion (at most two addresses). A
   `NOERROR` response with the AA flag is `ok`; `REFUSED`, `SERVFAIL` or a
   response without authority is `lame`; a nameserver with no addresses is
   `unresolvable`; no response is `unreachable` (no finding: it may be a
   momentary network problem).

If **all** the delegation's nameservers are `lame` or `unresolvable` the
delegation is **orphaned**: this happens when the zone has been deleted at the
DNS provider (Route 53, Azure DNS, Cloud DNS) and the delegation has remained,
and whoever recreates the zone on the same servers takes control of it.

### `mx`: mail

The name's MX records are read (the null MX `.` of RFC 7505 is ignored, at most
10). For each mail server the registration of its domain is checked as for the
NS; if the domain is registered it checks that the name exists. A `SERVFAIL`
from the resolver for the MX means the zone does not resolve: no record is
served to anyone, and any broken delegation is reported by the `ns` check.

### `a`: abandoned cloud IPs

Runs **only if `cloud_assets` arrived**, the inventory of IPs the organization
actually owns: without it, there is no way to know what is "out of inventory".
For each direct A/AAAA of the name (a CNAME is skipped):

- an IP in the `netblocks` networks or among the `cloud_assets` IPs is `known`;
- an IP outside the lists in [plugins/cloudranges](../PLUGINS.md#librerie-condivise)
  for the `cloud_providers` providers is `not-cloud` (default AWS, GCP, Azure
  and Oracle: CDNs have shared IPs, and a record pointing at them cannot be
  "claimed");
- a cloud IP out of inventory receives a TCP connection on the `probe_ports`
  ports (default 80 and 443): if a connection succeeds or is refused the IP is
  alive (`reachable`), if they all time out the record is **dangling**.

Queries to the resolver given in `resolver`, to the authoritative nameservers,
RDAP requests and TCP probes go through netguard. The system resolver (from
`/etc/resolv.conf`) is chosen by the operator and does not go through netguard,
as in [dns-audit](dns-audit.md). The caches (domain registration) last for the
run: more names with the same nameservers cost a single check.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `hosts` | list of strings | — | Names to check (at most 1000). Empty = from the `hosts` port |
| `host_path` | string | — | Field to read the names from if an object arrives on input |
| `checks` | list of strings | `ns`, `mx` | Among `ns`, `mx`, `a`. `a` must be requested and requires `cloud_assets` |
| `resolver` | string | system | IP of the recursive resolver, optional port (`9.9.9.9:53`) |
| `cloud_providers` | list of strings | `aws`, `gcp`, `azure`, `oracle` | Providers whose IPs are considered reassignable; `cloudflare`, `fastly` are also allowed |
| `probe_ports` | list of integers | 80, 443 | TCP ports probed on cloud IPs, at most 4 |
| `cloud_ranges_offline` | boolean | false | Uses only the embedded snapshot of the cloud lists, without downloading them |
| `concurrency` | integer | 10 | Names in parallel (1–50) |
| `max_hosts` | integer | 200 | Names per run (1–1000) |
| `max_rdap` | integer | 50 | Domains verifiable via RDAP per run (1–200) |
| `query_timeout_ms` | integer | 3000 | Per DNS query and per TCP probe, maximum 10000 |
| `timeout_ms` | integer | 120000 | Entire run, maximum 600000 |

Unknown fields, repeated or unknown checks, unknown providers, out-of-range
ports, resolvers that are not an IP or that netguard does not allow (cloud
metadata, link-local) and invalid names in the config are rejected with an
error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `hosts` (required) | `any` | A name, a list, the `subdomains` output of subdomain-enum, `subdomain` findings, URLs (the host is taken from them). IPs are ignored |
| input `cloud_assets` | `any` | Cloud inventory: the `assets` or `hosts` outputs of [cloud-inventory](cloud-inventory.md), or any list with IPs |
| input `netblocks` | `any` | Own networks, CIDRs or IPs |
| output `result` | `danglingdns` | `checked`, `checks`, `rows` (for each check `host`, `check`, `target`, `state`, `severity`, `detail`), `findings`, `cloud_assets`, `rdap_queries`, `warnings`, `errors`, `error` |
| output `findings` | `findings` | `dangling-dns` findings |

The row states: `ok`, `unregistered`, `expired`, `lame`, `unresolvable`,
`unreachable`, `nxdomain`, `dangling`, `reachable`, `not-cloud`, `known`,
`skipped`, `error`.

**When the `findings` output is missing.** If even a single check did not
complete (resolver not responding, RDAP in error, `max_rdap` exceeded, time
out), if the names exceed `max_hosts`, or if `a` is among the `checks` but
`cloud_assets` did not arrive, the `findings` output is not emitted: the
previous run's findings stay open, and `result` says why.

The UI is a table with the columns `host`, `check`, `target`, `state`,
`severity`, `detail`.

## Findings

Kind `dangling-dns`. Asset: the name checked (for `ns/` the apex of the
delegated zone).

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `dangling-dns` | `ns/<nameserver>` | `high` | The nameserver's domain is not registered or has expired: whoever registers it answers for the whole zone. Evidence: `zone`, `nameserver`, `nameservers`, `source` (`resolver` or `referral:<parent zone>`), `registrable_domain`, `registration`, `confirmed_by`, `rdap_server`, `rdap_status`, `expires_at` |
| `dangling-dns` | `ns/<nameserver>` | `high` | Orphaned delegation: no nameserver of the delegation serves the zone. Evidence: as above, `state`, `orphaned_delegation: true` |
| `dangling-dns` | `ns/<nameserver>` | `low` | A `lame` or `unresolvable` nameserver while the others respond |
| `dangling-dns` | `mx/<server>` | `medium` | The mail server's domain is not registered or has expired: whoever registers it receives the mail. Evidence: `mx`, `preference`, `registrable_domain`, `registration`, `confirmed_by`, RDAP |
| `dangling-dns` | `mx/<server>` | `low` | The mail server does not exist (`NXDOMAIN`) in a registered domain |
| `dangling-dns` | `a/<ip>` | `medium` | IP of a cloud provider, out of inventory, that does not respond on the probed ports. Evidence: `ip`, `provider`, `service`, `region`, `prefix`, `ports_probed`, `reachable` |

`dns-audit` already reports `lame/<ns>` on a zone's apex: dangling-dns also
looks at delegated subdomains and at the registration of the nameservers'
domains, which dns-audit does not verify. The two correlate on the same asset.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply its config to the node.

### Delegations and mail of all subdomains

```json
{"checks": ["ns", "mx"], "concurrency": 20}
```

[subdomain-enum](subdomain-enum.md) with `iterate` off passes the whole list on
the `hosts` port. For every name that is the apex of a zone the delegated
nameservers are checked, and for every name the MX records. An `ns/` high must
be removed from the delegation at once; `notify` delivers it.

```
subdomain-enum ──subdomains──▶ dangling-dns ──findings──▶ notify
```

### Abandoned cloud IPs, with the AWS inventory

```json
{"checks": ["a", "ns", "mx"], "cloud_providers": ["aws"], "probe_ports": [80, 443]}
```

The `assets` output of [cloud-inventory](cloud-inventory.md) (with `iterate`
off) goes on the `cloud_assets` port: they are the IPs the account owns. A name
pointing at an AWS IP outside that list and silent on 80 and 443 becomes an
`a/<ip>` finding. [finding-correlate](finding-correlate.md) gathers the
findings together with those of the other branches, `notify` alerts.

```
subdomain-enum ──subdomains──▶ dangling-dns.hosts
cloud-inventory ──assets─────▶ dangling-dns.cloud_assets ──findings──▶ finding-correlate ──▶ notify
```

### Known domains with a chosen resolver

```json
{"hosts": ["example.com", "example.org", "dev.example.com"], "resolver": "9.9.9.9"}
```

A fixed list of company domains, resolved with a public resolver instead of the
system one. With [dns-audit](dns-audit.md) on the same domain and
[finding-correlate](finding-correlate.md) downstream (the two branches on
`findings` and `findings_b`), an orphaned delegation and a lame nameserver of
the same zone are read together.

```
dangling-dns ──findings──▶ finding-correlate.findings
dns-audit ──findings─────▶ finding-correlate.findings_b
```

## Limits

- The `a` check is a heuristic: a cloud IP that filters 80 and 443 but is alive
  on other ports, or that belongs to an uninventoried account, comes out as
  dangling. That is why it is `medium` and requires the inventory;
  `probe_ports` lets you probe the service's ports.
- RDAP only when DNS says `NXDOMAIN`: a registered domain without a delegation
  (pending, parked) comes out as registered. Some registries rate-limit RDAP
  requests; `max_rdap` keeps the number per run low.
- MX are looked at only on the name itself, not on subdomains that are not on
  input.
- The parent zone's referral is asked of the parent's first three nameservers,
  at the first address of each.
- A nameserver that does not respond (`unreachable`) produces no finding: an
  orphaned delegation with servers that time out instead of refusing is not
  recognized as such.

## Security

- No registration, no zone creation, no IP claiming: only read-only DNS
  queries, RDAP GETs and TCP connections closed at once.
- Queries to the authoritative nameservers, which are in effect chosen by
  whoever controls the queried domains, go through netguard; so do those to the
  resolver given in the config, RDAP requests (with limited redirects) and TCP
  probes.
- Responses are treated as hostile: at most 13 NS per zone, 10 MX, 16 addresses
  per name, RDAP responses of 1 MiB and bootstrap of 4 MiB, truncated statuses.
- The RDAP bootstrap is only replaced with the `DANGLING_DNS_RDAP_BOOTSTRAP_URL`
  variable, which exists for the tests: it is not in the node config, where it
  would allow pointing at any registry.

## Related plugins

- [subdomain-enum](subdomain-enum.md), [surface-scope](surface-scope.md): where
  the names come from.
- [cloud-inventory](cloud-inventory.md): the inventory of cloud IPs for the `a`
  check.
- [subdomain-takeover](subdomain-takeover.md): orphaned CNAMEs.
- [dns-audit](dns-audit.md), [rdap-domain](rdap-domain.md): the nameserver
  configuration and the expiration of your own domains.
- [finding-correlate](finding-correlate.md), [notify](notify.md).
