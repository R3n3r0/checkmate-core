# netblock-recon

Category `inventory`, binary `netblock-recon` (`plugins/netblockrecon`),
subprocess runtime. It needs no system commands and no API keys: RIPEstat and
RDAP are over https, and the PTR queries and the TLS handshake are implemented
in the plugin. A base rootfs with the CA certificates is enough.

Discovery that starts from the **IP space** rather than from names: given the
organization's ASN, its known networks or individual IPs, it derives the
prefixes, who registered them, whether they are in a cloud and, on small
blocks, which addresses are in use and under what names. It is the complement
of [subdomain-enum](subdomain-enum.md), which starts from domains: a server
with no public name in a certificate escapes subdomain-enum, but not a PTR of
the block.

**A wrong ASN leads to third-party IPs.** The outputs always go to
[surface-scope](surface-scope.md) before any scan: PTR and certificate names
may belong to the provider (`ec2-…amazonaws.com`) or to a hosting customer.

## What it does

1. **Seeds.** From `seeds` (or from the `seeds` port):
   - `AS64500`: the prefixes announced by the AS (RIPEstat
     `announced-prefixes`) and the holder (`as-overview`, cached 24 hours);
   - `203.0.113.0/24`: the network as given, with the ASNs that announce it
     (`network-info`) as a label;
   - `203.0.113.7` or `2001:db8::7`: a single address;
   - `org:Example S.p.A.`: **suggestions only**. RIPEstat (`searchcomplete`)
     proposes the ASNs whose name resembles the text: they come out in
     `result.suggestions` and are never expanded. An organization's name does
     not say which networks are really its own: a person verifies and adds the
     right ASN to the seeds.

   Requests to RIPEstat carry `sourceapp=checkmate`, are sequential and at
   most 4 per second, shared across runs (RIPEstat asks that you not exceed 8
   concurrent requests). Private and documentation networks are sent neither
   to RIPEstat nor to the RIR.
2. **RDAP blocks.** For each public prefix, with `rdap` (default), the
   competent RIR is queried (IANA bootstrap `ipv4.json`/`ipv6.json`, in memory
   24 hours) for the registered block: handle, name, country, registrant
   organization (`fn` of the jCard), range. At most `max_rdap` requests per
   run, one every 250 ms.
3. **Cloud.** Prefixes and IPs are labelled with the provider, the service and
   the region from the lists in
   [plugins/cloudranges](../PLUGINS.md#librerie-condivise) (AWS, GCP, Azure,
   Cloudflare, Fastly, Oracle; `cloud_providers` to narrow,
   `cloud_ranges_offline` for the embedded snapshot).
4. **Addresses of small blocks.** IPv4 prefixes from `/ptr_max_prefix` down
   (default `/22`, i.e. at most 1024 addresses) and IPv6 ones from `/120` are
   enumerated, with no duplicates across overlapping prefixes. Larger prefixes
   appear in `prefixes` with `enumerated: false`. For each address:
   - with `ptr` (default), the PTR, to the resolver in `resolver` or the
     system one (at most 4 names);
   - with `tls_sans` (off by default), **a single TLS handshake** on port
     `tls_port` (443), without SNI and without verification, to read the SANs
     of the default certificate; no application data is sent.

   An address is **in use** if it has a PTR or completed the handshake.

Requests to RIPEstat and to the RIRs, queries to the resolver given in
`resolver`, and TLS handshakes all pass through netguard. The system resolver
(from `/etc/resolv.conf`) is chosen by the operator and does not pass through
netguard, as in [dns-audit](dns-audit.md).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `seeds` | list of texts | — | ASN, CIDR, IP or `org:<name>` (at most 50). Empty = from the `seeds` port |
| `seed_path` | text | — | Field to read them from when an object arrives as input |
| `ptr` | boolean | true | Reverse DNS of the enumerated addresses |
| `ptr_max_prefix` | integer | 22 | Largest IPv4 prefix to enumerate (16–32) |
| `tls_sans` | boolean | false | One TLS handshake per enumerated address |
| `tls_port` | integer | 443 | Handshake port, only with `tls_sans` |
| `include_ipv6` | boolean | true | Keeps the announced IPv6 prefixes |
| `rdap` | boolean | true | Block registered at the RIR |
| `cloud_providers` | list of texts | all | Among `aws`, `gcp`, `azure`, `cloudflare`, `fastly`, `oracle` |
| `cloud_ranges_offline` | boolean | false | Only the embedded snapshot of the cloud lists |
| `resolver` | text | system | Resolver IP for the PTRs, optional port (`9.9.9.9:53`) |
| `iterate` | boolean | false | One in-use IP per iteration on the `hosts` port |
| `max_prefixes` | integer | 200 | Prefixes per run (1–2000) |
| `max_ips` | integer | 4096 | Addresses enumerated per run (1–16384) |
| `max_tls` | integer | 256 | Handshakes per run (1–2048) |
| `max_rdap` | integer | 50 | RDAP requests per run (1–200) |
| `concurrency` | integer | 20 | Queries and handshakes in parallel (1–100) |
| `query_timeout_ms` | integer | 3000 | Per PTR and per handshake, maximum 10000 |
| `timeout_ms` | integer | 300000 | Whole execution, maximum 600000 |

Unknown fields, unrecognized seeds (a domain is not a seed), ASNs outside
1–4294967295, networks larger than `/8` (IPv4) or `/16` (IPv6), `org:` with
fewer than 3 characters, `tls_port` without `tls_sans`, `resolver` without
`ptr`, resolvers that netguard does not allow (cloud metadata, link-local),
unknown providers and out-of-range values are rejected with an error.

`iterate` is off by default because names and IPs must first be filtered by
surface-scope, which reads the whole lists.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `seeds` | `any` | A seed, a list, a text with seeds separated by commas or line breaks, an object (see `seed_path`). Used only if `seeds` in the config is empty; invalid values are ignored with a warning |
| output `hosts` | `host` | The in-use IPs: one per iteration with `iterate`, otherwise the list |
| output `ips` | `any` | Ordered list of the in-use IPs |
| output `names` | `any` | Names from the PTRs and the SANs, without wildcards, ordered (at most 5000) |
| output `prefixes` | `any` | Per prefix: `seed`, `prefix`, `source` (`seed` or `announced`), `asn`, `holder`, `rdap_name`, `rdap_handle`, `rdap_range`, `rdap_server`, `country`, `org`, `cloud`, `cloud_detail`, `enumerated`, `in_use` |
| output `result` | `any` | `seeds` (per seed `type`, `holder`, `prefixes`, `suggestions`, `error`), `suggestions` (`query`, `asn`, `description`), counts (`prefixes`, `enumerated_ips`, `ips_in_use`, `names`, `ptr_queries`, `tls_handshakes`, `ripestat_requests`, `rdap_requests`), `cloud_sources`, `warnings`, `errors`, `error` |
| output `findings` | `findings` | `netblock-asset` findings |

**When the `findings` output is absent.** If RIPEstat does not answer for an
ASN, if the prefixes exceed `max_prefixes`, the addresses `max_ips` or the
handshakes `max_tls`, if a PTR does not complete (a resolver that does not
answer) or if time runs out, the `findings` output is not emitted: the
findings from the previous run stay open, and `result` says why. It is also
absent if `ptr` and `tls_sans` are both off (no address probed). A `SERVFAIL`
or `REFUSED` on the PTR, common on poorly delegated reverse zones, counts as
"no PTR" and does not make the check incomplete; RDAP, holder and cloud lists
are labels, and an error on them is only a warning.

The UI is a table of the prefixes with the columns `seed`, `prefix`, `asn`,
`holder`, `rdap_name`, `country`, `cloud`, `enumerated`, `in_use`.

## Findings

Kind `netblock-asset`. Asset: the seed in canonical form (`AS64500`,
`203.0.113.0/24`, `203.0.113.7`), that is, what the user named as the target.
An IP that falls under two seeds has one finding per seed.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `netblock-asset` | `ip/<address>` | `info` | An IP of the seed in use: it has a PTR or answers over TLS. Evidence: `ip`, `prefix`, `ptr`, `ptr_status`, `tls_port`, `tls_names`, `tls_issuer`, `cloud` |

It is not a problem in itself: it serves the **delta**. With
[finding-events](finding-events.md) on `new` and `resolved`, an IP that
appears (new PTR, new TLS service) or disappears becomes an event.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### From ASN to scope

```json
{"seeds": ["AS64500"], "ptr_max_prefix": 22}
```

The prefixes announced by the AS become networks, and the PTRs of the blocks
up to /22 become names. [surface-scope](surface-scope.md) keeps only the names
and IPs in scope (the provider's PTRs stay out) before
[port-scan](port-scan.md), [nmap-scan](nmap-scan.md) and
[cve-lookup](cve-lookup.md).

```
netblock-recon ──names──▶ surface-scope ──host──▶ port-scan ──▶ nmap-scan ──▶ cve-lookup
```

### Delta of in-use IPs

```json
{"seeds": ["203.0.113.0/24", "198.51.100.0/24"], "tls_sans": true, "resolver": "9.9.9.9"}
```

Every week your own blocks are re-read, with the TLS SANs (here the traffic
towards the IPs is intended: these are networks you own). An IP that appears
or disappears becomes a `new` or `resolved` event of
[finding-events](finding-events.md), which [markdown-report](markdown-report.md)
collects into an "IP delta" report.

```
netblock-recon ──findings──▶ finding-events (new, resolved) ──▶ markdown-report
```

### Finding the organization's ASN

```json
{"seeds": ["org:Example S.p.A.", "203.0.113.0/24"], "ptr": false, "include_ipv6": false}
```

With `org:`, RIPEstat proposes the ASNs with a similar name: they come out in
`result.suggestions` and are not expanded. A person verifies which one really
belongs to the organization (RDAP blocks, contacts) and adds it to the seeds;
meanwhile the known CIDR is read as always. Without probes no finding arises:
it is an inventory.

```
netblock-recon ──result──▶ markdown-report
```

## Limits

- The announced prefixes are those seen by RIPE's RIS collectors: a prefix
  announced only locally, or not announced at all, does not appear. Known
  networks must also be given as CIDRs.
- Large prefixes are not enumerated: an announced /16 appears in `prefixes`,
  but its addresses do not. For those you need [port-scan](port-scan.md) after
  surface-scope, or a lower `ptr_max_prefix` with an adequate `max_ips`.
- IPv6 is only enumerated from /120: the space is too large for blanket PTRs.
- An IP with no PTR and no TLS on the chosen port does not count as in use,
  even if it has other services.
- The certificate read is the address's default one, without SNI: a server
  that hosts many sites shows only one.
- RDAP: the block of the prefix is requested; the RIRs rate-limit requests,
  and `max_rdap` keeps the number per run low.
- Search by organization depends on the registered names: acronyms and trade
  names different from the legal name slip through.

## Security

- No port scanning: at most one PTR and one TLS handshake (opt-in) per
  address, within the `max_ips` and `max_tls` caps. The handshake sends no
  application data and closes immediately.
- The enumerated IPs come only from the seeds: an `org:` is never expanded,
  and an ASN is only read if it is written in the seeds.
- Private and documentation networks are sent neither to RIPEstat nor to the
  RIRs, which would otherwise learn nothing useful and would learn the
  internal network.
- The source URLs are only overridden with
  `NETBLOCK_RECON_RIPESTAT_URL` and `NETBLOCK_RECON_RDAP_BOOTSTRAP_URL`, which
  exist for tests: they are not in the node config.
- Responses are treated as hostile: 4 MiB for RIPEstat, 1 MiB for RDAP and
  bootstrap, 5000 prefixes per ASN, 4 PTRs per address, 50 names per
  certificate, texts truncated and stripped of control characters.

## Related plugins

- [surface-scope](surface-scope.md): where names and IPs always go.
- [asn-lookup](asn-lookup.md): the reverse path, from an IP to its ASN.
- [subdomain-enum](subdomain-enum.md), [ct-monitor](ct-monitor.md): discovery
  from names.
- [dangling-dns](dangling-dns.md), [cloud-inventory](cloud-inventory.md): cloud
  IPs.
- [port-scan](port-scan.md), [finding-events](finding-events.md),
  [markdown-report](markdown-report.md).
