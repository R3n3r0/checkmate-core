# surface-scope

Category `inventory`, binary `surface-scope` (`plugins/surfacescope`),
subprocess runtime. It needs no system commands or network: a base rootfs is
enough.

It is the single point where the discovered external surface becomes a list
of targets. The discovery nodes stay permissive: crt.sh also reports the
names of vendors and partners that appear in the same certificates, a cloud
IP may have been reassigned to another customer, a hand-written list contains
typos. surface-scope merges them, removes duplicates, keeps the provenance of
each asset and applies the **scope**: only what falls within it reaches the
active scanners, the rest ends up in `out_of_scope` and is never touched.

## What it does

1. **Reads the sources** from the `sources`, `sources_b`, `sources_c` and
   `search` ports. At least one of `sources` and `search` is required.
   `search` is of type `unscoped` and receives only the targets of
   [internet-search-discovery](internet-search-discovery.md) (Shodan,
   Censys), which the host does not let connect to any other port: they may
   belong to third parties, and from here only what is in scope passes. Each
   port accepts any shape: a string (with several values too, separated by
   spaces, commas or newlines), a list, a list of lists (from `collect`), a
   `merge` object or the whole output of a node. From an object the first of
   the fields `url`, `host`, `hostname`, `fqdn`, `name`, `domain`, `address`,
   `ip`, `asset` is taken (the rows of subdomain-enum and cloud-inventory);
   from a finding the `asset`, and for `subdomain` findings also the `key`,
   which is the subdomain. Objects without these fields are visited by key,
   in alphabetical order, up to 8 levels deep.
2. **Normalizes.** Names lowercased, without a trailing dot and without the
   `*.` of wildcard certificates, IDNs in punycode; IPs in canonical form
   (`::ffff:203.0.113.9` becomes `203.0.113.9`); URLs only `http` and
   `https`, reduced to `scheme://host[:port]/path` without credentials, query
   and fragment (they may contain tokens), without the default ports. A URL
   also brings its host with it. `host:port` counts as the host. Incoming
   CIDR networks are not expanded: they are counted and flagged.
3. **Labels the IPs** with provider, service and region from the provider
   lists of [plugins/cloudranges](../PLUGINS.md#librerie-condivise), from the
   embedded snapshot only: the plugin does not go out on the network.
4. **Applies the scope.** Exclusions always win.

   | Type | In scope if | Out if |
   |---|---|---|
   | name | it is one of `domains` or a subdomain of one (at the label boundary: `example.com` contains `www.example.com`, not `badexample.com`) | it matches `exclude` (exact name, or `*.domain` for the domain and its subdomains) |
   | IP | it is in one of `cidrs` | it is in a CIDR or IP of `exclude`, or belongs to a provider in `exclude_providers` |
   | URL | its host is | its host is |

   A name is not resolved: only `domains` and `exclude` decide it. An IP is
   decided only by `cidrs`, `exclude` and `exclude_providers`. With a scope
   made of CIDRs only, names stay out (`no-domain-scope`).
5. **Compares against the declared inventory**, if the `inventory` port is
   connected: every host in scope that the inventory does not know is a
   **shadow asset**.

The scope is required: with `domains` and `cidrs` empty the node fails with
an error, and no asset passes.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `domains` | list of texts | — | Domains in scope (suffixes), at most 200 |
| `cidrs` | list of texts | — | IPv4/IPv6 networks in scope, at most 200, no wider than /8 (IPv4) and /16 (IPv6). A single IP counts as /32 or /128 |
| `exclude` | list of texts | — | Exact names, domains (`*.partner.example.com`), IPs or CIDRs excluded, at most 500. They win over the scope |
| `exclude_providers` | list of texts | — | Providers whose IPs are always out, even if in `cidrs`: `aws`, `gcp`, `azure`, `cloudflare`, `fastly`, `oracle`. Typically CDNs, with IPs shared between customers |
| `labels` | object | port name | Provenance name per port (`sources`, `sources_b`, `sources_c`, `search`), e.g. `{"sources": "crt.sh", "sources_b": "aws"}`. Letters, digits, `.`, `_`, `:`, `-`, at most 40 characters |
| `derive_urls` | boolean | false | Adds `https://<name>` for the in-scope names that arrived without a URL (provenance `derived`) |
| `iterate` | boolean | true | One downstream iteration per host on the `host` port; off, the downstream nodes receive the whole lists |
| `max_items` | integer | 1000 | In-scope hosts beyond which the node **fails** with an error (1–1000, the engine's iteration cap) |
| `expected_inputs` | integer | 1 | Discovery ports (`sources`, `sources_b`, `sources_c`, `search`) that must arrive for the findings to be emitted (1–4) |
| `shadow_severity` | text | `medium` | Severity of the `shadow-asset` findings: `info`, `low`, `medium` or `high` |
| `cloud_labels` | boolean | true | Cloud labels of the IPs. With `exclude_providers` the labels are needed anyway |

Unknown fields, invalid domains and CIDRs, networks that are too wide,
unknown providers and invalid labels are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `sources` | `any` | First discovery source (this one or `search`) |
| input `sources_b`, `sources_c` | `any` | Other sources, with no need for `merge` |
| input `search` | `unscoped` | The targets of [internet-search-discovery](internet-search-discovery.md): the only input its `candidates` output connects to. With `{"values": [...], "partial": true}` (search stopped by the credit budget) the hosts pass but the `shadow-asset` findings are not emitted (`search_partial` in the summary) |
| input `inventory` | `inventory` | Declared inventory: names, `*.domains`, IPs, CIDRs or URLs, in the same shapes as the sources (a `csv` in `table` mode, a CMDB read with `http`) |
| output `host` | `host` | One in-scope host per iteration, with `iterate` on |
| output `hosts` | `any` | The in-scope hosts: first the names in alphabetical order, then the IPs |
| output `urls` | `any` | The in-scope URLs (at most 5000) |
| output `assets` | `any` | The in-scope assets: `value`, `type` (`name`, `ip`, `url`), `host`, `sources`, `cloud` (up to 5 labels), `in_inventory` |
| output `out_of_scope` | `any` | The out-of-scope assets (at most 5000), with `reason`: `excluded`, `excluded-provider`, `outside-scope`, `no-domain-scope` |
| output `summary` | `any` | `in_scope`, `hosts`, `urls`, `out_of_scope`, `by_type`, `by_source`, `by_reason`, `inputs` arrived, `values_read`, `discarded`, `networks_ignored`, `truncated`, `search_partial`, `scope`, `inventory`, `shadow_assets`, `cloud_sources`, `warnings` |
| output `findings` | `findings` | `shadow-asset` findings |

With `iterate` on, the engine delivers to the downstream nodes **only** the
host of the iteration on the `host` port: the other outputs stay in the
node's summary. To send the URLs to a web node, or the whole lists to a node
that accepts them (`subdomain-takeover`, `dangling-dns`), turn off `iterate`
and use `split` where an iteration per element is needed. With no in-scope
host, no iteration starts.

**The cap.** Beyond `max_items` in-scope hosts the node fails instead of
truncating: scanning a surface half-way without saying which half is worse
than not scanning it. Narrow the scope (or split the workflow).

The UI is a table with the columns `value`, `type`, `scope` (`in`/`out`),
`reason`, `sources`, `cloud`, `inventory` (`yes`/`no`), at most 2000 rows.

## Findings

Kind `shadow-asset`, one per in-scope host absent from the inventory. Asset:
the name or the IP itself. Key: `name/<fqdn>` or `ip/<address>`.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `shadow-asset` | `name/<fqdn>` | `shadow_severity` (`medium`) | Name in scope found by discovery and absent from the inventory. Evidence: `sources`, `type` |
| `shadow-asset` | `ip/<address>` | `shadow_severity` (`medium`) | IP in scope absent from the inventory. Evidence: `sources`, `type`, `cloud` |

A name is in the inventory if it is there as an exact name or under a
`*.domain` entry; an IP if it is there as an IP or inside a CIDR entry. URLs
produce no findings: their host is what counts.

**When the `findings` output is missing.** surface-scope is the sole owner of
`shadow-asset`, and an empty list closes the open shadow assets: this is why
the findings are emitted only if the picture is complete.

- Without the `inventory` port connected there is nothing to judge: no
  `findings` output.
- If fewer discovery ports than `expected_inputs` arrived (an upstream branch
  did not look), no `findings` output, with a warning.
- Beyond 20000 input values, or beyond 50000 inventory entries, the list is
  incomplete: no `findings` output.

When an asset enters the inventory or disappears from discovery the finding
resolves; if only the provenance changes the evidence changes.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### From subdomains to ports, in scope only

```json
{"domains": ["example.com", "example.org"], "exclude": ["*.partner.example.com", "legacy.example.com"], "labels": {"sources": "crt.sh"}}
```

[subdomain-enum](subdomain-enum.md) with `iterate` off sends the whole list
on the `subdomains` port, including the third-party names that appear in the
certificates. surface-scope keeps `example.com` and `example.org`, removes
the partner's subdomains and the old site, and sends
[port-scan](port-scan.md) one host at a time; [tls-check](tls-check.md)
follows.

```
subdomain-enum ──subdomains──▶ surface-scope.sources ──host──▶ port-scan ──▶ tls-check
```

### Certificates and cloud together, without CDNs

```json
{"domains": ["example.com"], "cidrs": ["203.0.113.0/24", "2001:db8:100::/48"], "exclude_providers": ["cloudflare", "fastly"], "labels": {"sources": "crt.sh", "sources_b": "aws"}, "derive_urls": true, "iterate": false}
```

The names from subdomain-enum on `sources`, the `hosts` output of
[cloud-inventory](cloud-inventory.md) (with `iterate` off) on `sources_b`.
The scope keeps the company's domain and networks and discards the Cloudflare
and Fastly IPs even if they fall within the CIDRs. `derive_urls` adds
`https://<name>` for each name; `split` sends the URLs one at a time to
[http-headers](http-headers.md).

```
subdomain-enum ──subdomains──▶ surface-scope.sources
cloud-inventory ──hosts──────▶ surface-scope.sources_b ──urls──▶ split ──▶ http-headers
```

### Shadow assets against the inventory

```json
{"domains": ["example.com"], "expected_inputs": 1, "shadow_severity": "medium", "iterate": false}
```

A [csv](csv.md) in `table` mode with the declared inventory (a `hostname` or
`ip` column, entries `*.example.com` or networks like `203.0.113.0/28`) on
the `inventory` port: every name from subdomain-enum in scope that the
inventory does not know becomes a `shadow-asset` finding.
[finding-events](finding-events.md) emits only the new ones, and `notify`
delivers them.

```
subdomain-enum ──subdomains──▶ surface-scope.sources
csv(table) ──out─────────────▶ surface-scope.inventory ──findings──▶ … ──▶ finding-events ──new──▶ notify
```

### Shodan or Censys results, in scope only

```json
{"domains": ["example.com"], "cidrs": ["203.0.113.0/24"], "labels": {"search": "shodan"}, "iterate": false}
```

[internet-search-discovery](internet-search-discovery.md) finds on Shodan the
hosts that answer a query (an organization, a certificate): they may belong to
third parties, and its `candidates` output is of type `unscoped`, which the
host connects only to the `search` input. The scope keeps the company's
domain and network, the rest ends up in `out_of_scope`; [split](split.md)
sends the hosts to [port-scan](port-scan.md) one at a time.

```
internet-search-discovery ──candidates──▶ surface-scope.search ──hosts──▶ split ──▶ port-scan
```

## Limits

- No DNS resolution: a name in scope that points to a third-party IP passes
  all the same (this is the case of a CNAME toward a CDN). For abandoned
  records there are [subdomain-takeover](subdomain-takeover.md) and
  [dangling-dns](dangling-dns.md).
- Incoming CIDR networks are not expanded into IPs: they are given in `cidrs`
  for the scope and passed directly to the scanners that accept them.
- With `iterate` on the downstream nodes receive only `host`; the URLs
  require `iterate` off.
- The cloud labels come from the embedded snapshot, updated with the plugin:
  a prefix assigned after the snapshot has no label, and `exclude_providers`
  does not exclude it.
- Caps: 20000 values read from the sources, 50000 inventory entries, 5000
  URLs and 5000 out-of-scope rows reported, 1000 in-scope hosts.

## Security

- No network connection: the plugin works only on the input data and on the
  cloudranges snapshot.
- The scope is applied here, at a single point; exclusions take precedence,
  and networks wider than /8 or /16 are rejected, so a wrong scope does not
  send the scanners onto "the whole Internet".
- Query, fragment and credentials of the URLs are stripped before they are
  reported.
- The input texts are not trusted: only valid names, IPs and URLs pass, the
  rest is counted as discarded.

## Related plugins

- [subdomain-enum](subdomain-enum.md), [cloud-inventory](cloud-inventory.md):
  the typical discovery sources;
  [internet-search-discovery](internet-search-discovery.md) for Shodan and
  Censys, on the `search` input.
- [port-scan](port-scan.md), [tls-check](tls-check.md),
  [http-headers](http-headers.md): the scanners downstream of the scope.
- [subdomain-takeover](subdomain-takeover.md), [dangling-dns](dangling-dns.md):
  for the abandoned DNS records.
- [finding-events](finding-events.md), [notify](notify.md): to be alerted
  only of the new shadow assets.
- [asset-meta-sync](asset-meta-sync.md): to bring owner and criticality from
  the inventory into the Asset page.
