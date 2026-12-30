# edge-shield

Category `scan`, binary `edge-shield` (`plugins/edgeshield`), subprocess
runtime. Requires no system commands: a base rootfs is enough.

It tells which names sit behind a **CDN or a WAF** and which do not, and
checks whether the **origin** of a protected name also responds directly,
skipping the edge and its rules. The `protected` and `unprotected` outputs
separate the names, so heavy scanners run only where a vulnerability is
actually reachable.

No bypass techniques: only a GET `/` with the site's name, no credentials,
no forged headers, without following redirects.

## What it does

For each name (at most `max_hosts`):

1. **DNS.** CNAME and A/AAAA addresses (at most 16) with the Go resolver,
   whose connections go through netguard. An `NXDOMAIN` is `nxdomain` and
   produces no finding.
2. **Recognition**, from three independent signals:
   - **CNAME** to a provider domain;
   - **IP ranges**: Cloudflare, Fastly, CloudFront (AWS `CLOUDFRONT`
     service) and Azure Front Door (`AzureFrontDoor` service from the
     ServiceTags, only if downloaded) from [plugins/cloudranges](../PLUGINS.md),
     Imperva from its public API (`POST
     https://my.imperva.com/api/integration/v1/ips`, without a key; a 24-hour
     cache, and an embedded snapshot if the API does not respond);
   - **headers** of the response to a GET `/` on the first address.

   | Provider | WAF | CNAME | Ranges | Headers |
   |---|---|---|---|---|
   | Cloudflare | yes | `cdn.cloudflare.net` | yes | `cf-ray`, `server: cloudflare` |
   | Akamai | yes | `edgekey.net`, `edgesuite.net`, `akamaiedge.net`, `akamaized.net`, `akamaihd.net`, `akamai.net` | no | `server: AkamaiGHost`, `x-akamai-transformed`, `akamai-grn` |
   | Imperva (Incapsula) | yes | `incapdns.net`, `impervadns.net` | yes | `x-iinfo`, `x-cdn: Incapsula/Imperva` |
   | Sucuri | yes | `sucuridns.com` | no | `x-sucuri-id`, `server: Sucuri` |
   | Fastly | no | `fastly.net`, `fastlylb.net` | yes | `x-fastly-request-id`, `fastly-debug-digest` |
   | Amazon CloudFront | no | `cloudfront.net` | yes | `x-amz-cf-id`, `x-amz-cf-pop` |
   | Azure Front Door | no | `azurefd.net`, `azureedge.net`, `t-msedge.net` | yes | `x-azure-ref` |
   | Bunny CDN | no | `b-cdn.net` | no | `server: BunnyCDN`, `cdn-requestid` |

   "WAF" means the product is born as a WAF or includes one by default: for
   the others the WAF is an option that is not visible from outside.
3. **State.** A name with at least one signal is `protected`; without signals
   and with a response it is `unprotected`; without signals and without a
   response it is `unreachable` (no headers to read, no finding).
4. **Origins** (`origin_check`, on by default). The candidate IPs arrive from
   the `origins` port (for example the assets of
   [cloud-inventory](cloud-inventory.md)) and from `origins` in config. For
   each `protected` name that responded and each candidate IP that is not
   already one of its addresses and is not in a provider's ranges, a GET `/`
   to the IP with the name's **SNI and Host**, then the comparison with the
   edge's response:

   | Signal | Meaning |
   |---|---|
   | `body_match` | Same fingerprint of the normalized body (lowercased, without spaces, numbers and tokens of 24 or more characters: nonces, CSRF, session ids) |
   | `title_match` | Same `<title>` |
   | `location_match` | Both redirect to the same Location (scheme, host and path) |
   | `cert_matches_host` | The origin's certificate is valid for the name (chain trust not required) |
   | `spki_match` | Same public key as the edge's certificate |

   The origin serves **the same site** (`bypass`) if the body matches, or
   (only over https) if the title or Location match and the certificate is
   valid for the name or has the same key as the edge; a `5xx` status does
   not count. Otherwise the outcome is `different`; a connection that does
   not open is `unreachable`, a failed handshake `tls-error`, a provider IP
   `edge`.

Origin probes are at most `max_probes` per execution, in parallel up to
`concurrency`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `hosts` | list of strings | — | Names to examine (at most 500). Empty = from the `hosts` port |
| `host_path` | string | — | Field to read the names from if objects arrive as input |
| `origins` | list of strings | — | Candidate IPs as origin, in addition to those from the `origins` port (at most 256) |
| `scheme` | string | `https` | `https` or `http` |
| `port` | integer | 443 (80 with http) | Site port, for the edge and for the origins |
| `origin_check` | boolean | true | Probe the origins |
| `ranges_offline` | boolean | false | Use only the cloudranges snapshot and the Imperva one |
| `max_hosts` | integer | 100 | Names per execution (1–500) |
| `max_origins` | integer | 64 | Candidate IPs (1–256) |
| `max_probes` | integer | 500 | Name-IP probes (1–2000) |
| `concurrency` | integer | 4 | Requests in parallel (1–16) |
| `request_timeout_ms` | integer | 8000 | Per request, maximum 30000 |
| `timeout_ms` | integer | 180000 | Whole execution, maximum 600000 |

Unknown fields, invalid IPs in `origins`, IPs in `hosts` (without a name
there is no SNI or Host to compare), an invalid scheme or port and out-of-range
caps are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `hosts` | `any` | A name, a list, URLs (the host is taken), objects, `subdomain` findings of [subdomain-enum](subdomain-enum.md). IPs and invalid names are ignored; a leading `*.` is stripped |
| input `origins` | `any` | Candidate IPs: any string that is an IP, also inside lists and objects (up to 5 levels, 20000 values). Those netguard does not allow are discarded with a warning |
| output `result` | `edgeshieldresult` | `hosts` (per name `host`, `state`, `cname`, `addresses`, `edge_addresses`, `direct_addresses`, `providers` with `signals`, `edge_response` with status, server, title, Location, fingerprint and SPKI, `origins` with outcome and signals), `origins`, `probes`, `protected`, `unprotected`, `warnings`, `findings`, `incomplete` |
| output `protected` | `any` | The `protected` names: `host`, `providers`, `waf` |
| output `unprotected` | `any` | The `unprotected` names, as a list of strings. **Emitted only if not empty**: the downstream branch does not start if all names are protected |
| output `findings` | `findings` | `edge-exposure` findings |

The UI is a table with the columns `host`, `check`, `target`, `outcome`,
`severity`, `detail`.

**When the `findings` output is not there.** If a DNS resolution fails for a
reason other than `NXDOMAIN`, if the names exceed `max_hosts`, the candidate
IPs `max_origins` or the probes `max_probes`, or if time runs out: the
previous run's findings stay open, and `result.incomplete` says why. A name
that does not respond (`unreachable`) and an origin that does not respond are
outcomes, not errors.

## Findings

Kind `edge-exposure`. Asset: the examined name. Port and protocol `tcp` those
of `port`.

| Key | Severity | Meaning |
|---|---|---|
| `origin-bypass/<ip>` | `high` | The IP serves the same site skipping a WAF (Cloudflare, Akamai, Imperva, Sucuri). Evidence: `ip`, `providers`, `status`, `edge_status`, `body_match`, `title_match`, `location_match`, `cert_matches_host`, `spki_match` |
| `origin-bypass/<ip>` | `medium` | As above, behind a CDN without a WAF by default |
| `mixed-edge/<provider>` | `medium` | The name is the provider's (which publishes its ranges) but also resolves to addresses outside them: whoever receives those reaches the server directly. Evidence: `provider`, `edge_addresses`, `direct_addresses`, `signals` |
| `no-waf` | `low` | Name reachable without a recognized CDN or WAF. Evidence: `addresses`, `cname`, `server` |

For Akamai, Sucuri and Bunny, which do not publish their ranges, `mixed-edge`
is not evaluated.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Heavy scan only on the unprotected subdomains

```json
{"origin_check": false}
```

[subdomain-enum](subdomain-enum.md) with `iterate` off passes all the names;
edge-shield splits them and the `unprotected` port passes to
[split](split.md) only the names without a CDN or WAF: [nuclei-scan](nuclei-scan.md)
runs once for each. If they are all protected the branch does not start.

```
subdomain-enum ──subdomains──▶ edge-shield ──unprotected──▶ split ──▶ nuclei-scan ──▶ notify
```

### Cloud origins reachable by skipping the WAF

```json
{"hosts": ["www.example.com", "shop.example.com"], "concurrency": 2}
```

[cloud-inventory](cloud-inventory.md) with `iterate` off sends all the public
assets (output `assets`) to the `origins` port: each IP is probed with the
SNI and Host of the two sites. A high `origin-bypass` ends up in
[finding-correlate](finding-correlate.md) with the CVEs of the same server,
and [risk-score](risk-score.md) puts it at the top.

```
cloud-inventory ──assets──▶ edge-shield.origins ──findings──▶ finding-correlate ──▶ risk-score
```

### Known origin IPs, site on a non-standard port

```json
{"hosts": ["portal.example.com"], "origins": ["198.51.100.20", "198.51.100.21"], "port": 8443, "ranges_offline": true}
```

The origin servers' IPs are already known. The site responds on 8443; the
provider lists are read from the embedded snapshot, without downloading them.
[jira-ticket](jira-ticket.md) opens a ticket for each bypass.

## Limits

- The headers are read from a single response, that of the first address: a
  provider configured not to reveal itself (headers stripped, CNAME pointing
  directly to a dedicated IP) can slip through. A CDN not in the catalog
  turns out `unprotected`.
- The presence of a WAF by default does not say its rules are active: `waf`
  describes the product, not the configuration.
- The origin comparison is a heuristic: an application that changes a lot
  between two requests (personalized content, A/B tests) may not match, an
  origin that serves a maintenance page with the same title and a valid
  certificate does match. The evidence says which signals decided.
- Candidate IPs are not discovered: they arrive from the inventory or the
  config. Looking up the origin in DNS archives, certificates or Internet
  scan engines is out of scope (and against the terms of use of many
  sources).
- Azure Front Door is recognized from the ranges only if the ServiceTags
  have been downloaded: the cloudranges snapshot keeps only the regional
  tags.
- The Imperva snapshot is the one published in November 2026: with the API
  unreachable, more recent ranges are not seen.

## Security

- All connections (edge, origins, Imperva's API, cloudranges lists) and the
  DNS queries go through netguard; the candidate IPs that netguard does not
  allow are discarded before probing them.
- A single GET `/` per name and per origin, without cookies, credentials or
  headers other than a browser's; no redirect followed, body read at most up
  to 256 KiB, headers up to 64 KiB.
- The Location in evidence is reduced to scheme, host and path: the query may
  carry tokens.
- The Imperva API URL is overridden only with `EDGESHIELD_IMPERVA_URL`, which
  exists for tests; the downloaded ranges are validated (no prefixes wider
  than /12 in IPv4 and /24 in IPv6, at most 500).

## Related plugins

- [subdomain-enum](subdomain-enum.md), [surface-scope](surface-scope.md):
  where the names come from.
- [cloud-inventory](cloud-inventory.md): the candidate IPs as origin.
- [nuclei-scan](nuclei-scan.md), [web-fingerprint](web-fingerprint.md):
  to run on the `unprotected` names.
- [dangling-dns](dangling-dns.md): the same cloudranges lists, for the
  abandoned IPs.
- [finding-correlate](finding-correlate.md), [risk-score](risk-score.md).
