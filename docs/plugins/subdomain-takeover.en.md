# subdomain-takeover

Category `scan`, binary `subdomain-takeover` (`plugins/subtakeover`),
subprocess runtime. It needs no system commands: a base rootfs with
`/etc/resolv.conf`, or an explicit `resolver`, is enough.

## What it does

Looks for subdomains exposed to takeover: a CNAME record pointing to an
external service (an S3 bucket, a GitHub Pages site, a Heroku app, an Azure
Web App, a Shopify store...) from which the resource has been removed. Anyone
who creates, at that service, a resource with the same name takes control of
the subdomain: they publish pages on it, read the domain's cookies, do
phishing with a credible address.

For each name:

1. **CNAME chain.** The plugin queries the resolver with DNS queries it
   builds itself (A, then AAAA if needed) and follows the CNAMEs to the end,
   at most 10 names and 6 queries. `net.Resolver` is not enough: it does not
   say where a chain that leads to a nonexistent name ends, which is exactly
   the case to recognize. A truncated response is retried over TCP; a
   circular chain or an rcode other than NOERROR/NXDOMAIN (SERVFAIL, REFUSED)
   is an error.
2. **Service.** The first target in the chain that matches a suffix in the
   catalog gives the service.
3. **NXDOMAIN.** If the chain ends on a name that does not exist:
   - for the services where the name is registered at the service itself
     (Azure, Elastic Beanstalk) this is already confirmation: `high`;
   - for the other catalog services, and for any other target, it is a
     dangling CNAME: `medium`.
4. **Confirmation GET.** If the target exists and the service has a
   signature, a single `GET /` to the subdomain (Host and SNI of the
   subdomain, connection to one of the addresses resolved with the same
   resolver). The page that the service shows for an unassigned name ("There
   isn't a GitHub Pages site here.", "NoSuchBucket", "No such app"...)
   confirms it: `high`.

A name with no CNAME, or with a CNAME to a target that exists and is not in
the catalog, produces no finding and receives no GET.

**The catalog.** It is in `plugins/subtakeover/fingerprints.json`, embedded
in the binary: for each service the id (the finding's Key), the CNAME
suffixes (with `*` as a wildcard: `s3-website*.amazonaws.com`), the page
signatures, the expected status and whether NXDOMAIN alone is enough. It
contains 31 services, among them Amazon S3, GitHub Pages, Heroku, Azure
(Cloud Services, App Service, Traffic Manager, Storage, CDN, API Management),
Elastic Beanstalk, Shopify, Fastly, Netlify, Zendesk, Ghost, Pantheon, Surge,
Tumblr, WordPress.com, Read the Docs, Bitbucket, ngrok, Kinsta. The main
source is
[can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz). The
catalog is updated with a new version of the plugin, not from the config; a
test verifies its shape.

**Observation only.** The plugin creates nothing, registers nothing and
claims nothing at any service: DNS queries and at most one GET per name,
toward the names that the config or the upstream node indicate.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `hosts` | list of strings | — | Subdomains to check (as URLs too: the host is taken from them). At most 1000. An invalid name, an IP or a name without a dot is an error. Empty = from the upstream node |
| `host_path` | string | — | Field to read the names from if an object arrives on the input |
| `resolver` | string | system | IP of the recursive resolver, optional port (`1.1.1.1`, `9.9.9.9:53`, `[2001:db8::53]:53`). No names. Empty = the first `nameserver` in `/etc/resolv.conf` |
| `scheme` | string | `http` | Scheme of the confirmation GET: `http` or `https` |
| `http_check` | boolean | `true` | Off, the plugin sends only DNS queries |
| `concurrency` | integer | 10 | Names checked in parallel, 1–50 |
| `max_hosts` | integer | 500 | Names per execution, 1–1000 |
| `timeout_ms` | integer | 120000 | For the whole execution, maximum 600000. Each DNS query has at most 5 seconds, the GET 10 |

Unknown fields and out-of-range values are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `hosts` | `any` | A name, a string with several names separated by spaces or commas, a list of names, a list of objects with `name`, `host` or `hostname` (the `subdomains` output of [subdomain-enum](subdomain-enum.md)), or an object with a `subdomains` or `hosts` list |
| output `result` | `takeoverresult` | Full result, always emitted |
| output `findings` | `findings` | `subdomain-takeover` findings |

With `subdomain-enum` you wire the `subdomain` port (one name per iteration,
with `iterate` on) or the `subdomains` port (all together, with `iterate:
false`) to the `hosts` input. Input values that are not hostnames are
discarded with a warning; duplicates are removed.

`result` contains `hosts` (for each name `host`, `cname_chain`, `service`,
`outcome`), `checked`, `vulnerable`, `findings`, `warnings`, and
`errors`/`error` if something did not answer. `outcome` is `vulnerable`
(confirmed), `dangling` (dangling CNAME), `ok`, `no-cname` or `error`.

**When the `findings` output is missing.** If even a single name does not
answer (resolver unreachable, SERVFAIL, timeout, failed confirmation GET), or
if the names exceed `max_hosts` and some are not checked, the node does not
fail but `findings` is not emitted: with a partial list the host would close
the findings of the names not looked at as if they were fine.

The UI is a table with the columns `host`, `cname`, `service`, `outcome`,
`severity`, `detail`.

## Findings

Kind always `subdomain-takeover`. Asset: the checked subdomain, lowercased
and without a trailing dot. Key: the id of the catalog service
(`github-pages`, `aws-s3`, `azure-websites`...), or `dangling-cname` for an
NXDOMAIN outside the catalog.

| Case | Key | Severity |
|---|---|---|
| Service confirmed by the NXDOMAIN (Azure, Elastic Beanstalk) | service id | `high` |
| Service confirmed by the GET page | service id | `high` |
| Target of a catalog service that does not exist, with no confirmation possible | service id | `medium` |
| Target outside the catalog that does not exist | `dangling-cname` | `medium` |

Evidence: `cname_chain`, `nxdomain`, `service`, `confirmed_by` (`nxdomain` or
`http-fingerprint`) and, for the GET, `http_status`, `fingerprint` (the
signature found) and `scheme`. The references are those of the service in the
catalog.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Takeover on every subdomain found in the certificates

```json
{"concurrency": 20, "max_hosts": 500}
```

[subdomain-enum](subdomain-enum.md) with `iterate: false` passes the whole
list on the `subdomains` port; the plugin checks up to 500 names, 20 at a
time, and [notify](notify.md) alerts. A `high` finding is a subdomain that
anyone can claim today: the DNS record must be removed.

```
subdomain-enum (iterate: false) ──subdomains──▶ subdomain-takeover ──findings──▶ notify
```

### Known names with a chosen resolver

```json
{"hosts": ["shop.example.com", "docs.example.com", "status.example.com"], "resolver": "9.9.9.9"}
```

A fixed list of subdomains pointing to external services, resolved with a
public resolver instead of the system one (useful if the internal one answers
with different zones). [jira-ticket](jira-ticket.md) opens a ticket for each
dangling record.

```
subdomain-takeover ──findings──▶ jira-ticket
```

### DNS only, without contacting the services

```json
{"hosts": ["app.example.com", "cdn.example.com"], "http_check": false}
```

DNS queries only: CNAMEs toward nonexistent names (Azure, Elastic Beanstalk
and every NXDOMAIN) are recognized, but not the services that only confirm
from the page, like S3 or GitHub Pages. [risk-score](risk-score.md) and
[markdown-report](markdown-report.md) order them into a report.

```
subdomain-takeover ──findings──▶ risk-score ──findings──▶ markdown-report
```

## Limits

- CNAME only: takeovers via NS records delegated to zones that no longer
  exist, via MX, or via A records toward released cloud IPs are not looked
  for.
- A service outside the catalog with the target still existing is not
  recognized; one outside the catalog with NXDOMAIN is only `medium`, to be
  verified by hand (the name might not be registrable by third parties).
- Signatures change when the services change their pages: an old signature
  gives a false negative. Some catalog services have over time added domain
  ownership verification that makes the takeover impossible even with the
  page present: a `high` should be confirmed before opening an incident.
- The GET does not follow redirects and does not verify the certificate: a
  service that shows the page only after a redirect (e.g. to https) is not
  confirmed with `scheme: http`; try `scheme: https`.
- A resolver that rewrites NXDOMAINs (provider search pages) hides the
  dangling CNAMEs: use a resolver that does not do this.
- A single name with no answer is enough for the `findings` output not to be
  emitted in that run.

## Security

- No action at the services: no registrations, no resource creation, no
  login. DNS queries and at most one `GET /` with no parameters per name,
  only for the names on a catalog service that resolve.
- The connections to the resolver and the GET go through `netguard`: cloud
  metadata and link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`. The GET goes to an address resolved with the
  same resolver, checked by netguard before the connect.
- The resolver is given only as an IP: no names to resolve with another
  resolver.
- HTTP responses are limited to 64 KiB, headers to 32 KiB; DNS responses to
  the protocol maximum. The `User-Agent` is fixed
  (`checkmate-subdomain-takeover/0.1`).

## Related plugins

- [subdomain-enum](subdomain-enum.md): the subdomains to check.
- [dns-mail](dns-mail.md), [rdap-domain](rdap-domain.md): the other DNS and
  registration checks of the domain.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [jira-ticket](jira-ticket.md), [notify](notify.md): to handle the findings
  downstream.
