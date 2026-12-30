# web-misconfig

Category `webappscan`, binary `web-misconfig` (`plugins/webmisconfig`),
subprocess runtime. It needs no system commands: a base rootfs is enough, plus
the CA certificates if you check https sites.

## What it does

On a URL it checks the web server and application misconfigurations that do
not depend on a specific file. The checks are split into six groups, which
`checks` lets you choose:

| Group | Requests | What it looks for |
|---|---|---|
| `cors` | 2 GETs to the URL, with `Origin: https://checkmate.invalid` and with `Origin: null` | `Access-Control-Allow-Origin` that reflects the received Origin, that accepts `null`, or `*` together with `Access-Control-Allow-Credentials: true` |
| `methods` | 1 OPTIONS to the URL | dangerous methods declared in `Allow` (or `Public`, for IIS): PUT, DELETE, TRACE, TRACK, CONNECT and the WebDAV methods |
| `trace` | 1 TRACE to the URL, with a random marker header | the marker echoed back in the body: TRACE enabled |
| `directory-listing` | 9 GETs: the URL and `/uploads/`, `/images/`, `/files/`, `/static/`, `/assets/`, `/backup/`, `/media/`, `/downloads/` under its path | a server-generated index: `Index of /` (Apache, nginx, lighttpd), `Directory listing for /` (Python), `Directory Listing For` (Tomcat), `[To Parent Directory]` (IIS), `Directory: /` (Jetty) |
| `security-txt` | 1 GET to `/.well-known/security.txt`, always at the origin root | file missing (or without `Contact:`), or with `Expires` in the past |
| `error-page` | no extra ones: it uses the baseline | stack traces (Python, Java, .NET, Node, Go), debug pages (Django, Laravel, Symfony, Rails, Werkzeug, ASP.NET), PHP errors, Spring's Whitelabel, `product/version` in the body (Apache, nginx, Tomcat, IIS...) |

**The baseline.** Before the checks the plugin requests a random path that
certainly does not exist (`/checkmate-<16 hex digits>-inesistente/`). The
response serves twice: it is the error page that the `error-page` group
examines, and it protects the directory listing from soft 404s. If even the
baseline has an index signature, the server responds that way to everything:
the listing outcome is `inconclusive` and there is no finding. If the baseline
has no response, the site is considered unreachable.

**Never methods that write.** Only GET, OPTIONS and a TRACE, which by
definition echoes the request. PUT, DELETE and the WebDAV methods are never
sent, not even to verify: for those only what the server declares is reported,
and the verification stays manual. The code refuses any other method even if a
future check were to ask for it.

**The test Origin.** `https://checkmate.invalid` is under `.invalid`
(RFC 2606), which no one can register: a reflected origin proves the server
accepts any site.

Of each response at most 64 KiB are read; the headers are capped at 64 KiB.
Redirects are not followed: with `follow_redirects` at most 3, and only to the
same origin (same scheme, host and port). A redirect elsewhere stops there: the
other site is not in the config. The requests go through `netguard`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | URL to check. Without a scheme `https://` is assumed. http and https only. Credentials, query and fragment are discarded. Empty = from the upstream node |
| `url_path` | string | — | Field to read the URL from if an object arrives on the input |
| `checks` | list of strings | all | A subset of `cors`, `methods`, `trace`, `directory-listing`, `security-txt`, `error-page`. An unknown name is an error |
| `follow_redirects` | boolean | `false` | Follows up to 3 redirects on the same origin |
| `timeout_ms` | integer | 60000 | For the whole execution, maximum 120000. Each request has at most 15 seconds anyway |
| `delay_ms` | integer | 0 | Pause between one request and the next, 0–10000 |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates |

Unknown fields, out-of-range values and URLs over 4096 characters are rejected
with an error.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `url` | `any` | URL to check (string or object, see `url_path`) |
| output `result` | `misconfigresult` | Full outcome, always emitted |
| output `findings` | `findings` | `web-misconfig` findings |
| output `responses` | `httpresponse` | GET pages downloaded by the checks, only with `emit_responses`; same port as `web-crawl`, to feed `detect` |

`result` contains `url` (the cleaned URL), `baseline` (`path`, `status`,
`length`), `checks` (for each check `check`, `status`, `outcome`), `findings`
(the count), `requests` (the requests sent), and `errors`/`error` if something
did not respond.

`outcome` is `found`, `ok`, `inconclusive` (listing signature on the
nonexistent path too) or `error`.

**When the `findings` output is absent.** If the baseline has no response (site
unreachable, TLS, netguard block) the node does not fail: `result` reports
`error` and `findings` is not emitted. The same if even a single request gets
no response, times out or receives a 429 or a 503: the list would be
incomplete and the host would close that check's findings as if they were
fixed. With 429s it is worth raising `delay_ms`.

The UI is a table with the columns `check`, `status`, `outcome`, `severity`,
`detail`.

## Findings

Kind always `web-misconfig`. Asset: the URL reduced to scheme, host and path,
without a trailing slash (`https://example.com`, `https://example.com/app`),
as for `http-exposure`. Key: the check; for the directory listing
`directory-listing:` followed by the path relative to the URL.

| Key | Severity | Meaning |
|---|---|---|
| `cors-reflected-origin` | `high` | Arbitrary Origin reflected with `Access-Control-Allow-Credentials: true`: any site reads the visitor's authenticated pages |
| `cors-reflected-origin` | `medium` | Arbitrary Origin reflected, without credentials |
| `cors-null-origin` | `high` | `Origin: null` accepted with credentials |
| `cors-null-origin` | `low` | `Origin: null` accepted, without credentials |
| `cors-wildcard-credentials` | `low` | `*` with `Allow-Credentials: true`: rejected by browsers, but a sign of a careless configuration |
| `trace-enabled` | `medium` | TRACE echoes the request, headers included (Cross-Site Tracing) |
| `methods-allowed` | `low` | `Allow` declares dangerous methods. Evidence: `methods` |
| `directory-listing:/`, `directory-listing:/uploads/`, ... | `medium` | Automatic index. Evidence: `signature`, `entries` (the first 10 names), `entries_total` |
| `error-page-verbose` | `medium` | Stack trace or debug page. Evidence: `signatures`, `versions` |
| `error-page-verbose` | `low` | Only software and version (or Spring's Whitelabel) |
| `security-txt` | `info` | `/.well-known/security.txt` missing |
| `security-txt` | `low` | `security.txt` with `Expires` in the past |

A valid security.txt produces no finding: an open one is resolved. Every
evidence also reports `status` and, for the non-GET requests, `method`. The
Key does not change with the origins, methods or signatures found: those go in
the evidence, so a change comes out as "changed" and not as a new finding.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Configuration of a public site

```json
{"url": "https://www.example.com", "delay_ms": 200}
```

All the groups on the home page of a site in production: fifteen requests, one
every 200 ms. A `high` `cors-reflected-origin` must be fixed at once: any site
the users visit can read their data. [risk-score](risk-score.md) orders the
findings and [markdown-report](markdown-report.md) makes a report of them.

```
web-misconfig ──findings──▶ risk-score ──findings──▶ markdown-report
```

### CORS and methods of an API

```json
{"url": "https://api.example.com/v1", "checks": ["cors", "methods", "trace"]}
```

For a backend called from the browser, CORS and methods matter most: four
requests in all, plus the baseline. [remediation-advisor](remediation-advisor.md)
explains how to narrow the allowed origins and [notify](notify.md) sends the
plan.

```
web-misconfig ──findings──▶ remediation-advisor ──report──▶ notify
```

### Internal panel with a self-signed certificate

```json
{"url": "https://192.0.2.40:8443/app", "checks": ["directory-listing", "error-page"],
 "follow_redirects": true, "insecure_tls": true}
```

An internal application reached by IP: directory listing under `/app` and the
error page, accepting the invalid certificate and following the redirect (on
the same origin) to the landing page. [finding-filter](finding-filter.md)
removes the accepted exceptions and [jira-ticket](jira-ticket.md) opens a
ticket for each problem.

```
web-misconfig ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Configuration of all the subdomains

```json
{"timeout_ms": 90000}
```

Without `url`, the URL arrives from the upstream node:
[subdomain-enum](subdomain-enum.md) sends one subdomain per round (a bare
name, so `https://` is assumed) and `web-misconfig` runs once for each.
`collect` gathers the findings of all the rounds and
[markdown-report](markdown-report.md) puts them into a single report.

```
subdomain-enum ──subdomain──▶ web-misconfig ──findings──▶ collect ──▶ markdown-report
```

## Limits

- CORS is tried with two fixed Origins. Rules that allow only certain forms (a
  suffix, a prefix, any subdomain of the site) are not recognized: those need
  a manual check.
- The dangerous methods are read from `Allow`, which often does not match what
  the server actually accepts, one way or the other. The plugin does not try
  them: a `methods-allowed` must be verified by hand.
- The common directories are fixed; a directory with an index but a different
  name is not seen. An index served with a status other than 200 is not
  recognized.
- The error page is a single one, that of a 404 on a random path: the stack
  traces that appear only with malformed input or a 500 error are not seen
  (triggering them would mean sending hostile input).
- The signatures read the first 64 KiB of the response.
- Redirects are not followed by default: for a URL that responds with a 301
  give the final URL or enable `follow_redirects`.
- `security.txt` is also checked by `http-exposure`, with a different Key and a
  different kind: anyone using the two plugins together can exclude the group
  with `checks`.

## Security

- Only GET, OPTIONS and a bodyless TRACE: the plugin does not write, does not
  submit forms, does not try credentials and never sends PUT, DELETE or WebDAV
  methods.
- The URL's credentials, query and fragment are discarded before the first
  request: they are not sent to the site nor do they appear in the result,
  errors and asset.
- The test Origin is under `.invalid`, which no one can register; the TRACE
  marker is random on every run.
- The requests go through `netguard`: cloud and link-local metadata are always
  blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`. With
  `follow_redirects` it stays on the same origin.
- About fifteen requests per run; `delay_ms` keeps the load low on fragile
  sites. The `User-Agent` is fixed (`checkmate-web-misconfig/0.1`), so the
  requests are recognizable in the logs.

## Related plugins

- [http-headers](http-headers.md): the security headers of the same URL.
- [http-exposure](http-exposure.md): files published by mistake.
- [tls-check](tls-check.md): the site's certificate.
- [subdomain-enum](subdomain-enum.md): to check every subdomain.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): to process the findings downstream.
