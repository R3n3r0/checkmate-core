# http-exposure

Category `webappscan`, binary `http-exposure` (`plugins/httpexposure`),
subprocess runtime. It needs no system commands: a base rootfs is enough, with
the CA certificates if https sites are checked.

## What it checks

Under a base URL, it looks for sensitive resources that end up published by
mistake. The list is fixed and compiled into the plugin; the config can only
select a subset of it.

| Path | Method | Required signature |
|---|---|---|
| `/.git/HEAD` | GET | `ref: refs/...` or a 40-character hash |
| `/.git/config` | GET | `[core]` and `repositoryformatversion =` |
| `/.env` | GET | at least half of the meaningful lines are `KEY=value`, and it is not HTML |
| `/.DS_Store` | GET | binary header `\0\0\0\1Bud1` |
| `/server-status` | GET | mod_status (Apache) or stub_status (nginx) page |
| `/server-info` | GET | `Apache Server Information` |
| `/phpinfo.php` | GET | `phpinfo()` and `PHP Version` |
| `/actuator` | GET | JSON with `_links.self` |
| `/actuator/env` | GET | JSON with `propertySources` |
| `/actuator/heapdump` | HEAD | 200, binary type, non-zero length. Never downloaded |
| `/.svn/entries` | GET | format number (svn ≥ 1.7) or `dir` entry (earlier formats) |
| `/backup.zip` | HEAD | 200, `application/zip` or binary, non-zero length |
| `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql` | HEAD | 200, SQL type, text or binary, non-zero length |
| `/wp-config.php.bak` | GET | `define('DB_NAME'...)` and `DB_USER` or `DB_PASSWORD` |
| `/config.json` | GET | a JSON object |
| `/swagger.json`, `/openapi.json`, `/api-docs` | GET | JSON with `swagger`/`openapi` and `paths`/`info`; for `/api-docs` also the Swagger UI page |
| `/debug/pprof/` | GET | `net/http/pprof` index |
| `/metrics` | GET | Prometheus text format (`# HELP` and `# TYPE`) |
| `/.well-known/security.txt` | GET | `Contact:` field (RFC 9116) |
| `/robots.txt` | GET | at least one `User-agent:` line |

**Against soft-404s.** A 200 status is never enough: every check verifies the
content signature. Before the checks, the plugin requests, with GET and with
HEAD, a random path that certainly does not exist
(`/checkmate-<16 hex digits>-inesistente`). If a check's signature appears
there too, the server answers everything the same way: the outcome is
`inconclusive` and there is no finding. The same goes for the HEADs of binary
files, against catch-alls that answer 200 with the same type for every path.

**Read-only.** Only GET and HEAD, with no parameters. The files that can be
huge (heap dumps, archives, SQL dumps) are checked with HEAD: status, type and
length, without downloading them. At most 64 KiB is read from each response;
the response headers are capped at 64 KiB. Redirects are **not** followed: a
302 to the login page is not the resource.

**No secrets in the evidence.** For a `.env` only the key names are reported
(at most 50), never the values. For `.git/config` only whether there is a
remote, not its URL (which can contain a token). For `config.json` the names
of the top-level keys and the paths of keys with sensitive names, without
values. For `wp-config.php.bak` the names of the constants found.

`/.well-known/security.txt` and `/robots.txt` are always looked for at the
root of the origin, even if the base URL has a path. The other paths are
appended to the base path: with `https://example.com/app` it checks
`https://example.com/app/.git/HEAD`.

The requests pass through `netguard`: cloud metadata endpoints and link-local
are blocked.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | Base URL. Without a scheme `https://` is assumed. http and https only. Credentials, query and fragment are dropped. Empty = from the upstream node |
| `url_path` | string | — | Field to read the URL from when an object arrives on the input |
| `checks` | list of strings | all | Subset of the table's paths (e.g. `["/.git/HEAD", "/.env"]`). The leading slash can be omitted. An unknown path is an error |
| `concurrency` | integer | 4 | Requests in parallel, 1–10 |
| `timeout_ms` | integer | 60000 | Of the whole run, maximum 120000. Each request still gets at most 15 seconds |
| `delay_ms` | integer | 0 | Pause of each worker after each request, 0–10000 |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates |

Unknown fields, out-of-range values and URLs over 4096 characters are rejected
with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `url` | `any` | Base URL (string or object, see `url_path`) |
| output `result` | `exposureresult` | Full outcome, always emitted |
| output `findings` | `findings` | `http-exposure` finding |
| output `responses` | `httpresponse` | Responses downloaded by the checks, only with `emit_responses`; same port as `web-crawl`, to feed to `detect` |

`result` contains `url` (the cleaned base), `baseline` (`path`, `status`,
`length`, `head_status` of the nonexistent path), `checks` (for each path
`path`, `status`, `outcome`), `exposed` (how many resources are exposed),
`findings` (the number), and `errors`/`error` if something did not respond.

`outcome` is `exposed`, `not-found`, `inconclusive` (the signature also
appears on the nonexistent path), `info` (security.txt, robots.txt) or
`error`.

**When the `findings` output is missing.** If the baseline gets no response
(unreachable site, TLS, netguard block) the node does not fail: `result`
reports `error` and `findings` is not emitted. The same if even a single check
got no response, or got a 429 or a 503: the list would be incomplete and the
host would close the finding for that path. In that case it is better to
increase `delay_ms` or reduce `concurrency`.

The UI is a table with the columns `path`, `status`, `outcome`, `severity`,
`detail`.

## Finding

Kind always `http-exposure`. Asset: the base URL reduced to scheme, host and
path, with no trailing slash (`https://example.com`,
`https://example.com/app`). Key: the checked path, with the leading slash.

| Key | Severity | Meaning |
|---|---|---|
| `/.git/HEAD`, `/.git/config` | `high` | Downloadable git repository |
| `/.env` | `high` | Environment file with secrets. Evidence: `keys`, `keys_total`, `values_redacted` |
| `/actuator/env` | `high` | Spring Boot properties and environment variables. Evidence: `property_sources`, `active_profiles` |
| `/actuator/heapdump` | `high` | Downloadable JVM heap dump |
| `/.svn/entries` | `high` | Subversion working copy |
| `/backup.zip`, `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql` | `high` | Downloadable backup or dump. Evidence: `content_type`, `content_length` |
| `/wp-config.php.bak` | `high` | Cleartext copy of the WordPress configuration |
| `/server-status`, `/server-info` | `medium` | Web server status or configuration |
| `/phpinfo.php` | `medium` | phpinfo(). Evidence: `php_version` |
| `/debug/pprof/` | `medium` | Go profiler |
| `/config.json` | `medium` | JSON with keys bearing sensitive names (`password`, `secret`, `token`, `api_key`, `auth`...) |
| `/config.json` | `low` | JSON without sensitive keys |
| `/actuator` | `low` | Index of the actuator endpoints |
| `/.DS_Store` | `low` | List of the directory's files |
| `/swagger.json`, `/openapi.json`, `/api-docs` | `low` | Public API specification |
| `/metrics` | `low` | Public Prometheus metrics |
| `/.well-known/security.txt` | `info` | Always emitted: "present" or "absent", so that its appearance or disappearance shows up as a change |
| `/.well-known/security.txt` | `low` | Present but with `Expires` in the past |
| `/robots.txt` | `info` | Present. Evidence: `disallow` (up to 50 excluded paths), `disallow_total` |

Each evidence also reports `status` (for exposed resources) and `method`.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply their config to the node.

### Full check of a site, taking it slow

```json
{"url": "https://www.example.com", "concurrency": 2, "delay_ms": 200}
```

All the table's checks on a production site, two requests at a time with a
200 ms pause: about thirty requests in all, spread over time. A slow pace also
means fewer 429s and 503s, which would make the run's `findings` output
disappear. [risk-score](risk-score.md) ranks the findings and
[markdown-report](markdown-report.md) turns them into a report.

```
http-exposure ──findings──▶ risk-score ──findings──▶ markdown-report
```

### Only the serious exposures of an application in a subdirectory

```json
{"url": "https://example.com/app",
 "checks": ["/.git/HEAD", "/.git/config", "/.env", "/backup.sql", "/dump.sql", "/wp-config.php.bak"]}
```

With a path in the URL the paths are appended to it
(`https://example.com/app/.git/HEAD`); `security.txt` and `robots.txt`, which
always live at the root, are not requested here. `checks` limits the scan to
repositories, secrets and dumps, all of `high` severity.
[finding-filter](finding-filter.md) removes any accepted exceptions and
[jira-ticket](jira-ticket.md) opens a ticket for each exposed resource.

```
http-exposure ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Internal Spring Boot application with a self-signed certificate

```json
{"url": "https://192.0.2.30:8443",
 "checks": ["/actuator", "/actuator/env", "/actuator/heapdump", "/metrics"],
 "insecure_tls": true}
```

For a Java service reached by IP with an invalid certificate: only the
actuator endpoints and the metrics. The heap dump is checked with a HEAD,
without downloading it. [remediation-advisor](remediation-advisor.md) shows
how to close whatever turns out to be exposed and `notify` sends the plan.

```
http-exposure ──findings──▶ remediation-advisor ──report──▶ notify
```

### Known exposures plus detect's declarative ruleset

```json
{"url": "https://www.example.com", "emit_responses": true}
```

With `emit_responses` the plugin exposes the `responses` port with the
responses already downloaded by the checks. [detect](detect.md) applies its
declarative ruleset to them (server and framework versions, debug pages)
without redoing the requests: `http-exposure`'s hand-written recognizers and
`detect`'s data rules add up over the same responses. `collect` gathers the
findings and [finding-correlate](finding-correlate.md) groups them by host.

```
http-exposure ──responses──▶ detect ──findings──▶ collect ──▶ finding-correlate
```

### Exposures across all subdomains

```json
{"concurrency": 4, "timeout_ms": 90000}
```

Without `url`, the URL comes from the upstream node:
[subdomain-enum](subdomain-enum.md) sends one subdomain per round (a bare
name, so `https://` is assumed) and `http-exposure` runs once for each.
`collect` gathers the findings of all the rounds and
[markdown-report](markdown-report.md) puts them into a single report.

```
subdomain-enum ──subdomain──▶ http-exposure ──findings──▶ collect ──▶ markdown-report
```

### Full flow with a fixed URL

Not a manifest example: the same check as the first example, with the URL
coming from a `constant` node.

```json
{
  "name": "esposizioni sito",
  "nodes": [
    {"key": "url", "name": "Sito", "plugin_id": "constant@subprocess",
     "config": {"value": "https://www.example.com"}},
    {"key": "exp", "name": "Esposizioni", "plugin_id": "http-exposure@subprocess",
     "config": {"concurrency": 2, "delay_ms": 200}}
  ],
  "edges": [
    {"from_key": "url", "from_port": "out", "to_key": "exp", "to_port": "url"}
  ]
}
```

The findings are saved and compared with the previous run: a `.env` removed
from the site shows up as resolved on the next run.

## Limits

- The list is fixed: no custom paths, no variants (`.env.local`,
  `backup.tar.gz`). A new path needs a new version of the plugin.
- The HEADs of binary files trust the declared status, type and length: a
  server that answers 200 with that type only for that path is flagged even if
  the file is empty or fake. A server that does not answer HEADs (405) is not
  flagged.
- The signatures read the first 64 KiB: a larger `config.json` is not
  interpreted and produces no finding.
- The soft-404 check uses a single random path: a server that answers
  differently per extension or per directory can still produce false
  positives, which the content signatures reduce but do not eliminate.
- Redirects are not followed: a resource reachable only after a redirect (e.g.
  from http to https) is not seen. Point directly at the final URL.
- A single check with no response is enough for the `findings` output not to
  be emitted in that run.

## Environment variables

None. `NETGUARD_BLOCK_PRIVATE` applies as with the other network plugins, and
must be listed in `PLUGIN_ENV_ALLOW`.

## Security

- Only `GET` and `HEAD` with no parameters: the plugin does not write, does
  not submit forms and does not try credentials. The potentially huge files
  are never downloaded.
- Credentials, query and fragment of the base URL are dropped before the first
  request: they are not sent to the site nor do they appear in the result,
  errors and asset.
- No secrets end up in the evidence: for a `.env` or a `config.json` only the
  key names, for `.git/config` only whether there is a remote.
- The requests pass through `netguard`: cloud metadata and link-local are
  always blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`. Redirects
  are not followed.
- The requests are about thirty per run: with `concurrency` and `delay_ms` the
  load on fragile sites is kept low. The `User-Agent` is fixed
  (`checkmate-http-exposure/0.1`), so the requests can be recognized in the
  logs.

## Related plugins

- [http-headers](http-headers.md): the security headers of the same URL.
- [tls-check](tls-check.md): the site's certificate.
- [subdomain-enum](subdomain-enum.md): to check all the subdomains.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): to process the findings downstream.
