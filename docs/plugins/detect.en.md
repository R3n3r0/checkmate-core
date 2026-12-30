# detect

Category `webappscan`, binary `detect` (`plugins/detect`), dual runtime:
`.so` in-process (trusted, signed) or sandboxed subprocess. It does no network:
it analyzes HTTP responses already downloaded by another node, so it can run
in-process.

## What it does

It applies a **declarative** detection ruleset (rules as data, not code) to the
HTTP responses it receives on the `responses` port, and emits a finding for each
rule that matches. It is the Go-native replacement for nuclei's matching on the
short tail: the ruleset is embedded in the binary, no external template, no
request at runtime. The engine is the
[`plugins/detectengine`](../../plugins/detectengine) library; the responses
arrive from the `responses` port of a web fetcher ([web-crawl](web-crawl.md),
[http-exposure](http-exposure.md), [web-fingerprint](web-fingerprint.md),
[web-misconfig](web-misconfig.md), [http-headers](http-headers.md)).

A rule matches a response when the status is among those allowed (if given), any
word pre-filter passes, and **all** its conditions hold (on body or headers, by
regex or substrings, with AND/OR and negation). A regex can capture a version,
which ends up in the finding's evidence.

### Embedded ruleset (`2026.12.5`)

| ID | Severity | Signal |
|---|---|---|
| `exposed-git-head` | high | `.git/HEAD` reachable (`ref: refs/...`) |
| `exposed-dotenv` | critical | environment assignments with sensitive keys |
| `exposed-private-key` | critical | PEM private key in the body |
| `exposed-wp-config` | critical | `wp-config.php` served (defines `DB_PASSWORD`) |
| `exposed-aws-credentials` | critical | AWS secret key (`aws_secret_access_key`) |
| `exposed-sql-dump` | high | SQL dump (`CREATE TABLE` plus dump statements) |
| `exposed-htpasswd` | high | Apache htpasswd-style password hashes |
| `actuator-heapdump` | high | Java heap dump (HPROF) from Spring Boot actuator |
| `spring-actuator-env` | high | `/actuator/env` (`propertySources`) exposed |
| `exposed-npmrc` | high | `.npmrc` with a token (`_authToken=`) |
| `php-info` | medium | `phpinfo()` page (captures the version) |
| `laravel-debug-page` | medium | Whoops debug page (status 500) |
| `django-debug-page` | medium | Django error page with `DEBUG = True` (status 500) |
| `symfony-profiler-exposed` | medium | `X-Debug-Token-Link` header (profiler active) |
| `directory-listing` | low | automatic directory index |
| `php-error-exposed` | low | PHP error with file paths |
| `exposed-ds-store` | low | macOS `.DS_Store` file exposed |
| `cors-wildcard-credentials` | low | CORS `*` with `Allow-Credentials: true` |
| `server-version-header` | info | version in the `Server` header |
| `x-powered-by-header` | info | version in the `X-Powered-By` header |
| `aspnet-version-header` | info | version in the `X-AspNet-Version` header |
| `wordpress-generator` | info | WordPress version in the meta generator |

## Configuration

| Field | Type | Meaning |
|---|---|---|
| `min_severity` | string | Discards findings below this severity. Empty = all |
| `rules` | list | Extra rules (same schema as the embedded ruleset): they extend it |
| `replace_builtin` | boolean | Uses only `rules`, ignoring the embedded rules |

The rules in `rules` arrive as **data**, not from files: from the config, or
from the `rules` input port fed by an upstream node (for example an `http` node
that downloads a ruleset from an internal repository). This way the ruleset is
updatable without recompiling and the plugin stays effect-free (no filesystem
access). `replace_builtin` applies to both sources. An upstream node that reads
a file and a `detect` that would read a path on disk do not exist: in the
sandbox the plugins do not see the host's files, so the content must be passed
as data.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `responses` | `httpresponse` | Responses to analyze (status, headers, body) |
| input `rules` | `any` | Additional rules from an upstream node (a list or the JSON text); they extend the ruleset. Optional |
| output `findings` | `findings` | Ruleset findings, one per matching rule |

The UI is a table with the columns `asset`, `severity`, `title`.

## Findings

Asset: the response's URL. Key: the rule's ID (stable, so the same outcome is
recognized from one run to the next). Kind, title, detail, severity and
references come from the rule. The evidence carries the captured version (if
any) and `ruleset`, the version of the embedded ruleset.

## Examples

### Known exposures on every page of a site

```json
{}
```

[web-crawl](web-crawl.md) visits the site and, with `emit_responses`, sends the
already-downloaded responses to `detect`; `detect` applies the ruleset to them
without making requests again. `collect` gathers the findings and
[finding-correlate](finding-correlate.md) groups them by host.

```
web-crawl ──responses──▶ detect ──findings──▶ collect ──▶ finding-correlate
```

### Serious exposures from the http-exposure checks

```json
{"min_severity": "high"}
```

[http-exposure](http-exposure.md) probes the sensitive paths and with
`emit_responses` passes the already-downloaded responses to `detect`;
`min_severity` `high` keeps only the serious exposures (repositories, secrets,
keys, dumps). `collect` gathers them and
[markdown-report](markdown-report.md) puts them into a report.

```
http-exposure ──responses──▶ detect ──findings──▶ collect ──▶ markdown-report
```

## Related plugins

- [web-crawl](web-crawl.md), [http-exposure](http-exposure.md),
  [web-fingerprint](web-fingerprint.md), [web-misconfig](web-misconfig.md) and
  [http-headers](http-headers.md) feed the `responses` port (with
  `emit_responses`).
- [collect](collect.md) and [finding-correlate](finding-correlate.md) gather and
  group the findings.
