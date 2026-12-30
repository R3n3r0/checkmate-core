# http-headers

Category `webappscan`, binary `http-headers` (`plugins/httpheaders`),
subprocess runtime. It needs no system commands: a base rootfs is enough, with
the CA certificates if https sites are checked.

## What it checks

It makes a `GET` to the URL and evaluates the headers of the last response,
after the redirects:

- `Strict-Transport-Security`, only on https: it must be present, with a
  `max-age` of at least 6 months (15552000 seconds);
- `Content-Security-Policy`: it must be present and restrict scripts
  (`script-src` or `default-src`) without `'unsafe-inline'` or `'unsafe-eval'`.
  `'unsafe-inline'` accompanied by a nonce, a hash or `'strict-dynamic'` is not
  flagged, because modern browsers ignore it. With multiple policies it is
  enough that one forbids the source, because the browser applies them all;
- clickjacking protection: `X-Frame-Options` `DENY`/`SAMEORIGIN`, or
  `frame-ancestors` in the CSP;
- `X-Content-Type-Options: nosniff`;
- `Referrer-Policy`: presence, and no `unsafe-url` or
  `no-referrer-when-downgrade`;
- `Permissions-Policy`: presence;
- cookies set by the last response: `Secure` (only on https), `HttpOnly`,
  `SameSite`, and `SameSite=None` without `Secure`;
- versions revealed by `Server`, `X-Powered-By`, `X-AspNet-Version` and
  `X-AspNetMvc-Version`;
- if the URL is http: the redirect to https.

The request passes through `netguard`, redirects included: cloud metadata
endpoints and link-local are blocked. The response body is read for at most
1 MiB and discarded. The response headers are capped at 256 KiB.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | Page to check. Without a scheme `https://` is assumed. http and https only. Empty = from the upstream node |
| `url_path` | string | — | Field to read the URL from when an object arrives on the input |
| `follow_redirects` | boolean | `true` | Follows at most 5 redirects (`netguard.MaxRedirect`). With `false` the first response is evaluated, and for the https redirect its `Location` counts |
| `timeout_ms` | integer | 15000 | Timeout of the whole request. Maximum 120000 |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates, to read the headers even with an expired certificate. Certificate validity is checked by `tls-check` |

URLs longer than 4096 characters and out-of-range timeouts are rejected.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `url` | `any` | URL to check (string or object, see `url_path`) |
| output `result` | `headersresult` | Full outcome, always emitted |
| output `findings` | `findings` | `http-header` finding |
| output `responses` | `httpresponse` | The page read (headers and body), only with `emit_responses`; same port as `web-crawl`, to feed to `detect` |

`result` contains `url`, `final_url`, `status`, `redirects` (the hop URLs),
`https_redirect` (only if the URL is http), `headers` (the values of the
relevant headers, truncated to 512 characters), `findings` (the number of
findings) and `error` if the request failed.

The URLs in the result, in the errors and in the asset are reduced to scheme,
host and path: credentials, query and fragment never appear.

If the request fails (network, TLS, netguard block, too many redirects) the
node does **not** fail. `result` reports `error`, and the `findings` output is
not emitted, so that the host does not close the findings of the previous run.

The UI is a table with the columns `check`, `ok`, `severity`, `detail`.

## Finding

Kind always `http-header`. Asset: the requested URL, reduced to scheme, host
and path. Key: the header name in lowercase.

| Key | Severity | Meaning |
|---|---|---|
| `strict-transport-security` | `medium` | HSTS absent on https |
| `strict-transport-security` | `low` | `max-age` under 6 months or not interpretable |
| `content-security-policy` | `medium` | CSP absent (even if there is only `Content-Security-Policy-Report-Only`) |
| `content-security-policy` | `medium` | Scripts allow `'unsafe-inline'` or `'unsafe-eval'` |
| `content-security-policy` | `low` | The CSP has neither `script-src` nor `default-src` |
| `x-frame-options` | `medium` | Neither `X-Frame-Options` nor `frame-ancestors`: clickjacking possible |
| `x-frame-options` | `low` | Invalid value (e.g. `ALLOW-FROM`), ignored by browsers |
| `x-content-type-options` | `low` | Absent or different from `nosniff` |
| `referrer-policy` | `info` | Absent: recent browsers apply `strict-origin-when-cross-origin` anyway |
| `referrer-policy` | `low` | `unsafe-url` or `no-referrer-when-downgrade` |
| `permissions-policy` | `info` | Absent |
| `set-cookie:<name>` | `medium` | Cookie without `Secure` on https, or `SameSite=None` without `Secure` |
| `set-cookie:<name>` | `low` | Cookie without `HttpOnly` or `SameSite` |
| `server` | `low` | `Server` reports a version (e.g. `nginx/1.24.0`) |
| `x-powered-by` | `low` | `X-Powered-By` reports a version (e.g. `PHP/8.1.2`) |
| `x-aspnet-version`, `x-aspnetmvc-version` | `low` | Header present: it is always a version |
| `https-redirect` | `medium` | The http URL does not redirect to https |

For cookies the key adds the name (`set-cookie:sessione`), so each cookie has
its own finding. The title lists the missing flags.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply their config to the node.

### Security headers of a site, starting from http

```json
{"url": "http://www.example.com/"}
```

Starting from the `http://` URL the plugin follows the redirects, verifies
that they lead to https (otherwise a `https-redirect` `medium` finding) and
evaluates the headers of the final page. [remediation-advisor](remediation-advisor.md)
turns the findings into an action plan (HSTS, CSP, cookie flags...) and
`notify` sends it to the site's team.

```
http-headers ──findings──▶ remediation-advisor ──report──▶ notify
```

### Internal panel with a self-signed certificate

```json
{"url": "https://192.0.2.20:8443/login", "insecure_tls": true, "timeout_ms": 5000}
```

On a panel reached by IP with an invalid certificate the request would fail,
and you would get no finding: with `insecure_tls` the headers are read anyway.
The certificate must be checked separately with [tls-check](tls-check.md).
[finding-filter](finding-filter.md) removes the accepted exceptions (for
example a CSRF cookie that must stay readable by the page, hence without
`HttpOnly`) and [jira-ticket](jira-ticket.md) opens a ticket for the rest.

```
http-headers ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Cookies set by the login page, without following redirects

```json
{"url": "https://app.example.com/login", "follow_redirects": false}
```

Many login pages set the session cookie in the redirect response, which, with
redirects followed, would not be evaluated (see Limits). With
`follow_redirects: false` the headers and cookies of that very response are
evaluated. If the URL were `http://`, for the https redirect its `Location`
would count.

```
http-headers ──findings──▶ risk-score ──▶ markdown-report
```

### Headers of all the subdomains of a domain

```json
{"timeout_ms": 10000}
```

Without `url`, the URL comes from the upstream node:
[subdomain-enum](subdomain-enum.md) sends one subdomain per round (a bare
name, so `https://` is assumed), `http-headers` runs once for each, `collect`
gathers the findings and [compliance-map](compliance-map.md) maps them back to
the framework controls.

```
subdomain-enum ──subdomain──▶ http-headers ──findings──▶ collect ──▶ compliance-map
```

### Headers and certificate of the same site

Not a manifest example, but a full flow: a single URL feeds both
`http-headers` and `tls-check`.

```json
{
  "name": "sicurezza sito",
  "nodes": [
    {"key": "url", "name": "Sito", "plugin_id": "constant@subprocess",
     "config": {"value": "http://www.example.com/"}},
    {"key": "headers", "name": "Header", "plugin_id": "http-headers@subprocess"},
    {"key": "tls", "name": "TLS", "plugin_id": "tls-check@subprocess"}
  ],
  "edges": [
    {"from_key": "url", "from_port": "out", "to_key": "headers", "to_port": "url"},
    {"from_key": "url", "from_port": "out", "to_key": "tls", "to_port": "host"}
  ]
}
```

Starting from `http://`, `http-headers` also verifies the redirect to https.
`tls-check` uses the host of the URL and, since the http scheme does not
indicate a port, connects to 443.

## Limits

- It evaluates only the last response: cookies set during the redirects and
  the headers of the intermediate responses are not considered.
- A single `GET` with a fixed `User-Agent` (`checkmate-http-headers/0.1`). A
  site that changes the headers based on the client, the language or the path
  must be checked URL by URL.
- The CSP is analyzed syntactically. Sources that are too broad
  (`script-src *`, `https:`, CDNs with JSONP) are not flagged; only
  `unsafe-inline`/`unsafe-eval` and the absence of limits on scripts are
  flagged.
- The version in `Server` is recognized from an `x.y` or `/n` pattern: a
  product name without a number is not flagged.
- `HttpOnly` may be missing on purpose on a cookie that the page must read
  (e.g. a CSRF token): the finding must be assessed case by case.
- With `insecure_tls: false` an invalid certificate makes the request fail,
  and you get no finding.

## Security

- A single `GET`, plus any redirects, with no body or cookies. Credentials
  written in the URL (`https://user:password@...`) are dropped and are never
  sent.
- The request and every redirect pass through `netguard`: cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1` (to be listed in `PLUGIN_ENV_ALLOW`).
- The body is read (at most 1 MiB) and discarded, never saved. The header
  values in the result are truncated to 512 characters.
- URLs in the result, in the errors and in the assets are reduced to scheme,
  host and path: credentials, query and fragment never appear.
- `insecure_tls` disables certificate verification: a man in the middle can
  forge the headers read. Use it only for known services.

## Related plugins

- [tls-check](tls-check.md): the certificate and the TLS versions of the same
  site, which this plugin does not check.
- [http-exposure](http-exposure.md): files and panels exposed by mistake under
  the same URL.
- [subdomain-enum](subdomain-enum.md): to check all the subdomains.
- [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md), [risk-score](risk-score.md),
  [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): to process the findings downstream.
