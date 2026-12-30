# http

Category `transform`, binary `http` (`plugins/httpcall`), subprocess
runtime. Opens outbound connections to the configured URL; a base rootfs
with the CA certificates (`/etc/ssl/certs`) is enough for https URLs.

## What it does

Makes an HTTP call and passes its response downstream. It has two uses:

- **sending out** workflow data: a report to a webhook, an outcome to a
  ticketing system that has no dedicated plugin, a heartbeat to a
  monitoring service;
- **bringing in** data from an API: the host list from a CMDB, the
  resources of a cloud inventory, to then walk with [split](split.md) or
  write to the Asset page with
  [asset-meta-sync](asset-meta-sync.md).

The request body is whatever is in `body`, if present; otherwise, for
methods other than GET, the input data sent as JSON (with
`Content-Type: application/json`). A JSON response is passed downstream
already structured, so [extract](extract.md) can pick out its fields;
otherwise it passes as text.

For authenticated APIs the token is **not written in the config**: you
give the name of the environment variable that holds it (`bearer_token_env`,
`basic_password_env`, `secret_headers`, `secret_query`), and the operator binds
each variable to the hosts it may be sent to (see
[Secrets](#secrets)).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | text | — | Required. Absolute http or https URL, with an optional query, at most 4096 characters |
| `method` | `GET` \| `POST` \| `PUT` \| `PATCH` \| `DELETE` | `POST` | |
| `headers` | object | — | Name → value, at most 50, values with no line breaks and ≤ 8 KiB. The value stays written in the workflow: **no secrets**, use `secret_headers` for those |
| `body` | text | empty | Fixed body, ≤ 1 MiB. Empty = the input data as JSON. With a fixed body the `Content-Type` goes in `headers` |
| `timeout_ms` | integer | 15000 | Maximum call time, at most 120000 |
| `fail_on_error_status` | boolean | false | A 4xx/5xx response fails the node (with the first 300 characters of the body) instead of passing it downstream |
| `bearer_token_env` | text | — | Name of the variable holding the token: goes in `Authorization: Bearer …` |
| `basic_user` | text | — | User for Basic authentication (written in the workflow: not a secret) |
| `basic_password_env` | text | — | Name of the variable holding the Basic password. Alternative to `bearer_token_env` |
| `secret_headers` | object | — | Header name → variable name, e.g. `{"X-Api-Key": "DT_API_KEY"}`. A header cannot also appear in `headers` |
| `secret_query` | object | — | Query parameter → variable name, e.g. `{"key": "SHODAN_KEY"}`. The parameter cannot already be in the URL |
| `allow_insecure_http` | boolean | false | Allows an http URL with a secret. Lab use only: the token would travel in the clear |

`secret_headers` and `secret_query` together have at most 10 entries. Unknown
fields fail the node, as do out-of-range values.

### Secrets

Every variable referenced must:

1. be authorized in `PLUGIN_ENV_ALLOW`, otherwise the plugin does not
   see it ([05-sandbox.md](../plugin-dev/05-sandbox.md));
2. be **bound to the host** of the URL in `HTTP_SECRET_HOSTS`, one
   `NAME@host` entry per pair, comma-separated. `HTTP_SECRET_HOSTS` must
   itself go in `PLUGIN_ENV_ALLOW`.

```
CMDB_TOKEN=…
DT_API_KEY=…
HTTP_SECRET_HOSTS=CMDB_TOKEN@cmdb.example.com,DT_API_KEY@dtrack.example.com
PLUGIN_ENV_ALLOW=CMDB_TOKEN,DT_API_KEY,HTTP_SECRET_HOSTS
```

The binding is by exact host (no port, no subdomains) and, unlike the
`*_ALLOWED_HOSTS` lists of the delivery plugins, **an empty list does not
mean "no limit"**: a secret with no binding will not go out. The reason is
that whoever can edit a workflow chooses the URL; without the binding they
could send another integration's token to a server of their own. The same
token on two hosts is two entries.

With at least one secret the call:

- requires `https` (unless `allow_insecure_http`) and a URL with no
  credentials (`https://user:password@…` is rejected);
- **does not follow redirects**: a 3xx fails the node, because it would
  carry headers and query to a URL the binding has not approved;
- strips the secret values (including base64 and the form they take in a
  query) from errors and from the response: a service that echoes the token
  back does not get it into the run history.

A variable name must look like a name (`CMDB_TOKEN`): a value pasted in
place of the name, such as `Bearer abc…`, is rejected without being
reported.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `in` | any | The data to send (optional; ignored with GET or with `body`) |
| output `out` | any | The response body (≤ 4 MiB): structured if JSON, otherwise text |
| output `status` | number | The HTTP status |

### Before and after

`{"url": "https://cmdb.example.com/api/hosts?env=prod", "method": "GET"}`,
with the CMDB responding:

```json
{"data": {"hosts": ["192.0.2.10", "192.0.2.11"]}}
```

emits on `out` the same object, already structured, and on `status` `200`.
`extract {"path": "data.hosts"}` picks out the list.

With `method: POST` and no `body`, the input data (for example the
report from `markdown-report`) is sent like this:

```
POST /checkmate/report
Content-Type: application/json

"# Report dei finding\n…"
```

## Findings

None: the node does not emit the `findings` output.

## Examples

The hosts from a CMDB, one scan per host:

```
http (GET, fail_on_error_status) ──out──▶ extract {"path": "data.hosts"} ──out──▶ split ──out──▶ port-scan ──▶ collect ──▶ markdown-report
```

The authenticated inventory, with owners written to the Asset page:

```json
{"url": "https://cmdb.example.com/api/v2/servers", "method": "GET",
 "bearer_token_env": "CMDB_TOKEN", "headers": {"Accept": "application/json"},
 "fail_on_error_status": true}
```

```
http ──out──▶ extract {"path": "servers"} ──out──▶ asset-meta-sync {"fields": ["owner"], "dry_run": true}
```

A key in a header, for an API such as Dependency-Track:

```json
{"url": "https://dtrack.example.com/api/v1/project", "method": "GET",
 "secret_headers": {"X-Api-Key": "DT_API_KEY"}}
```

The report to a webhook:

```
port-scan ──findings──▶ markdown-report ──report──▶ http {"url": "https://hooks.example.com/checkmate/report"}
```

A heartbeat at the end of the run, with a fixed body:

```json
{"url": "https://status.example.com/api/heartbeat/vuln-scan", "method": "POST",
 "headers": {"Content-Type": "application/json"},
 "body": "{\"source\":\"checkmate\",\"status\":\"ok\"}"}
```

## Limits

- Response at most 4 MiB: beyond that, the node fails instead of passing
  truncated data.
- No retries and no pagination: a failed call fails the node, and a
  paginated API must be called page by page.
- `headers`, `secret_headers` and `secret_query` are objects: in the
  console form they are written as JSON.
- No OAuth with token exchange: you need an already-issued token (a service
  token, an API key).

## Security

- **Secret-host binding**: as an alternative to `HTTP_SECRET_HOSTS`, bindings also apply from `PLUGIN_SECRET_HOSTS`, with the same forms as the other plugins. The variable must be bound to the host in `PLUGIN_SECRET_HOSTS` (`NAME@host`, see [SECURITY](../SECURITY.md#legame-segreto-host)): without a binding the secret does not go out and the node fails.
- Connections go through netguard: no cloud metadata endpoints and no
  link-local, not even through a redirect or a DNS that changes its answer.
  With `NETGUARD_BLOCK_PRIVATE=1`, loopback and private networks are blocked too.
- Errors do not report the full URL, which may contain a token, nor the
  secret values.
- Secrets are never in the config, so not in the workflow, the backups
  or `GET /api/workflows` either; the `NAME@host` binding is decided only by
  whoever controls the server's environment.
- Fixed headers and body (`headers`, `body`) are written in the workflow and
  visible to anyone who reads it.

## Related plugins

[extract](extract.md) and [split](split.md) to use a response,
[asset-meta-sync](asset-meta-sync.md) to write owners and criticality,
[map-fields](map-fields.md) and [template](template.md) to prepare the
body, [merge](merge.md) to send two branches together. For destinations
that have a dedicated plugin, prefer it: `notify`,
[jira-ticket](jira-ticket.md), [github-issue](github-issue.md),
[siem-forward](siem-forward.md).
