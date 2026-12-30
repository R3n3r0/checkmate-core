# api-surface

Category `webappscan`, binary `api-surface` (`plugins/apisurface`), subprocess
runtime. It needs no system commands: a base rootfs is enough.

Finds and reads the API surface of a site: the published **OpenAPI 3** and
**Swagger 2** specifications, the **GraphQL** endpoints with introspection and
their web IDEs, the interactive documentation pages (Swagger UI, ReDoc, RapiDoc,
Scalar). From the specification it derives the operations with their security
requirements and flags the ones that can be called without credentials, the
servers declared over http and the staging or internal ones. With `probe` (off by
default) it calls in GET or HEAD only the operations with no parameters to
confirm whether they respond without credentials.

It also emits the **relations** site → API → operations and servers, entity →
finding, which the console draws as a graph and which
[exposure-graph](../ROADMAP-PLUGINS.md) will be able to consume.

## What it does

1. **Specifications.** It tries the well-known paths (`/openapi.json`, `/openapi.yaml`,
   `/swagger.json`, `/swagger.yaml`, `/v3/api-docs`, `/v2/api-docs`,
   `/api-docs`, `/swagger/v1/swagger.json`, `/api/openapi.json`,
   `/api/swagger.json`, `/api/v1/openapi.json`, `/.well-known/openapi.json`)
   at the root and, if the URL has a path, also under that path. With
   `spec_url` it reads only that one (on the same host as the target); with
   `spec_paths` it replaces the well-known paths. A `200` that is not a specification
   (the SPA that responds to everything) is simply "nothing here". Specifications
   with the same content are read once; at most 5 per run,
   8 MiB each.
2. **Reading.** JSON or YAML (yaml.v3, which rejects excessive aliasing). Only
   `info`, `servers` (or `host`/`basePath`/`schemes`),
   `securitySchemes` (or `securityDefinitions`: only name and type, never the
   examples), global and per-operation `security`, `paths` with the parameters are read.
   **The `$ref`s are never resolved**, neither internal nor external: an external
   `$ref` would take the plugin to a host chosen by whoever writes the
   specification. A parameter that is a `$ref` counts as required (when in
   doubt, no probe).
3. **Operation security.** An operation is *anonymous* if it has no
   requirements (neither its own nor global), if it has `security: []`, or if among
   the alternatives there is the empty requirement `{}`.
4. **Servers.** The server URLs are resolved against the specification (the
   `{region}` variables become a placeholder). A server is *in scope* if
   it is on the same host as the target: the others **are reported but never
   contacted**.
5. **GraphQL.** On `/graphql`, `/api/graphql`, `/graphql/v1`, `/v1/graphql`,
   `/query` (or `graphql_paths`) a POST with `{ __typename }`; if it responds
   GraphQL, a **reduced** introspection (names of the root types and of their
   fields, at most 500, not the whole schema). Then a GET that asks for HTML
   to recognize GraphiQL, GraphQL Playground, Altair, Apollo Sandbox and
   Voyager. No mutation is ever sent.
6. **Documentation.** GET on `/swagger-ui/`, `/swagger-ui.html`,
   `/swagger-ui/index.html`, `/docs`, `/redoc`, `/api/docs` and the page
   signature.
7. **Probe** (`probe: true`). For every specification with a server on the same
   host (or with no server), the GET and HEAD operations **without required
   parameters, without `{variables}` in the path and without a body**, on the
   base path of the server, without credentials, up to `max_probes`. `401` or
   `403` = protected; `2xx` that is not HTML = open (a SPA responds 200 in
   HTML on any path); the rest = other.

Inputs from upstream nodes:

- on the `url` port a URL (string or object with `url_path`), or
  the `findings` output of [http-exposure](http-exposure.md): the base is the asset
  of the first `http-exposure` finding, and the specifications it has already seen under
  that base are tried first;
- on the `endpoints` port the endpoints of [js-secrets](js-secrets.md) or of
  [web-crawl](web-crawl.md): those on the same host that look like a
  specification (`openapi`, `swagger`, `api-docs`) or a GraphQL are added to the
  paths to try (at most 15 per type).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | text | — | Site to analyze. Without a scheme, https is assumed. Empty = from the `url` port |
| `url_path` | text | — | Field to read the URL from if an object arrives as input |
| `spec_url` | text | — | Known specification, on the same host as the target: if present the well-known paths are not tried |
| `spec_paths` | list of texts | well-known paths | Replace the well-known specification paths (at most 30, absolute, without query) |
| `graphql` | boolean | true | Looks for GraphQL endpoints |
| `graphql_paths` | list of texts | well-known paths | Replace the well-known GraphQL ones (at most 30) |
| `introspection` | boolean | true | Tries reduced introspection on the endpoints found |
| `docs_ui` | boolean | true | Looks for Swagger UI, ReDoc and similar |
| `probe` | boolean | false | GET/HEAD on the parameterless operations |
| `max_probes` | integer | 20 | Probe calls (1–100) |
| `max_operations` | integer | 2000 | Operations read per specification (1–10000) |
| `timeout_ms` | integer | 60000 | Whole run, maximum 120000; each request at most 15 seconds |
| `insecure_tls` | boolean | false | Accepts invalid certificates |

Unknown fields, non-absolute paths or paths with `..`, query or fragment,
out-of-range caps, schemes other than http and https and a `spec_url` on another
host are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `url` | `any` | URL (string or object, see `url_path`) or the `findings` output of http-exposure |
| input `endpoints` | `any` | Optional: endpoints found elsewhere (absolute URLs or paths; strings or objects with `url` or `path`) |
| output `result` | `apisurfaceresult` | `url`, `requests`, `probes`, `specs` (url, format, version, title, `api_version`, operations, anonymous, `security_schemes`, `servers` with `in_scope`, `truncated`), `graphql` (path, endpoint, introspection, ide, types, query, mutation, subscription), `docs_ui`, `relations`, `warnings`, `findings`, `error` or `incomplete` |
| output `operations` | `any` | REST operations (`kind: rest`, spec, method, path, url, `operation_id`, `anonymous`, `security`, `deprecated`, `no_required_params`, `probe`) and GraphQL fields of the root types (`kind: graphql`, method `QUERY`/`MUTATION`/`SUBSCRIPTION`) |
| output `spec` | `any` | The first specification found, as in `result.specs`. Emitted only if there is one |
| output `relations` | `relations` | Relations for the graph ([03-findings.md](../plugin-dev/03-findings.md#relazioni)) |
| output `findings` | `findings` | `api-exposure` findings |

The relations:

| From | Type | To |
|---|---|---|
| `asset` (the site origin) | `exposes` | `api` (the specification URL, or origin + GraphQL path) |
| `api` | `exposes` | `operation` (`<METHOD> <origin><base><path>`, or `QUERY <api>#<field>`) |
| `api` | `routes-to` | `asset` (`scheme://host` of a server other than the target) |
| `api`, `operation`, `asset` | `has-finding` | the finding |

At most 5000 relations; the UI is a `graph`.

**When the `findings` output is absent.** If no request got a
response (`result.error`), or if even a single request was left without a
response or was not read in full, or if time ran out
(`result.incomplete`): a partial list would make the host resolve the
findings that could not be verified.

## Findings

Kind `api-exposure`. Asset: the `scheme://host[:port]` origin of the site. Port
and protocol are those of the site.

| Key | Severity | Meaning |
|---|---|---|
| `spec<path>` | `low` | Public specification (e.g. `spec/openapi.json`). Evidence: `spec_url`, `format`, `version`, `title`, `operations`, `security_schemes` |
| `op-unauth/<METHOD><template>` | `low` | Read operation declared without authentication (e.g. `op-unauth/GET/public`) |
| `op-unauth/<METHOD><template>` | `medium` | Write operation (POST, PUT, PATCH, DELETE) declared without authentication, or operation confirmed open by the probe (even if the specification declares an authentication that the server does not enforce). Evidence: `method`, `path`, `operation_id`, `declared_anonymous`, `security`, `probe_status`, `probe_outcome` |
| `server-http/<host>` | `medium` | Server declared over http (not loopback) |
| `server-staging/<host>` | `low` | Staging, test, QA, UAT or demo server cited in the public specification (never contacted) |
| `server-internal/<host>` | `low` | Server with a private IP or internal name (`.local`, `.internal`, `.corp`, `.lan`, name without dots) |
| `graphql/introspection` | `medium` | Open introspection. Evidence: `path`, `types`, `queries`, `mutations`, `subscriptions` |
| `graphql/ide` | `low` | Public GraphQL IDE. Evidence: `path`, `product` |
| `docs-ui<path>` | `info` | Public interactive documentation (e.g. `docs-ui/swagger-ui`) |

An operation that the probe finds protected (`401`/`403`) produces no finding,
even if the specification declares it anonymous: the specification is wrong, the API is not. The
operation findings are at most 100 per run. The target
itself (a relative server, or the same host and scheme) produces no server
finding: the site's cleartext http belongs to [http-headers](http-headers.md).

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Exposed specifications found by http-exposure

```json
{"docs_ui": false}
```

[http-exposure](http-exposure.md) finds `/openapi.json` public; its
findings go to the `url` port of api-surface, which takes the base from the asset
and reads first the specification it has already seen. [finding-correlate](finding-correlate.md)
joins `spec/…` and `op-unauth/…` of the same host, `notify` delivers.

```
http-exposure ──findings──▶ api-surface.url ──findings──▶ finding-correlate ──▶ notify
```

### Endpoints discovered in the JavaScript

```json
{"url": "https://www.example.com", "probe": true, "max_probes": 10}
```

[web-crawl](web-crawl.md) finds the scripts, [js-secrets](js-secrets.md)
extracts the endpoints: on the `endpoints` port of api-surface the ones like
`/api/v2/openapi.json` or `/gql/graphql` are tried in addition to the well-known paths. The
probe confirms the parameterless operations that respond without
credentials; [risk-score](risk-score.md) orders the hosts.

```
web-crawl ──scripts──▶ js-secrets ──endpoints──▶ api-surface.endpoints ──findings──▶ risk-score
```

### GraphQL backend, with introspection

```json
{"url": "https://api.example.com", "spec_paths": ["/openapi.json"], "graphql_paths": ["/graphql", "/v2/graphql"], "docs_ui": false}
```

For a known GraphQL backend, few requests: one REST specification, two
GraphQL paths. Open introspection and an exposed IDE become findings, and
[compliance-map](compliance-map.md) maps them to the OWASP controls before the
[report](markdown-report.md).

### Known specification of an internal API

```json
{"url": "https://192.0.2.30:8443", "spec_url": "https://192.0.2.30:8443/v3/api-docs", "graphql": false, "insecure_tls": true}
```

A precise specification (Spring with springdoc) on an internal API with a
non-public certificate. The operations table and the graph show what the
API exposes; [finding-filter](finding-filter.md) keeps the anonymous
writes (`op-unauth/POST*`, `op-unauth/DELETE*`…) and
[jira-ticket](jira-ticket.md) opens a ticket for each.

## Limits

- No `$ref`: the operations are all there, but a required parameter
  defined in `components.parameters` counts as required (no probe),
  and security requirements defined elsewhere with a `$ref` are not seen. The
  plugin does not use full parsing libraries (kin-openapi) precisely to avoid
  having a reference loader.
- OpenAPI 3.x and Swagger 2.0; Swagger 1.x, RAML, API Blueprint, WSDL and gRPC
  reflection no.
- Specifications served only behind authentication, or on paths that are not well-known and
  did not arrive via `endpoints`, are not found.
- The GraphQL endpoint is recognized by the shape of the response: an endpoint that
  rejects anonymous queries with a non-GraphQL response is not
  recognized, and is not a finding.
- The probe only sees the status: a `200` with empty or dummy data counts
  as open. Verify the returned data before treating it as a
  leak.

## Security

- All requests go through netguard; redirects are followed at most 3
  times and only on the same host, and never for a POST.
- No credential, no cookie, no GraphQL mutation. The probe is
  off by default and, when on, does only GET and HEAD without parameters.
- Specification servers outside the same host are never contacted:
  a public specification can cite any address, even internal.
- Responses are treated as hostile: bodies with a cap (8 MiB the
  specifications, 4 MiB the introspection, 256 KiB the pages), truncated fields,
  at most 50 security schemes, 20 servers, 500 GraphQL fields.
- Of the security schemes only name and type are kept: the token examples
  that a specification can contain do not end up in the output. Errors do not
  contain URLs with credentials or query.

## Related plugins

- [http-exposure](http-exposure.md), [js-secrets](js-secrets.md),
  [web-crawl](web-crawl.md): where the specifications and the endpoints come from.
- [auth-surface](auth-surface.md): the login pages and the JWTs of the same
  site.
- [finding-correlate](finding-correlate.md), [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md): analysis and remediation.
