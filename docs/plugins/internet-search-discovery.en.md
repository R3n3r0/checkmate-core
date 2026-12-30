# internet-search-discovery

Category `inventory`, binary `internet-search-discovery`
(`plugins/internetsearch`), subprocess runtime. Needs no system commands;
it requires HTTPS access to `api.shodan.io` or `api.platform.censys.io` and
a **customer** key (BYOK) for the chosen engine.

## What it does

Asks an internet search engine, [Shodan](https://www.shodan.io) or
[Censys Platform](https://platform.censys.io), for the hosts that match one or
more queries: an organization, a certificate, a favicon, a page title,
an ASN. It is **passive** discovery: the plugin talks only to the engine's
API, never to the hosts found, and emits no findings.

It was promoted from the "To evaluate" tier of the
[roadmap](../ROADMAP-PLUGINS.md#44-tier-da-valutare-rischio-costo-o-fonte-incerta)
under the three conditions written there, which in the plugin are rules and not advice.

1. **BYOK.** Neither engine has a free plan usable for
   search (Shodan for commercial use starts at the Freelancer plan, Censys at the
   Starter plan). The key belongs to the customer and is given by the name of an
   environment variable: the plugin has none of its own and without `api_key_env` it will
   not run.
2. **Credit budget per run.** `max_credits` is the maximum number of
   requests that may consume credits in a single run. Once the budget is
   reached the search stops, says so in the summary (`truncated`), and the list
   collected so far is still emitted, marked partial: it is the user's choice,
   not an error, but surface-scope does not derive `shadow-asset` from it.
   - **Shodan**: the balance (`GET /api-info`) and the result count
     (`GET /shodan/host/count`) are free, and the plugin uses them before
     spending: it knows how many pages are needed and does not request pages the plan cannot
     pay for. One page of `GET /shodan/host/search` (100 results) costs
     one credit if the query has a filter (`name:value`) or if it is not the first;
     the first page of a query with no filters is free.
   - **Censys**: `POST /v3/global/search/query`, 100 results per page.
     Censys has no free count, and each page is worth one credit in the
     budget (the real consumption depends on the Censys contract).
   - `estimate_only` (Shodan only) uses only the free calls: for each
     query it says how many results there are and how many credits would be needed
     (`credits_needed`), without spending any and without emitting targets.
3. **Output only to surface-scope.** What a query attributes to
   an organization can belong to anyone: a reassigned cloud IP, a
   certificate shared by a provider, a namesake. The only output carrying the
   targets, `candidates`, has the port type **`unscoped`**, which the host
   connects **only** to an `unscoped` input: not to an `any` port, hence not
   to `split`, `collect`, `filter` or a scanner. The only input of that
   type is `search` on [surface-scope](surface-scope.md), which applies the scope and
   out of which come only the company's targets. A workflow that connects
   `candidates` elsewhere is rejected at creation.

From the responses the plugin keeps the public IPs and, with
`include_hostnames`, the names the engine associates with the hosts
(`hostnames` from Shodan, `dns.names` of the hosts and `hostname` of the web
properties from Censys). It removes duplicates, discards invalid values and
non-public addresses, and sorts them: names first, then the IPs.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `provider` | string | — | Required: `shodan` or `censys` |
| `queries` | list of strings | — | Required, 1 to 10 queries in the engine's syntax, each at most 512 characters and with no control characters. Duplicates are removed |
| `api_key_env` | string | — | Required. Name of the environment variable holding the Shodan key or the Censys personal access token |
| `org_id_env` | string | — | Censys only: name of the variable holding the ID of the organization whose credits are used (header `X-Organization-ID`) |
| `max_credits` | integer | 1 | 1–100. Requests that may consume credits, at most, per run |
| `max_results` | integer | 1000 | 1–10000. Distinct IPs and names collected, at most; once the cap is reached the search stops |
| `include_hostnames` | boolean | true | Besides the IPs, the names associated with the hosts |
| `estimate_only` | boolean | false | Shodan only: counts results and credits needed without spending any |
| `timeout_ms` | integer | 120000 | At most 120000, for the whole run |

Values over the maximum are rejected, not clamped; unknown fields
too. The API URLs are not in the node config: whoever edits a workflow
must not be able to send the key to a server of their own.

### Key

1. set the variable on the host, e.g. `SHODAN_API_KEY=…` (or
   `CENSYS_TOKEN=…` and `CENSYS_ORG_ID=…`);
2. authorize it: `PLUGIN_ENV_ALLOW=SHODAN_API_KEY`;
3. in the node, `api_key_env: SHODAN_API_KEY`.

A rejected key (401, 403) or a plan with no credits (402) fail
the node: without a valid key no query can be made.

## Inputs and outputs

The node has no inputs: the queries are those in the config.

| Port | Type | Content |
|---|---|---|
| `candidates` | `unscoped` | List of strings: the names, then the IPs. Connects **only** to the `search` input of surface-scope. Empty list if the queries have no results. With the budget or `max_results` reached it is `{"values": [...], "partial": true}`. **Absent** if a request failed (network, 429, uninterpretable response, timeout) and with `estimate_only` |
| `summary` | `any` | `provider`, `queries` (per query: `total`, `read`, `pages_needed`, `credits_needed`, `pages`), `credits_budget`, `credits_spent`, `credits_needed` and, for Shodan, `credits_left` and `plan`; `ips`, `names`, `truncated`, `complete`, `candidates_emitted`, `warnings`. No targets |

The console table (node view, not passed downstream) has one row per
result: `query`, `ip`, `port`, `transport`, `hostnames`, `org`, `product`,
`last_seen`, at most 2000 rows.

Why `candidates` is missing on a failed search: surface-scope, with a
connected inventory, resolves the `shadow-asset` entries that the sources no longer
report. A half-complete list would make them resolve as if they had disappeared. Without
the port, the `search` source counts as not having arrived and surface-scope's `expected_inputs`
guard keeps the findings open. A list stopped by the budget or by
`max_results` passes instead, with `partial: true`: surface-scope sends the
hosts in scope downstream but does not emit the findings (`search_partial` in its
summary), because the hosts beyond the budget have not disappeared.

## Findings

None. The targets become findings only later, after the scope: the
`shadow-asset` entries from [surface-scope](surface-scope.md), the ports and services
of the downstream scanners. The exposure of a single IP according to Shodan is
reported by [shodan-host](shodan-host.md) (`internet-exposure`).

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Organization hosts on Shodan, in scope

```json
{"provider": "shodan", "queries": ["org:\"Example S.p.A.\"", "ssl.cert.subject.cn:example.com"], "api_key_env": "SHODAN_API_KEY", "max_credits": 3}
```

Two filtered queries: each page costs one credit, and the budget allows 3
per run. The results go to `search` on surface-scope, which keeps only the
company's domains and networks; only those reach
[port-scan](port-scan.md) and [tls-check](tls-check.md).

```
internet-search-discovery ──candidates──▶ surface-scope(search) ──host──▶ port-scan ──▶ tls-check
```

### What it would cost, without spending credits

```json
{"provider": "shodan", "queries": ["http.favicon.hash:-1234567890", "org:\"Example S.p.A.\" port:3389"], "api_key_env": "SHODAN_API_KEY", "estimate_only": true}
```

Only balance and counts, free: the summary says for each query how many
results it has and how many credits would be needed to read them all. No
target comes out; [notify](notify.md) can send the summary to whoever decides the
budget.

```
internet-search-discovery ──summary──▶ notify
```

### Censys alongside the certificates, toward the same scope

```json
{"provider": "censys", "queries": ["host.dns.names: example.com"], "api_key_env": "CENSYS_TOKEN", "org_id_env": "CENSYS_ORG_ID", "max_credits": 5, "max_results": 2000}
```

Censys Platform with the customer's token and organization; at most 5
pages. [subdomain-enum](subdomain-enum.md) brings the certificate names to
`sources`, Censys to `search`: surface-scope merges the two sources, and with a
connected inventory (`expected_inputs: 2`) flags the shadow assets, of which
[finding-events](finding-events.md) warns only about the new ones.

```
subdomain-enum ───────────────────────────▶ surface-scope(sources)
internet-search-discovery ──candidates────▶ surface-scope(search) ──findings──▶ finding-events ──▶ notify
```

## Limits

- The results are those indexed by the engine, with its lag: a host
  exposed yesterday may not be there, one shut down months ago may still be.
- Shodan reads at most 100 pages per query, Censys follows the
  `next_page_token` as long as there is one; `max_results` and `max_credits` stop sooner.
- The Censys cost depends on the contract: the budget counts pages, not the
  real credits.
- The plugin does not verify that the results belong to the organization: that is done by the
  scope in surface-scope, and it is the reason for the `unscoped` type.
- One request per second per engine, shared across runs.
- The response shapes are those documented by the APIs
  (`/shodan/host/search`, `/v3/global/search/query` with `host_v1` and
  `web_property_v1`); fields the plugin does not know are ignored.

`INTERNET_SEARCH_SHODAN_URL` and `INTERNET_SEARCH_CENSYS_URL` replace the
API base. They exist for tests and are not in the node config.

## Security

- **No contact with the targets**: the plugin talks only to the engine's
  API. The targets reach the active scanners only after the scope, and the
  `unscoped` type enforces this on the host, not on the good will of whoever designs the
  workflow.
- The key is given by **name** of a variable, never by value: the node config
  ends up in the clear in the database and in the run history. It must be authorized
  in `PLUGIN_ENV_ALLOW`. Shodan wants it in the query string: errors never
  report the URL; Censys receives it in the `Authorization` header.
- The requests go through `netguard`; redirects to another host are
  rejected (the key does not follow them).
- Terms of use: Shodan and Censys keys are personal or belong to the
  organization that bought them; using them on behalf of another customer
  may violate their terms. This is why the plugin has no key of its own.

## Related plugins

- [surface-scope](surface-scope.md): the only consumer of `candidates`
  (input `search`); applies the scope and finds the shadow assets.
- [subdomain-enum](subdomain-enum.md), [netblock-recon](netblock-recon.md),
  [cloud-inventory](cloud-inventory.md), [ct-monitor](ct-monitor.md): the other
  discovery sources, free, on the other surface-scope ports.
- [shodan-host](shodan-host.md): what Shodan sees of an IP already in scope,
  with findings `internet-exposure` and `cve`.
- [port-scan](port-scan.md), [web-crawl](web-crawl.md),
  [web-screenshot](web-screenshot.md): what you do after the scope.
