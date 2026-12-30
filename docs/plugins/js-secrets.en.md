# js-secrets

Category `webappscan`, binary `js-secrets` (`plugins/jssecrets`), subprocess
runtime. Needs no system commands: a base rootfs is enough, with the
CA certificates if you analyze https sites.

## What it does

Searches for secrets in a site's public JavaScript: cloud keys, API tokens,
private keys, webhooks, JWTs. It is one of the most frequent causes of
incident: a key placed in the front-end bundle is readable by anyone who opens
the page.

1. Downloads the page and analyzes it in full (including inline scripts and
   JSON blocks such as `__NEXT_DATA__`). If the URL is already a script, it analyzes
   that.
2. Downloads the page's external scripts (`script src`, `link`
   modulepreload/preload): only those **from the same site** (same
   registrable domain, `static.example.com` for `www.example.com`) and those from the
   CDNs in `cdn_allowlist`. Third-party scripts (analytics, widgets) are
   counted and ignored.
3. For each script it follows the **source map** declared (`//#
   sourceMappingURL=`, header `SourceMap` or `X-SourceMap`), including inline in
   a `data:` URI, and with `guess_source_maps` it tries `<script>.map`. A map
   downloaded from a URL is a `source-map` finding; the source text
   (`sourcesContent`) is analyzed like the rest.
4. Applies the rules: expressions on the public token formats, with a
   keyword filter first and Shannon entropy only as a filter
   after a match (a `changeme` is not a key). The example values from the
   documentation (`AKIA…EXAMPLE`, `your_api_key`, `${...}`, `xxxxxx`) are
   discarded.
5. From the same JavaScript it extracts the **endpoints** of the same site
   (`"/api/v1/ordini"`, absolute URLs) and the **hosts** referenced that are of the
   same domain or internal (private IPs, `.internal`, `.local`, `.corp`,
   `.lan`, `.svc`...), to reopen discovery.

On a list of scripts as input (the `scripts` output of
[web-crawl](web-crawl.md), with `iterate` off) step 1 is skipped: the
scripts are attributed to the site in `site` or, if missing, to the first script
that is not from a CDN in the allowlist.

**The rules** (ruleset `checkmate-js`, version in evidence and in
`result.ruleset`) carry the gitleaks/Betterleaks IDs where they exist, so the
findings can be compared with those of the plugins that scan the repositories:

| Rule | Severity | What it finds |
|---|---|---|
| `private-key` | critical | PEM private key (RSA, EC, DSA, OpenSSH, PGP) |
| `aws-secret-access-key` | critical | AWS secret access key next to `aws…secret` |
| `stripe-access-token` | critical | Stripe live secret key (`sk_live_`, `rk_live_`) |
| `azure-storage-connection-string` | critical | Connection string with `AccountKey` |
| `supabase-service-role-key` | critical | Supabase JWT with the `service_role` role |
| `github-pat`, `github-fine-grained-pat`, `github-oauth` | high | GitHub tokens (`ghp_`, `github_pat_`, `gho_`…) |
| `gitlab-pat` | high | GitLab personal token (`glpat-`) |
| `slack-bot-token`, `slack-webhook-url` | high | Slack token and webhook |
| `sendgrid-api-token`, `mailgun-private-api-token`, `twilio-api-key` | high | Keys of the mail and SMS services |
| `npm-access-token`, `pypi-upload-token` | high | Package publishing tokens |
| `openai-api-key`, `anthropic-api-key` | high | LLM API keys |
| `shopify-access-token`, `square-access-token`, `digitalocean-pat`, `postman-api-token`, `grafana-service-account-token`, `new-relic-user-api-key` | high | Platform tokens |
| `url-credentials` | high | User and password in a URL (`https://u:p@…`, `mongodb://…`) |
| `aws-access-token` | medium | AWS access key ID (not enough on its own, but identifies the account) |
| `gcp-api-key` | medium | Google API key (`AIza…`): often public by design, verify that it is restricted |
| `discord-webhook-url`, `telegram-bot-api-token`, `huggingface-access-token`, `mapbox-secret-token` | medium | Webhooks and service tokens |
| `generic-api-key` | medium | `apiKey`, `client_secret`, `password`… assigned to a value with letters, digits and entropy ≥ 3.5 |
| `jwt` | low | Other JWTs: in public code they are often anonymous keys by design |

For a JWT the payload is read (without verifying the signature) for the role: in
evidence go the claim names, the role and whether the expiry is missing, never the
token.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | Page or script. Empty = from the upstream node: a URL or a list of URLs (objects with `url` too) |
| `url_path` | string | — | Field to read it from if an object arrives as input |
| `site` | string | — | Origin to attribute the findings to with a list of scripts |
| `cdn_allowlist` | list | — | Up to 50 external hosts to download the scripts from anyway: exact name or `*.domain` |
| `max_scripts` | integer | 30 | Scripts downloaded, from 1 to 200 |
| `max_script_kb` | integer | 2048 | KiB read per script, up to 10240 |
| `max_total_mb` | integer | 20 | MiB downloaded in total, up to 64 |
| `source_maps` | boolean | `true` | Follows the declared source maps |
| `guess_source_maps` | boolean | `false` | Tries `<script>.map` if the script does not declare one |
| `max_map_kb` | integer | 5120 | KiB per source map, up to 20480: a larger map is not interpreted |
| `rules` | list | — | Only these rules (IDs from the table) |
| `disable_rules` | list | — | Rules excluded, e.g. `jwt`, `generic-api-key` |
| `delay_ms` | integer | 100 | Pause between requests, up to 10000 |
| `timeout_ms` | integer | 120000 | Maximum duration, up to 300000 |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates |

An unknown rule, an invalid allowlist host or an out-of-range limit
fail the node with an error that says which field to fix.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `url` | `any` | URL of a page or a script, or the `scripts` list from web-crawl |
| output `result` | `jssecretsresult` | `site`, `page`, `requests`, `bytes`, `scripts`, `skipped` (by reason: `third_party`, `duplicate`, `max_scripts`, `max_total_mb`), `source_maps`, `secrets` (rule, severity, masked value, fingerprint, occurrences, locations), `endpoints`, `hosts`, `ruleset`, `warnings`, `error`, `incomplete` |
| output `endpoints` | `any` | Same-site URLs found in the code, without query, in order |
| output `hosts` | `any` | Same-domain hosts and internal hosts, one per line, in order |
| output `findings` | `findings` | Findings `js-secret` and `source-map` |

If the page, a script or a declared source map has no response
(network, timeout, 429), the node does not fail but does **not**
emit the `findings` output (`result.incomplete`): the secrets of that script
would appear resolved. A script that responds 404 is instead a response: the check
is done.

The UI is a table with columns `script`, `status`, `bytes`, `secrets`,
`source_map`.

## Findings

Asset: the site's origin, `schema://host[:port]`.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `js-secret` | `<rule>/<fingerprint>` (`github-pat/3f2a9c0d1e4b`) | that of the rule | A secret readable in the public JavaScript |
| `source-map` | `sourcemap/<path>`; `sourcemap/<host><path>` if the map is on a CDN | `low` | A public source map, which reconstructs the source code |

The fingerprint is the first 12 hexadecimal digits of SHA-256 with domain
separation of the secret (`secretmask.Chiave`): the same secret found in two
scripts is **one** finding, with the occurrences and up to 5 locations
(`<script>:<line>`, `page:<page>:<line>`, `<map>!<source>:<line>`); the
same secret found by a plugin that scans the repository has the same
fingerprint and correlates. Rotating the key changes the fingerprint: the old
finding resolves, the new one appears.

The evidence of `js-secret` has `masked` (the token's public prefix and the
length, e.g. `ghp_****(40)`), `hash`, `ruleset`, `ruleset_version`,
`mask_version`, `rule`, `description`, `locations`, `occurrences` and, for the
JWTs, `jwt_claims`, `jwt_role`, `jwt_no_expiry`. That of `source-map` has
`map_url`, `script`, `sources` (how many files), `sources_content` and `bytes`.

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Secrets in an application's JavaScript

```json
{"url": "https://app.example.com/"}
```

Downloads the page, the inline scripts and those from the same domain and the
declared source maps; the secrets found become `js-secret` with the masked
value. [finding-filter](finding-filter.md) removes the keys public
by design (a Google Maps key restricted to referrers, for example) and
`notify` warns about the rest.

```
js-secrets ──findings──▶ finding-filter ──kept──▶ notify
```

### All the scripts found by web-crawl

```json
{"site": "https://www.example.com", "cdn_allowlist": ["static.example-cdn.net"], "max_scripts": 100}
```

[web-crawl](web-crawl.md) with `iterate` off passes the `scripts` list from
all the pages; `site` says which site to attribute the findings to and
`cdn_allowlist` admits the CDN where the application publishes its own bundles.
[risk-score](risk-score.md) ranks the assets and [jira-ticket](jira-ticket.md)
opens the tickets.

```
web-crawl ──scripts──▶ js-secrets ──findings──▶ risk-score ──▶ jira-ticket
```

### Internal hosts referenced in the JavaScript

```json
{"url": "https://www.example.com/", "disable_rules": ["generic-api-key", "jwt"], "guess_source_maps": true}
```

Bundles often reference staging hosts or internal APIs: the `hosts` output
lists them one per line, `split` sends them one at a time to
[subdomain-takeover](subdomain-takeover.md), which checks the orphan CNAMEs.
The generic rules and the JWTs are turned off to reduce the noise.

```
js-secrets ──hosts──▶ split ──out──▶ subdomain-takeover
```

## Limits

- No executed JavaScript: chunks loaded dynamically (import() with
  names computed at runtime) are not seen, unless they are declared in the
  page or found by web-crawl.
- The rules are on the formats: a secret with no recognizable format
  passes only through `generic-api-key`, which wants a variable name and a value
  with high entropy. There are false positives (hashes, ids) and false negatives.
- No credential verification: the plugin does not know whether a key is
  still valid or restricted (see Security). The Google `AIza…` key is
  often public by design.
- The "registrable domain" uses the Public Suffix List of `x/net/publicsuffix`:
  for an IP or a name with no public suffix the exact name applies.
- Limits: 2 MiB for the page, `max_script_kb` per script (beyond that only
  the start is analyzed), `max_total_mb` in total, `max_map_kb` per map (beyond that the
  map is not interpreted), 200 secrets per text, 5000 endpoints and hosts.
- The rules are in the binary: updating them means a new version of the
  plugin (and of the ruleset in evidence). Vendoring the Betterleaks rules at
  a pinned version, with NOTICE and a regeneration script, is the step
  planned on the roadmap.

## Security

- The plugin handles real secrets. The value must **never** go in key, title,
  detail, evidence, result, log or errors: in evidence there is the mask
  (`secretmask.Maschera`), in the locations and the other texts the values found
  are replaced by the mask (`secretmask.Redigi`), and the endpoints or
  hosts that contain them are discarded. The tests verify this with
  `secretmask.Trapela` over the whole output.
- No active verification: trying a credential against the provider
  would be using it. The fix is always to revoke and rotate.
- GET only, all (redirects included) via `netguard`. It downloads only from the
  same site and from the CDNs in the allowlist; redirects to other hosts are not
  followed.
- Limits on scripts, bytes and maps also to stay under the sandbox memory
  limit (`RLIMIT_DATA`).
- The output URLs have no credentials, query or fragment.

## Related plugins

- [web-crawl](web-crawl.md): finds the scripts of the whole site.
- [web-fingerprint](web-fingerprint.md): the libraries and their versions.
- [subdomain-takeover](subdomain-takeover.md), [split](split.md): for the
  hosts found.
- [finding-filter](finding-filter.md), [notify](notify.md),
  [jira-ticket](jira-ticket.md), [risk-score](risk-score.md),
  [remediation-advisor](remediation-advisor.md): to process the findings.
