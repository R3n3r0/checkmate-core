# web-crawl

Category `webappscan`, binary `web-crawl` (`plugins/webcrawl`), subprocess
runtime. It needs no system commands: a base rootfs is enough, plus the CA
certificates if you visit https sites.

## What it does

Starting from a URL, it visits a site and extracts its pages, scripts, forms
and endpoints. It serves to multiply the web plugins that look at a single URL
(`http-headers`, `web-misconfig`, `http-exposure`, `web-fingerprint`): with
`iterate` on it sends one page per round downstream, as Items.

It is a **pure discovery** node: it emits no findings. Secrets in the scripts
are the job of [js-secrets](js-secrets.md), which reads the `scripts` output.

The order of the visit:

1. `robots.txt`: if present, the rules of the `checkmate` group (or, failing
   that, of the `*` group) decide what gets visited, and the `Sitemap:` lines
   say where the sitemaps are. The paths from the `Allow` and `Disallow` lines
   enter the endpoints anyway (robots.txt as a source of paths) and, if
   allowed, the queue. If robots.txt returns 5xx, by RFC 9309 it counts as a
   total ban and only the starting page is visited;
2. the starting page;
3. the sitemaps (`/sitemap.xml`, or the ones from robots.txt), including
   sitemap indexes and gzip files, up to 10 documents and 10000 URLs;
4. optionally, the Wayback Machine: a single CDX request per execution, with
   the archived URLs entering the endpoints but not being visited;
5. the links on the pages, breadth-first, up to `max_depth` hops.

From HTML pages (read with the `golang.org/x/net/html` tokenizer, without
running JavaScript) it takes the links (`a`, `area`, `iframe`, `frame`,
`link` alternate/next/prev), the scripts (`script src`, `link` modulepreload
and preload as=script), the forms with their fields, and the title. `<base
href>` applies.

**Confinement.** Only the same host as the starting URL is visited: same
scheme, host and port. Redirects to another host are not followed; external
links are counted (`external_links`) and ignored. Scripts from other hosts do
end up in `scripts`: it is js-secrets that decides which ones to download.

**What is never visited:**

- URLs that look like actions: a `logout`, `log-out`, `logoff`, `signout`,
  `sign-out`, `disconnect`, `delete`, `remove`, `destroy`, `unsubscribe`,
  `deactivate`, `revoke`, `cancel-subscription` segment or parameter;
- form actions, which are recorded as endpoints but not visited; no form is
  ever submitted;
- static resources (images, fonts, media, archives, documents, CSS, JS,
  source maps), which remain in the endpoints;
- the `exclude` paths and, with `respect_robots`, those forbidden by
  robots.txt.

**Path templates.** Every URL is reduced to a template: a numeric segment
becomes `{id}`, a UUID `{uuid}`, a hexadecimal string of at least 16
characters `{hash}`, a token of at least 20 characters with letters and digits
`{token}`, a run of at least 3 digits inside a segment `{n}`
(`/blog/articolo-12345` → `/blog/articolo-{n}`). With `keep_query` the
parameter names are added. For each template at most `per_template` URLs are
visited: a catalog of 100000 product pages does not become 100000 rounds.

**Pace.** One request at a time, with a `delay_ms` pause. On a 429 or 503 the
visit stops (`stopped` in the result): better a partial visit than an
overloaded site.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | Starting URL. Without a scheme `https://` is assumed. Empty = from the upstream node |
| `url_path` | string | — | Field to read the URL from if an object arrives on the input |
| `max_pages` | integer | 100 | Pages downloaded, from 1 to 1000 |
| `max_depth` | integer | 3 | Link hops from the start, from 0 to 10. 0 = only the starting page; sitemap and robots.txt URLs count as the first hop |
| `per_template` | integer | 50 | URLs visited per path template, from 1 to 200 |
| `respect_robots` | boolean | `true` | Paths forbidden by robots.txt are not visited (but remain in the endpoints) |
| `sitemap` | boolean | `true` | Reads the sitemaps |
| `wayback` | boolean | `false` | Asks the Wayback Machine for the archived URLs |
| `wayback_limit` | integer | 500 | URLs read from Wayback, from 1 to 5000 |
| `exclude` | list | — | Up to 50 RE2 regular expressions (≤ 500 characters) on the path |
| `keep_query` | boolean | `false` | Keeps the query in the visited and outgoing URLs |
| `iterate` | boolean | `true` | One page per round on the `page` port; off, the downstream nodes receive the whole lists |
| `delay_ms` | integer | 200 | Pause between requests, from 0 to 10000 |
| `timeout_ms` | integer | 120000 | Maximum duration of the visit, up to 540000: when it expires, whatever was found is kept |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates |

An invalid regex, an out-of-range limit or an unknown field makes the node
fail with an error that says which field to correct.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `url` | `any` | Starting URL (string or object, see `url_path`) |
| output `page` | `url` | One page per round (Items, with `iterate` on): the HTML pages with a 2xx response, once only even if reached through a redirect |
| output `pages` | `any` | Visited pages: `url`, `status`, `depth`, `title`, `content_type`, `template`, `source` (`start`, `link`, `sitemap`, `robots`), `final_url` after a redirect, `error` |
| output `scripts` | `any` | URLs of the scripts found, including those on other hosts, without the query (unless `keep_query`) |
| output `forms` | `any` | `page`, `action`, `method` (GET or POST), `inputs` (name and type, never the value), `login` (there is a password field), `upload` (there is a file field) |
| output `endpoints` | `any` | Known same-host URLs: `url`, `method`, `params` (the parameter names), `sources`, `visited`, `skipped` (the reason: `robots`, `exclude`, `action`, `template`, `depth`, `static`, `max_pages`) |
| output `count` | `number` | Number of pages visited |
| output `result` | `crawlresult` | Counts, requests, URLs skipped by reason, external links, warnings, `stopped` if the visit stopped early |

With `iterate` on, for each round the engine delivers **only** the current
page downstream on the `page` port: the lists (`scripts`, `forms`, ...) do not
reach the nodes in the loop. To connect `scripts` to js-secrets, or
`endpoints` to another node, turn `iterate` off.

The UI is a table with the columns `url`, `status`, `depth`, `title`,
`template`, `source`.

## Findings

None. web-crawl does not emit the `findings` output, so it owns no finding and
resolves none.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Security headers on every page of a site

```json
{"url": "https://www.example.com/", "max_pages": 100}
```

web-crawl visits up to 100 pages and sends one per round downstream:
[http-headers](http-headers.md) runs on each (and, connected to the same
`page`, so does [web-misconfig](web-misconfig.md)), `collect` gathers the
findings and [finding-correlate](finding-correlate.md) groups them by host.

```
web-crawl ──page──▶ http-headers ──findings──▶ collect ──▶ finding-correlate
```

### Secrets in the scripts across the whole site

```json
{"url": "https://app.example.com/", "max_pages": 200, "iterate": false}
```

With `iterate` off the lists arrive whole: the `scripts` output, with the
scripts of every page, goes to [js-secrets](js-secrets.md), which downloads
the same-site ones and looks for secrets and source maps.
[finding-filter](finding-filter.md) removes the known exceptions and `notify`
alerts.

```
web-crawl ──scripts──▶ js-secrets ──findings──▶ finding-filter ──kept──▶ notify
```

### Large catalog with the Wayback archive

```json
{"url": "https://shop.example.com/", "max_pages": 300, "per_template": 20,
 "exclude": ["^/cart", "^/checkout"], "wayback": true, "wayback_limit": 1000, "delay_ms": 500}
```

An e-commerce with thousands of pages: `per_template` 20 visits at most 20
URLs per template (`/prodotti/{id}`), `exclude` skips the cart and checkout,
and Wayback adds the archived URLs to the endpoints. One page per round goes to
[http-exposure](http-exposure.md); `delay_ms` 500 keeps the load low.

```
web-crawl ──page──▶ http-exposure ──findings──▶ collect ──▶ markdown-report
```

### Technologies on every page of an internal portal

```json
{"url": "https://intranet.example.local/", "max_depth": 2, "max_pages": 50, "insecure_tls": true}
```

On a portal with an unverifiable corporate certificate: depth 2, one page per
round to [web-fingerprint](web-fingerprint.md), which recognizes CMSes,
frameworks and libraries and checks their end of support.
[remediation-advisor](remediation-advisor.md) turns it into an action plan.

```
web-crawl ──page──▶ web-fingerprint ──findings──▶ collect ──▶ remediation-advisor
```

## Limits

- No JavaScript: single-page applications that build their links in the
  browser show few pages. The endpoints that appear only in the code are
  extracted by [js-secrets](js-secrets.md).
- No authentication: only the public part of the site is seen.
- Confinement is on the exact host: `www.example.com` and `example.com` are
  two distinct crawls.
- Of each page at most 2 MiB and 2000 links are read; robots.txt up to
  512 KiB; a sitemap up to 8 MiB (16 MiB expanded).
- Since 2026 the Wayback Machine returns 429 readily: it is off by default and
  limited to 20 requests per minute per process. A 429 becomes a warning, not
  an error.
- There are at most 2000 endpoints, 1000 scripts, 500 forms.
- Path templates are heuristic: two different pages with the same template
  (`/2024/report` and `/2025/report`) count together.

## Security

- GET only, one at a time. No form submitted, no URL that looks like an action
  (logout, delete, unsubscribe...) visited.
- Every request, redirects included, goes through `netguard`: cloud and
  link-local metadata are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1` (to be listed in `PLUGIN_ENV_ALLOW`).
- On output the URLs carry no credentials and no fragment, and by default not
  even the query: of the parameters the names remain, not the values, which
  can be tokens (password-reset links, sessions in the URL). Of the form
  fields the name and type are kept, never the value (a hidden field often
  carries the CSRF token).
- With `wayback` on the target's hostname is sent to web.archive.org: for an
  internal or confidential host leave it off.
- `insecure_tls` disables certificate verification: use it only for known
  services.

## Related plugins

- [js-secrets](js-secrets.md): secrets and source maps in the scripts found.
- [web-fingerprint](web-fingerprint.md): technologies, CVEs and EOL per page.
- [http-headers](http-headers.md), [web-misconfig](web-misconfig.md),
  [http-exposure](http-exposure.md), [nuclei-scan](nuclei-scan.md): the checks
  to run on every page.
- [change-watch](change-watch.md): to watch the pages found.
- [subdomain-enum](subdomain-enum.md): to start from every subdomain.
