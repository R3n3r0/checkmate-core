# content-discovery

Category `webappscan`, binary `content-discovery` (`plugins/contentdiscovery`),
subprocess runtime. Requires no system commands: a base rootfs is enough, with
the CA certificates if https sites are scanned.

## What it does

A dictionary search, dirbuster-style: it tries every entry of a dictionary
under a base URL and flags the paths that respond differently from a
nonexistent one. It finds what no page links and that therefore spiders and
[web-crawl](web-crawl.md) do not see: admin panels, backups, configuration
files, repositories, logs, APIs and upload directories.

The dictionary is compiled into the plugin
(`plugins/contentdiscovery/parole.txt`, about 330 entries written for
checkmate) and each entry has a category:

| Category | Examples |
|---|---|
| `vcs` | `.git/`, `.svn/entries`, `.idea/`, `.DS_Store` |
| `backup` | `backup.zip`, `dump.sql`, `wp-config.php.bak`, `.env.old` |
| `config` | `.env`, `web.config`, `appsettings.json`, `docker-compose.yml` |
| `debug` | `server-status`, `phpinfo.php`, `actuator/`, `debug.log` |
| `admin` | `admin/`, `wp-admin/`, `phpmyadmin/`, `adminer.php`, `grafana/` |
| `auth` | `login`, `sso/`, `oauth/`, `register` |
| `api` | `api/`, `graphql`, `swagger.json`, `openapi.yaml`, `wp-json/` |
| `upload` | `uploads/`, `files/`, `export/`, `private/` |
| `docs` | `README.md`, `CHANGELOG.md`, `install/` |
| `generic` | `dev/`, `staging/`, `old-site/`, `cgi-bin/`, the entries of `words` |
| `public` | `robots.txt`, `sitemap.xml`, `favicon.ico`, `index.html`: in `found` and `urls`, never a finding |

An entry with a trailing slash is a directory. An entry without an extension is
also tried with each extension of `extensions` (`report`, `report.php`,
`report.bak`).

**Soft-404.** Many sites answer 200 to any path, with a "not found" page or
with the home page, or redirect everything to the login. Before each directory
the plugin requests some random paths that certainly do not exist: one without
an extension, one with the trailing slash and one for each extension present
among the entries. A response counts only if it is different from that of the
random path of the same type. Two responses are equal if they have the same
status, the same `Location` and a body of the same size (within 2% or 20 bytes)
or with the same words and lines. Before the comparison the requested name is
removed from the body, because many 404 pages repeat it.

**Directories.** A redirect to the same path with the trailing slash
(`/admin` → `/admin/`) means a directory: the response of `/admin/` is
assessed. With `recursion_depth` the search is repeated inside the directories
found, up to 25 directories.

**Pace and blocks.** The requests go at a pace of `rate_limit` per second in
total, with at most `concurrency` in parallel. Block responses are 429s,
Cloudflare challenges (the `cf-mitigated` header or its page), the block pages
of Incapsula, Sucuri or Akamai and 503s with `Retry-After`.

- A block on a single path is a WAF rule (Cloudflare blocks for example
  `wp-config.php.bak`): the path is noted in `result.waf_blocked_paths` and the
  scan continues. If the WAF also blocks the calibration of an extension
  (`.bak` on a random name), the entries with that extension are compared with
  the calibration without extension and the extension ends up in
  `result.waf_blocked_extensions`.
- 5 blocks in a row mean the WAF has blocked the scanner: the scan stops and the
  findings are not emitted.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | Base of the search. Without a scheme, `https://` is assumed. Only http and https. Empty = from the upstream node |
| `url_path` | string | — | Field from which to read the URL if an object arrives as input |
| `wordlist` | string | `builtin` | `builtin` the plugin dictionary; `none` only the entries of `words` |
| `categories` | list | all | Only these categories of the dictionary |
| `words` | list | — | Extra entries, relative to the directory (`old-admin/`, `export.csv`). Category `generic`. Maximum 5000 |
| `extensions` | list | — | Extensions to try on the entries without an extension (`php`, `bak`, `zip`). Maximum 10 |
| `recursion_depth` | integer | 0 | Levels of found directories to explore, 0-3. 0 = only the base |
| `rate_limit` | integer | 10 | Requests per second in total, 1-100 |
| `concurrency` | integer | 4 | Requests in parallel, 1-16 |
| `max_requests` | integer | 3000 | Maximum requests, calibration included, up to 20000 |
| `exclude` | list | — | Path prefixes not to try (`/logout`). Maximum 50 |
| `timeout_ms` | integer | 300000 | Maximum duration, up to 540000 (9 minutes, under the node's 10) |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates |

The complete dictionary, without extensions, is about 330 requests plus some
forty of calibration: with the default of 10 per second, less than a minute.
Each extension adds one request per entry without an extension; each directory
explored with recursion repeats everything.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `url` | `any` | Base of the search (string or object, see `url_path`) |
| input `known` | `any` | URLs already known: strings, objects with `url` (the `pages` or `endpoints` outputs of [web-crawl](web-crawl.md)) or lists of these. A known path stays in the table but does not become a finding |
| output `result` | `discoveryresult` | `url`, `requests`, `baseline_requests`, `directories`, `found`, `findings`, `known`, `words`, `duration_ms`, and if needed `blocked_responses`, `waf_blocked`, `waf_blocked_paths` (at most 50), `waf_blocked_extensions`, `blocked`, `truncated`, `errors`, `warnings`, `warning`, `error` |
| output `found` | `any` | One object per path found: `url`, `path`, `status`, `length`, `category`, `outcome`, `known`, `content_type`, `location` |
| output `urls` | `any` | The URLs found and not known, a list of strings: for [http-exposure](http-exposure.md), [http-headers](http-headers.md) or [nuclei-scan](nuclei-scan.md) |
| output `findings` | `findings` | `content-discovery` findings, one per path found and not known |

`outcome` is `ok` (2xx), `listing` (2xx with the directory's file listing),
`protected` (401 or 403), `redirect` (to another page) or `server-error`
(5xx).

With two inputs the URL is read only from the `url` port: a node connected only
to `known` is not taken as the base.

The UI is a table with `path`, `status`, `length`, `category`, `outcome`,
`known`.

## Finding

Kind `content-discovery`. Asset: the base, `scheme://host[:port]` plus its
path, without a trailing slash or query. Key: the path found, relative to the
base, with the trailing slash for directories (`/admin/`, `/.env`,
`/admin/backup.zip`).

| Outcome | Category | Severity |
|---|---|---|
| `listing` | any | `medium` |
| `ok` | `vcs`, `backup`, `config`, `debug` | `medium` |
| `ok` | `admin`, `auth`, `api`, `upload` | `low` |
| `ok` | `docs`, `generic` | `info` |
| any | `public` | no finding |
| `server-error` | `vcs`, `backup`, `config`, `debug` | `low` |
| `protected`, `redirect`, other `server-error` | any | `info` |

The plugin looks at the response, not the content: a `.env` that answers 200
with a body different from the soft-404s is `medium`, not `high`.
[http-exposure](http-exposure.md) recognizes the content of the most common
sensitive files and gives their true severity.

`evidence`: `status`, `length`, `category`, `outcome`, `method`, `depth` (the
recursion level), `content_type`, `location` for redirects (without query or
credentials), `title` for HTML pages.

The `findings` output exists only if every entry got an assessable response: no
block of the scanner (the paths blocked by a WAF rule do not count), no
`max_requests` ceiling, no network error after the retry, no timeout.
Otherwise `result.warning` says why, and the findings of the previous run stay
open instead of turning out resolved.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Hidden paths of a site, without disturbing it

```json
{"url": "https://www.example.com", "rate_limit": 5, "concurrency": 2}
```

The plugin dictionary at 5 requests per second. [web-crawl](web-crawl.md), with
`iterate` off, passes the pages the site links on the `known` port: only the
paths that no page links remain findings. [risk-score](risk-score.md) sorts
them and [markdown-report](markdown-report.md) makes a report of them.

```
web-crawl ──pages──▶ content-discovery(known) ──findings──▶ risk-score ──▶ markdown-report
```

### PHP application, with extensions and one recursion level

```json
{"url": "https://app.example.com", "extensions": ["php", "bak", "old"],
 "recursion_depth": 1, "max_requests": 8000, "timeout_ms": 480000}
```

The entries without an extension are also tried as `.php`, `.bak` and `.old`,
and in the directories found (`admin/`, `backup/`...) the search is repeated.
`urls` goes to [http-exposure](http-exposure.md), which verifies their content.

```
content-discovery ──urls──▶ http-exposure ──findings──▶ notify
```

### Only backups, configurations and repositories

```json
{"url": "https://shop.example.com", "categories": ["vcs", "backup", "config"],
 "words": ["export/ordini.csv", "db-old/"]}
```

The most serious categories of the dictionary, plus two entries of the
application's own. A few minutes even on a slow site;
[jira-ticket](jira-ticket.md) opens a ticket for each file found.

```
content-discovery ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

## Limits

- **Sites behind a WAF.** Cloudflare, Akamai and the like block the paths that
  look like an attack and sometimes the whole scanner. A blocked path is not
  assessed: if there really is a file there, the plugin does not see it. If the
  WAF blocks the scanner the plugin stops; lower `rate_limit` or put the
  scanner's IP among the WAF's exceptions.
- **Only GET, no redirect followed.** A path protected by a redirect to the
  login turns out `redirect`, not what is behind it.
- **Syntactic comparison.** A dynamic page that changes a lot on every request
  (ads, counters) may look different from the soft-404 and give false
  positives; a real page of the same size as the soft-404 is not seen. The
  typical false positives are `info` or `low`.
- **The dictionary is small.** 330 curated entries, not the hundreds of
  thousands of the SecLists lists: they find the common mistakes, not a path
  with a randomly chosen name. For a known application, add its entries with
  `words`.
- At most 64 KiB is read of each response.
- The entries keep the case: on a case-insensitive server (IIS) `README.md` and
  `readme.md` are the same thing, but both are tried.

## Security

- Only GET requests, without a body or cookies, with `User-Agent`
  `checkmate-content-discovery/0.1`. Redirects are not followed.
- All requests go through `netguard`: cloud and link-local metadata always
  blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`.
- The entries are validated: relative, without `..`, without a scheme, with
  only the characters of a path. One does not leave the base or the host.
- `rate_limit`, `concurrency`, `max_requests` and `timeout_ms` have a ceiling: a
  workflow cannot turn the plugin into a traffic generator.
- Response bodies do not end up in the evidence: only status, sizes, type, HTML
  title (at most 120 characters) and the `Location` without query.
- It is an active and noisy search: it generates hundreds of 404s in the site's
  logs. Use it only on sites you have the right to verify.

## Related plugins

- [web-crawl](web-crawl.md): what the site links, to pass on `known`.
- [http-exposure](http-exposure.md): verifies the content of the most common
  sensitive resources.
- [web-misconfig](web-misconfig.md): CORS, methods, TRACE and directory listing
  of the starting page.
- [nuclei-scan](nuclei-scan.md), [http-headers](http-headers.md): to apply to
  the URLs found.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [jira-ticket](jira-ticket.md), [markdown-report](markdown-report.md),
  [notify](notify.md): to handle the findings downstream.
