# web-screenshot

Category `webappscan`, binary `web-screenshot` (`plugins/webscreenshot`),
subprocess runtime. It requires **chrome-headless-shell** in the plugin rootfs
(`Requires: /opt/chrome-headless-shell/chrome-headless-shell`) and the host's
**netguard proxy** (`NetguardProxy`). The rootfs is **optional**: the Docker
image prepares it only if built with

```
docker build -t checkmate --build-arg WEB_SCREENSHOT=1 .
```

and without that argument the plugin binary is not in the image (about 300 MB
less). See [DOCKER.md](../DOCKER.md#chromium-per-web-screenshot).

## What it does

Opens web pages with headless Chromium and captures their image: the console
shows a **gallery**, with the title, HTTP status and final URL of each page.
It serves to recognize at a glance, among the hundreds of sites discovery
finds, a server's default page, an administration panel, a forgotten or
compromised site.

It is a **view**, not a scanner: it emits no findings. Exposed panels and
login pages are recognized by [auth-surface](auth-surface.md) (a decision of
the [roadmap](../ROADMAP-PLUGINS.md#3-deduplica-e-decisioni-trasversali));
here there is only the image.

It was promoted from the roadmap's "To evaluate" tier
([roadmap](../ROADMAP-PLUGINS.md#44-tier-da-valutare-rischio-costo-o-fonte-incerta))
on the three conditions written there.

1. **netguard proxy.** Chromium opens connections itself: without a proxy it
   would bypass netguard. The manifest asks the host for the proxy, and if the
   host does not provide it (`PLUGIN_NETGUARD_PROXY=0`) the plugin **refuses to
   start**. Every connection of the browser (the page, the redirects, the
   scripts, the images, the iframes) goes through the proxy, which applies
   netguard's rules to the address resolved at that moment: cloud metadata
   stays unreachable, and with `NETGUARD_BLOCK_PRIVATE=1` so do loopback and
   private networks, because Chromium's implicit exception for localhost is
   removed.
2. **Optional rootfs.** chrome-headless-shell from
   [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/)
   (a Chromium build, BSD license with the third-party licenses in the
   package's `LICENSE.headless_shell` file), with the version and sha256 fixed
   in the Dockerfile, lives only in the web-screenshot rootfs, with its
   libraries and fonts.
3. **Docker profile.** With the 512 MiB of `RLIMIT_DATA` from the host
   defaults Chromium does not start; the Docker image gives it 2048
   (`PLUGIN_MEMORY_MB`). The plugin reads the limit and, below 1536 MiB, stops
   with an error that says what to change.

For each execution the plugin starts a browser, with a fresh profile in a
temporary folder deleted at the end; for each URL it opens a new **browser
context** (no cookies, cache or storage shared between sites), sets the
window, navigates, waits for the `load` event plus `wait_ms`, reads the title
and final URL and captures the image. The URLs are photographed one at a time.

Every request of the page goes through the plugin before it starts (DevTools,
`Fetch` domain):

- schemes other than `http` and `https` are blocked;
- beyond `max_requests` requests per page the others are blocked;
- to the authentication requested by the **proxy** the plugin responds with
  the execution's short-lived credential;
- to the authentication requested by a **site** (401 with Basic or Digest) it
  always responds no: **no credential is tried**, and the image is that of the
  error page.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `urls` | list of strings | — | Up to 50 `http` or `https` URLs (without a scheme `https://` applies). Empty = taken from the `url` port. Credentials, query and fragment are discarded |
| `url_path` | string | `url` | Field to read the URL from if objects arrive on the input |
| `width`, `height` | integer | 1280, 800 | Window in pixels: 320–1920 and 240–1600 |
| `full_page` | boolean | false | The full height of the page, up to 6000 px |
| `format` | string | `jpeg` | `jpeg` or `png` |
| `quality` | integer | 60 | 10–95, JPEG only |
| `wait_ms` | integer | 1000 | 0–10000. Wait after the `load` event, for pages that draw afterward |
| `page_timeout_ms` | integer | 20000 | 1000–60000. Navigation and loading of a page; beyond it, the image is of the page as it was |
| `javascript` | boolean | true | Off, the browser does not run the sites' code (pages drawn with JavaScript stay blank) |
| `ignore_tls_errors` | boolean | false | Photographs even the sites with an expired, self-signed or wrong-name certificate |
| `max_urls` | integer | 10 | 1–50. Distinct URLs beyond which the node **fails** with an error |
| `max_requests` | integer | 300 | 1–2000. Requests per page, beyond which they are blocked |
| `timeout_ms` | integer | 300000 | Maximum 540000, for the whole execution |

Values over the maximum are rejected, not reduced; unknown fields too. No
option reaches Chromium's command line except the window size.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `url` | `any` | URL to photograph: a string, a list, objects with the `url_path` field (or `url`): the `urls` of [surface-scope](surface-scope.md) with `derive_urls`, a page of [web-crawl](web-crawl.md) |
| `result` | `any` | One row per URL: `url`, `final_url`, `status`, `title`, `sha256`, `bytes`, `requests`, `blocked`, `warnings`, `error` |
| `summary` | `any` | `urls`, `captured`, `failed`, `blocked_requests`, `bytes`, `javascript`, `netguard_proxy`, `warnings` |

The images are **only in the node's view** (UI `gallery`: the render has
`rows` and `images`, with `content_type` `image/jpeg` or `image/png` and the
`base64`), not in the data passed downstream: it is a view, and not every
downstream node needs to receive megabytes of images. The console shows only
PNG and JPEG whose signature the plugin has verified, as `data:` URIs inside
an `<img>`, with no links to the sites.

A page that does not open (destination rejected by the proxy, invalid
certificate, timeout) is a row with `error`; the node fails only if it is the
browser that does not work (does not start, closes, runs out of memory) or
because of an invalid config.

## Findings

None: web-screenshot is a view. For findings on the same pages,
[auth-surface](auth-surface.md) (logins and exposed panels),
[web-fingerprint](web-fingerprint.md) (technologies and end of support),
[http-headers](http-headers.md) and [web-misconfig](web-misconfig.md).

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### What every site in the scope looks like

```json
{"max_urls": 50, "wait_ms": 1500}
```

[surface-scope](surface-scope.md) with `derive_urls` and `iterate` off passes
the `urls` list of the sites in the scope (at most 50): the console shows a
gallery with one image per site, title and HTTP status.

```
subdomain-enum ──▶ surface-scope ──urls──▶ web-screenshot
```

### Internal panels with a self-signed certificate, without JavaScript

```json
{"urls": ["https://10.0.20.15:8443/", "https://nas.internal.example:5001/"], "ignore_tls_errors": true, "javascript": false, "full_page": true, "format": "png"}
```

Two internal administration consoles with a self-signed certificate:
`ignore_tls_errors` photographs them anyway, and with JavaScript off the
browser does not run the panels' code. The full page, in PNG.
[auth-surface](auth-surface.md) on the same addresses says whether the panel
is exposed without protections.

```
web-screenshot        (view)
auth-surface ──findings──▶ …
```

### One page per round from the crawler

```json
{"url_path": "url", "max_urls": 1, "max_requests": 150, "page_timeout_ms": 15000}
```

[web-crawl](web-crawl.md) iterates one page at a time on the `page` port:
web-screenshot photographs one per round, with at most 150 requests, and
[collect](collect.md) joins the rows.

```
web-crawl ──page──▶ web-screenshot ──result──▶ collect
```

## Limits

- One URL at a time, in a single browser per execution: 50 pages with the
  default `wait_ms` and `page_timeout_ms` fit within 5 minutes, a larger
  gallery must be split.
- The images are at most 3 MiB each and 12 MiB per execution (before the
  base64): beyond that, the row has the error and the image is not kept.
- `full_page` cuts at 6000 px; infinite-scroll pages stop there.
- Traffic that is not HTTP (WebSocket aside, which goes through the proxy as
  CONNECT) does not exist for the browser: WebRTC has no UDP outside the proxy
  and Chromium's name resolution is off.
- It needs `PLUGIN_MEMORY_MB` ≥ 1536 and a few dozen processes and threads
  (`PLUGIN_MAX_PIDS`, 256 by default): the Docker image profile is enough.
- Outside Docker the rootfs is prepared by hand: chrome-headless-shell in
  `/opt/chrome-headless-shell/` of the rootfs, with the libraries from `ldd`,
  the NSS libraries loaded at runtime (`libsoftokn3`, `libfreeblpriv3`) and the
  fonts (`/etc/fonts`, `/usr/share/fonts`). The Dockerfile is the recipe.

## Security

Chromium runs untrusted JavaScript from the photographed sites. The defenses,
in layers:

- **Plugin sandbox**: the plugin runs only in its rootfs (`Requires`), as
  `nobody`, without capabilities, with the seccomp filter, the host's memory,
  CPU, file and process limits and the cgroup. Chromium's own sandbox (user
  namespaces) is not available under seccomp and the browser starts with
  `--no-sandbox`: the confinement is the plugin's.
- **Network**: everything goes through the netguard proxy (`--proxy-server`,
  with no credential on the command line: the credential arrives via
  DevTools), with no exception for localhost
  (`--proxy-bypass-list=<-loopback>`); Chromium does not resolve names itself
  (`--host-resolver-rules=MAP * ~NOTFOUND`), QUIC is off, WebRTC does not use
  UDP outside the proxy, Google's background services (updates, metrics, safe
  browsing) are off.
- **DevTools over a pipe** (`--remote-debugging-pipe`), not over a TCP port
  that another page or process could use.
- **Isolation between sites**: a new browser context per URL, a new profile
  per execution, deleted at the end; new windows and popups blocked
  (`--block-new-web-contents`), permissions denied.
- **No credentials**: to the sites' authentication requests the plugin always
  responds no. Credentials, query and fragment of the URLs do not reach the
  browser, and the final URL is reported without the query.
- The proxy URL and its token never appear in results, view, errors or logs;
  the plugin strips them even from Chromium's errors.
- `javascript: false` removes the execution of the sites' code, at the cost of
  blank images for pages that draw with JavaScript.

## Related plugins

- [surface-scope](surface-scope.md) (`urls`), [web-crawl](web-crawl.md)
  (`page`): where the URLs come from.
- [auth-surface](auth-surface.md): the findings on the panels and logins the
  images show.
- [web-fingerprint](web-fingerprint.md), [http-headers](http-headers.md),
  [web-misconfig](web-misconfig.md): the other checks on the same pages.
- [internet-search-discovery](internet-search-discovery.md): passive discovery
  from which, after the scope, more sites to look at arrive.
