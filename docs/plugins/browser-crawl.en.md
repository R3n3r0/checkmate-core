# browser-crawl

Category `webappscan`, binary `browser-crawl` (`plugins/browsercrawl`),
subprocess runtime. It needs the rootfs with `chrome-headless-shell`
(`/opt/chrome-headless-shell/chrome-headless-shell`, the same as
[web-screenshot](web-screenshot.md)): the Docker image adds it with
`BROWSER_CRAWL=1`. Without that rootfs the binary does not go into the image.

## What it does

It visits a site starting from a URL, **with a real browser** (headless
Chromium over CDP), and derives pages, scripts, forms and endpoints from it. It
is the twin of [web-crawl](web-crawl.md) for applications that build their
links with JavaScript: a single-page application, or a page that adds its
content after `load`, looks almost empty to an HTTP crawler, while here the
browser renders it as a user would see it and the actual links become
followable.

It serves to multiply the web plugins that look at a single URL
(`http-headers`, `web-misconfig`, `http-exposure`, `js-secrets`,
`web-screenshot`): with `iterate` on it sends one page per round downstream,
with Items.

It is a **discovery** node. The only finding it emits is the **"human
interaction needed"** alert when it meets a live CAPTCHA/MFA (see
[Credentials](#credentials)): it never solves it, it reports it so a person can
unblock it.

## Why it goes through the netguard proxy

Chromium opens connections on its own: without a proxy it would bypass
netguard. The manifest declares `NetguardProxy: true` (and **not**
`RawNetwork`), so the host gives the plugin a netguard proxy for each execution
and falls back on the loopback-only `NetnsProxy`. If the host does not pass the
proxy, the plugin **refuses to start**.

Every browser request — document, script, images, iframe, redirect — goes
through `--proxy-server` and therefore through netguard's rules on the address
resolved at that moment. The defenses are in the command line
(`plugins/browsercrawl/browser.go`):

- `--proxy-server` to the netguard proxy, **without** the credential in the
  URL (it arrives via `Fetch.authRequired`), and
  `--proxy-bypass-list=<-loopback>`, which removes the implicit exception for
  localhost;
- `--host-resolver-rules=MAP * ~NOTFOUND`: Chromium does not resolve names on
  its own (the proxy resolves them in the CONNECT);
- **QUIC/UDP/WebRTC explicitly turned off** (`--disable-quic`, the two
  `webrtc-ip-handling-policy=disable_non_proxied_udp`): they would open UDP
  sockets outside the HTTP proxy and bypass netguard. In `NetnsProxy` they fail
  anyway (fail-closed), but they are turned off to leave no open paths;
- `--remote-debugging-pipe`: DevTools over two pipes, not a TCP port;
- `--no-sandbox`: the Chromium sandbox uses userns, which the plugin's seccomp
  denies; the confinement is the plugin's (which is why it only runs in its
  rootfs);
- a fresh profile per execution and a fresh browser context per URL: no
  cookies, cache or storage pass from one site to another.

With the `PLUGIN_NETNS` flag off the plugin stays an ordinary plugin, with the
confinement of the proxy only; the strong confinement (loopback-only netns) is
with the flag on.

## Crawl confinement

It visits **only the same host** as the starting URL: same scheme, host and
port. A different port or scheme is a different host. Links to other hosts are
not followed: they end up in the `hosts` output (surface discovery). A redirect
to another host is not followed.

- **GET only.** Browser navigation is a GET. No form is ever submitted: a
  same-host form's `action` is recorded as an endpoint, not as a page.
- **No actions.** URLs that, visited with a GET, could do something (`logout`,
  `delete`, `remove`, `unsubscribe`, `revoke`...) are not visited.
- **Path templates.** Paths with identifiers (numbers, UUIDs, hashes, long
  tokens) are reduced to a template (`/prodotti/{id}`): for each template at
  most `per_template` URLs are visited, so a catalog of 100000 cards does not
  become 100000 rounds.
- **robots.txt** (RFC 9309), read through the netguard proxy: the rules of the
  `checkmate` group apply (or, failing that, the `*` group); the `Allow`/
  `Disallow` paths enter the endpoints anyway. A 5xx counts as a total ban:
  only the starting page is visited.
- **Pause** between one page and the next (`delay_ms`), a `max_pages` cap on
  pages, a `max_requests` cap on each page's sub-requests (beyond that, the
  plugin blocks them on the `Fetch` side), `max_depth` depth, overall
  `timeout_ms`.

It is neither a brute-forcer nor an enumerator: it stays within the declared
intrusiveness.

## Credentials

Login is **host-bound** (`login.go`): the authenticated area is entered only
with what the customer hands over, and **never by defeating a CAPTCHA**. Two
ways, in order.

### 1. Session or credential provided by the customer

Each secret is given by **environment variable name** (never the value) and
must be **bound to the starting host** in `PLUGIN_SECRET_HOSTS`
(`segreti.Legato`). A login to a host that is **not** bound **fails**: the
plugin does not start, it does not "try anyway". The netguard proxy credential
is a completely different thing from a login credential. Secret values never
appear in a finding or a log. Config under `login`:

- `username_env` + `password_env` — the owner's HTTP Basic/Digest
  credentials, offered to the site via `Fetch.authRequired` (as for the proxy,
  but here for the site and only if the variable is bound to the host);
- `session_env` — an **already authenticated session** handed over by the
  customer, JSON `{"cookies":[{name,value,domain,path,secure,httpOnly}]}`: the
  cookies are installed in the browser context before navigating, and a cookie
  for a domain different from the starting host is rejected;
- `bypass_header` + `bypass_value_env` — a **bypass token/header that *their*
  app recognizes**: the plugin **presents it only** on requests to the
  starting host (never to a CDN or a different host); it is the customer's app
  that decides to skip the CAPTCHA. It cannot be `proxy-authorization` (that is
  the netguard proxy credential).

### 2. The "human interaction needed" alert

If after everything a **live CAPTCHA/MFA** remains that no legitimate customer
mechanism makes it skip, the plugin **does not try to solve it** (no solving
service, no OCR/ML on the challenge, no token harvesting): it emits a
`serve-interazione-umana` finding with the URL and what is needed, and closes
that branch of the crawl. A person from the customer solves the
login/CAPTCHA/MFA and **hands the session back** (handoff, host-bound like a
secret), then the run resumes. The finding comes out on the standard `findings`
port, so the knowledge layer ingests it from the flow without extra wiring.

Without `login`, site authentication requests are answered no (`CancelAuth`),
like web-screenshot.

## Outputs

- `page` — one page per round (with `iterate` on), for the downstream plugins;
- `pages` — pages visited: url, status, depth, title, template, source;
- `scripts` — script URLs of the pages, including from other hosts (for
  `js-secrets`);
- `forms` — forms found: page, action, method, field names and types (never
  the values), login;
- `endpoints` — same-host URLs found but not necessarily visited, with the
  parameter names;
- `hosts` — other hosts reached from the links (they are not visited);
- `count`, `result` — counts and summary (requests, skips, warnings);
- `findings` — the only finding emitted: the `serve-interazione-umana` alert
  for pages with a live CAPTCHA/MFA (never secret values).

## Examples

### Security headers on every page of a SPA

`browser-crawl` renders the pages with JavaScript and sends one page per round
downstream; `http-headers` and `web-misconfig` run on each, `collect` gathers
the findings and `finding-correlate` groups them by host.

### Secrets in the scripts of a modern web app

With `iterate` off the lists arrive whole: the `scripts` output, with the
scripts of all the pages rendered by the browser (including those loaded at
runtime), goes to `js-secrets`.

### Internal portal with a corporate certificate

On an internal portal with a certificate that cannot be verified: depth 2, one
page per round to `web-screenshot`, which photographs its appearance;
`ignore_tls_errors` visits it anyway.

## Limits

- It needs the rootfs with Chromium and a Docker profile with more RAM
  (`PLUGIN_MEMORY_MB`, the image uses 2048): below `minMemoriaMB` the plugin
  stops with an error that says what to change. It is not a Linux capability.
- The browser really runs only in Docker/Linux. On macOS the pure-logic tests
  run (confinement, filters, templates, robots) with a fake navigator; the
  DevTools dialog is tested with a fake browser on the pipes.
