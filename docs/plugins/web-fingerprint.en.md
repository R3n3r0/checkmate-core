# web-fingerprint

Category `webappscan`, binary `web-fingerprint` (`plugins/webfingerprint`),
subprocess runtime. It needs no system commands: a base rootfs is enough, plus
the CA certificates if you analyze https sites.

## What it does

Recognizes the technologies of a web site, with the version when the site
reveals it: web servers and proxies (Nginx, Apache, IIS, Tomcat, Jetty,
Envoy...), languages and frameworks (PHP, ASP.NET, Express, Next.js, Django,
Laravel, Rails, Spring Boot), CMSes and applications (WordPress, Drupal,
Joomla, TYPO3, Magento, MediaWiki, Moodle, Confluence, Jira, Jenkins, GitLab,
Grafana, Kibana, Keycloak, phpMyAdmin, Roundcube...), JavaScript libraries
(jQuery, jQuery UI, Bootstrap, AngularJS, Angular, React, Vue, Lodash,
Moment.js), CDNs and WAFs (Cloudflare, Akamai, Fastly, CloudFront, Azure Front
Door, Sucuri, Imperva, F5 BIG-IP, AWS ELB).

The signals:

- the response **headers** (`Server`, `X-Powered-By`, `X-Generator`,
  `X-Jenkins`, `kbn-version`, `CF-Ray`...);
- the cookie **names** (never the value);
- the **meta** tags (`generator`, `ajs-version-number`, `og:site_name`...) and
  the page **HTML**;
- the **script URLs** (`jquery-3.5.1.min.js`, `bootstrap@4.6.0`) and the
  **header** of the first `max_scripts` same-host scripts, read for 16 KiB
  (`/*! jQuery v3.5.1`);
- the **mmh3 of the favicon**, the same hash as Shodan
  (`http.favicon.hash`).

Every technology has a **confidence** from 0 to 100: 90 from a header, a meta
or a bundle header, 70 from the HTML, 60 from a script or cookie name, 50 from
the favicon, 40 if implied by another (Next.js implies React and Node.js),
with 10 more when the source also gives the version. The inferred versions are
imprecise: the confidence goes into the evidence, and `min_confidence` discards
the weak inferences.

**CVE chain.** For every technology with a known CPE the plugin emits a row on
the `services` output in the same shape as [banner-grab](banner-grab.md)
(`host`, `port`, `protocol`, `service`, `product`, `version`, `cpe` in 2.3
format). [cve-lookup](cve-lookup.md) accepts it as is, and behind it
[kev-check](kev-check.md), [epss-score](epss-score.md) and
[risk-score](risk-score.md): the web application layer enters the CVE chain
like the network services. Rows without a version have a CPE with version `*`,
which cve-lookup skips (it counts them in the summary).

**End of support.** For technologies with a version the plugin asks the
`plugins/eol` library (endoflife.date API v1, in-memory cache with
`eol_ttl_hours`, then the embedded table) for the version's cycle. If it has
expired it emits `eol-software`. **Never without a version**: an Nginx with no
number says nothing about support.

**The signature table** (`plugins/webfingerprint/firme.json`, version in
`result.ruleset` and the evidence) is written for checkmate. It does not use
wappalyzergo nor the Wappalyzer/webappanalyzer data: they are GPL-3.0, and
embedding them in the binary would bring it under that license. The table's
CPEs are only the certain ones from the NVD dictionary: a wrong CPE would
produce the CVEs of another product.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `url` | string | — | Page to analyze. Without a scheme `https://` is assumed. Empty = from the upstream node |
| `url_path` | string | — | Field to read the URL from if an object arrives on the input |
| `follow_redirects` | boolean | `true` | At most 5 redirects, only on the same host (http → https allowed) |
| `favicon` | boolean | `true` | Downloads the declared same-host favicon, or `/favicon.ico` (≤ 256 KiB), and computes its mmh3 |
| `max_scripts` | integer | 3 | Same-host scripts whose first 16 KiB are read, from 0 to 10 |
| `eol` | boolean | `true` | Checks the end of support |
| `eol_offline` | boolean | `false` | Only the embedded endoflife.date table, without the network |
| `eol_ttl_hours` | integer | 24 | In-memory EOL cache, from 1 to 168 hours |
| `min_confidence` | integer | 0 | Technologies below this confidence become neither findings nor `services` rows |
| `timeout_ms` | integer | 30000 | Maximum duration, up to 120000 |
| `insecure_tls` | boolean | `false` | Accepts invalid certificates |

The URL query is discarded: a page from [web-crawl](web-crawl.md) with
`?token=` does not carry the token on output.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `url` | `any` | URL to analyze (string or object, see `url_path`) |
| output `services` | `any` | One row per technology with a CPE, for cve-lookup |
| output `technologies` | `any` | `name`, `label`, `version`, `categories`, `confidence`, `sources`, `cpe`, `eol_product` and `eol` (cycle, date, days past, latest version, data source) |
| output `favicons` | `any` | `url`, `size` and `mmh3` of the favicon read |
| output `result` | `fingerprintresult` | `url`, `final_url`, `status`, `requests`, `technologies`, `findings`, `ruleset`, `warnings`, `error`, `incomplete` |
| output `findings` | `findings` | `web-technology` and `eol-software` findings |
| output `responses` | `httpresponse` | The analyzed page, only with `emit_responses`; same port as `web-crawl`, to feed `detect` |

If the page does not respond (network, TLS, netguard block) the node does
**not** fail: `result` reports `error` and the `findings` output is not
emitted, so as not to make the host close the findings of the previous run.
The same if the EOL check of a product got no response and the product is not
in the embedded table (`result.incomplete`): its `eol-software` findings would
look resolved. A product unknown to endoflife.date, or a version that matches
no cycle, is instead a stable outcome and becomes a warning.

The UI is a table with the columns `name`, `version`, `categories`,
`confidence`, `cpe`, `eol`.

## Findings

Asset: the origin of the final page, `schema://host[:port]`, like the other
HTTP plugins. `Port` and `Protocol` are those of the origin.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `web-technology` | the technology name (`nginx`, `wordpress`, `jquery`, `cloudflare`) | `info` | Recognized technology. Title with the label and the version; in the evidence `version`, `categories`, `confidence`, `sources`, `cpe`, `ruleset` |
| `eol-software` | endoflife.date `<product>/<cycle>` (`nginx/1.18`, `php/7.4`, `jquery/1`) | `medium` | Version in an out-of-support cycle |
| `eol-software` | as above | `high` | Out of support for more than a year |

The evidence of `eol-software` has `product`, `cycle`, `version`, `eol_date`,
`days_past_eol`, `extended_only` (the cycle still has paid extended support),
`latest`, `eol_source` (`rete`, `cache` or `snapshot`), `confidence` and
`cpe`.

The key of `web-technology` does not contain the version: an update makes the
finding "changed" (the title changes), not new. The one of `eol-software`
contains the cycle: moving from PHP 7.4 to 8.3 resolves `php/7.4`.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### CVEs of a site's web technologies

```json
{"url": "https://www.example.com/"}
```

web-fingerprint recognizes servers, CMSes and libraries with their version and
passes the CPEs on the `services` output to [cve-lookup](cve-lookup.md);
[kev-check](kev-check.md) and [epss-score](epss-score.md) flag the exploited
and likely CVEs, [risk-score](risk-score.md) orders them by asset.

```
web-fingerprint ──services──▶ cve-lookup ──findings──▶ kev-check ──▶ epss-score ──▶ risk-score
```

### Out-of-support software across the whole site

```json
{"eol_offline": true, "max_scripts": 5}
```

[web-crawl](web-crawl.md) sends one page per round; web-fingerprint recognizes
the technologies of each and, with the embedded table and no network, emits
`eol-software` for the expired versions. [finding-filter](finding-filter.md)
removes the accepted exceptions and [jira-ticket](jira-ticket.md) opens a
ticket for each.

```
web-crawl ──page──▶ web-fingerprint ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Only the certain technologies, for the inventory

```json
{"url": "https://portale.example.com/", "min_confidence": 80, "favicon": false}
```

With `min_confidence` 80 only the technologies declared by a header, a meta
generator or a bundle header remain. [compliance-map](compliance-map.md) maps
`web-technology` and `eol-software` to the software inventory and supported
software controls.

```
web-fingerprint ──findings──▶ compliance-map ──▶ markdown-report
```

### Internal panel with a corporate certificate

```json
{"url": "https://192.0.2.40:8443/", "insecure_tls": true, "timeout_ms": 10000}
```

On a panel with an unverifiable certificate `insecure_tls` lets it read the
headers and HTML; a Jenkins or a Grafana out of support becomes an
`eol-software`, which [remediation-advisor](remediation-advisor.md) turns into
an upgrade action and `notify` sends.

```
web-fingerprint ──findings──▶ remediation-advisor ──report──▶ notify
```

### From WordPress to nuclei

Not a manifest example: `filter` on the `technologies` output (where `name` is
`wordpress`) triggers [nuclei-scan](nuclei-scan.md) with only the `wordpress`
templates on the sites that use it.

```
web-fingerprint ──technologies──▶ filter ──▶ nuclei-scan (tags: wordpress)
```

## Limits

- One page per execution: for a whole site put it behind
  [web-crawl](web-crawl.md).
- No JavaScript executed: the technologies that reveal themselves only at
  runtime in the browser are not seen.
- The versions come from what the site declares: a server that strips the
  versions from the headers (good practice) gives fewer CPEs with a version,
  and fewer CVEs. A proxy in front of the server may show its own technology
  instead of the application's.
- The CPEs are those of the table: technologies without a certain CPE (Joomla,
  Magento, Laravel, Angular...) do not go to cve-lookup, but they still have a
  `web-technology` and possibly an `eol-software`.
- The known favicon hashes in the table are few (Jenkins, GitLab, Spring
  Boot): the mmh3 on output serves mostly to search for it on Shodan.
- endoflife.date (API v1) is in beta: the embedded table covers the products
  the plugins look for; a product outside the table with the source down has
  no outcome.

## Security

- A few GETs: the page, at most `max_scripts` scripts and the same-host
  favicon. All of them, redirects included, go through `netguard`; redirects
  to another host are not followed.
- The URL's credentials, query and fragment are discarded. Of the cookies only
  the name is read.
- The EOL check contacts only endoflife.date (or nobody with `eol_offline`),
  and sends it only the product name, never the analyzed host.
- `insecure_tls` disables certificate verification: use it only for known
  services.

## Related plugins

- [web-crawl](web-crawl.md): to analyze every page of a site.
- [cve-lookup](cve-lookup.md), [kev-check](kev-check.md),
  [epss-score](epss-score.md), [exploit-intel](exploit-intel.md),
  [risk-score](risk-score.md): the CVE chain on the `services` output.
- [banner-grab](banner-grab.md) and [nmap-scan](nmap-scan.md): the same for
  non-HTTP services.
- [http-headers](http-headers.md): flags the versions revealed in the headers.
- [nuclei-scan](nuclei-scan.md): templates targeted at the technologies found.
- [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md), [jira-ticket](jira-ticket.md).
