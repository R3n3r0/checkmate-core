# nuclei-scan

Category `webappscan`, binary `nuclei-scan` (`plugins/nucleiscan`),
subprocess runtime. It needs `nuclei` (v3) in the plugin rootfs
(`Requires: nuclei`) and the templates in `/usr/share/nuclei-templates`
inside the same rootfs: nothing is installed on the host and the plugin
downloads nothing. Without nuclei the plugin is not loaded; without
templates the run fails with a message that points back to this page.

### Preparing the rootfs

The templates are downloaded once, **outside** the plugin, on the machine
that prepares the rootfs; then the script copies them in together with the
binary:

```sh
# 1. nuclei in a system directory: the host looks for the Requires commands
#    in bin, sbin, usr/bin, usr/sbin, usr/local/bin, usr/local/sbin of the rootfs
#    (a nuclei in ~/go/bin would not be found).
sudo install -m 0755 nuclei /usr/local/bin/nuclei

# 2. The templates in the fixed directory read by the plugin.
sudo nuclei -update-templates -update-template-dir /usr/share/nuclei-templates

# 3. The rootfs: copy nuclei, its libraries and /usr/share/nuclei-templates.
sudo make rootfs NAME=nuclei-scan CMDS=nuclei
```

To update the templates, repeat steps 2 and 3 (or copy the updated directory
into `plugins/deps/nuclei-scan/usr/share/nuclei-templates`). The plugin
always passes `-disable-update-check`: during a scan nuclei contacts neither
GitHub nor ProjectDiscovery. The files must be readable by `PLUGIN_UID`.

## What it does

It runs nuclei with the templates from the fixed directory against **one**
target (an http/https URL or a host, optionally with the port) and
translates every match into findings: a `web-vuln` per template and matcher,
and a `cve` for every CVE the template declares in its classification, in the
same form as [cve-lookup](cve-lookup.md) and [shodan-host](shodan-host.md).
CVEs thus reach [kev-check](kev-check.md) and [epss-score](epss-score.md)
without any adaptation.

Before launching nuclei the plugin:

1. resolves the host and checks every address with `netguard` (cloud
   metadata and link-local always blocked, private networks and loopback with
   `NETGUARD_BLOCK_PRIVATE`);
2. opens a TCP connection, through `netguard`, to the URL's port (443 or 80
   from the scheme) or, for a host with no port, to 443 and then 80. If none
   answers, nuclei does not start and the `findings` output is not emitted.

The command line is built only from typed options and validated values, with
no free-form text:

```
nuclei -target=<target> -templates=<dir>[/<path>,...] -jsonl -silent -no-color
       -no-interactsh -disable-update-check -omit-raw
       -exclude-type=code,headless,javascript,file
       -exclude-tags=fuzz,fuzzing,dast,code,headless,dos,intrusive,default-login,brute-force,bruteforce,oast[,<exclude_tags>]
       -rate-limit=N -concurrency=N -timeout=N -retries=N
       [-tags=...] [-severity=...] [-template-id=...] [-exclude-id=...]
       [-disable-redirects] [-restrict-local-network-access]
```

- nuclei has no positional arguments: the target goes in `-target`, in the
  form `-target=<value>`, with the equals sign, so that it cannot be read as
  an option.
- The fixed exclusions cannot be removed: asking for one of those tags in
  `tags` is a configuration error.
- `-restrict-local-network-access` is added automatically when
  `NETGUARD_BLOCK_PRIVATE` is active.
- nuclei runs with a minimal environment (`PATH`, locale, `HOME` and `TMPDIR`
  in a temporary directory created for the run and then removed): it does not
  read a configuration left by others and does not inherit variables it does
  not need.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `target` | string | — | `http`/`https` URL or `host[:port]` (hostname, IPv4, IPv6). No CIDR, lists or commas. At most 2048 characters. Empty = from the upstream node |
| `target_path` | string | — | Field to read the target from when the input is an object |
| `severities` | list | all | `-severity`: `info`, `low`, `medium`, `high`, `critical`, `unknown` |
| `tags` | list | all | `-tags`: only templates with at least one of these tags. Lowercase, digits, `-`, `_`, at most 50 characters and 50 entries |
| `exclude_tags` | list | — | Tags excluded in addition to those always excluded. Same alphabet as `tags` |
| `template_ids` | list | — | `-template-id`: only these templates (e.g. `CVE-2021-41773`). Letters, digits, `.`, `-`, `_`, at most 200 entries |
| `exclude_template_ids` | list | — | `-exclude-id`: templates to remove |
| `templates` | list | the whole directory | Paths relative to the templates directory (`http/cves/2024`, `http/exposures/configs/git-config.yaml`). No leading `/`, `.` or `..`; at most 50 entries |
| `rate_limit` | integer | 50 | Requests per second, 1-500 |
| `concurrency` | integer | 10 | Templates in parallel, 1-50 |
| `request_timeout_s` | integer | 10 | Timeout of one request, 1-60 seconds |
| `retries` | integer | 1 | Retries of one request, 0-3 |
| `follow_redirects` | boolean | `false` | Lets the templates that ask for it follow redirects. When off it passes `-disable-redirects`. Ignored (always `-disable-redirects`) with the team's authorized scopes under `applica`: the result says so in `follow_redirects_note` |
| `cve_findings` | boolean | `true` | Emits the `cve` findings in addition to the `web-vuln` ones |
| `include_extracted` | boolean | `false` | Puts the values extracted by the templates into the evidence (at most 10, 200 characters each) |
| `timeout_ms` | integer | 300000 | Maximum run duration, 10000-540000 (under the node's 10 minutes) |
| `netguard_proxy` | boolean | `false` | Sends nuclei's HTTP requests, redirects included, through the netguard proxy the host starts for the run (`-proxy`). Does not apply to the `network`, `ssl` and `dns` templates. With `NETGUARD_BLOCK_PRIVATE` the proxy is not used (see Security) |

An unknown field makes the config invalid: a typo in `severities` must not
turn into a scan with all templates. An out-of-range value is an error, not
silently corrected.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `target` | `any` | Target (string or object, see `target_path`) |
| output `result` | `any` | `target` (the asset), `host`, `reachable`, `matches` (count), `by_severity`, `cves`, `duration_ms`, `templates_dir`, `skipped_lines`, `warning`, `netguard_proxy` (if nuclei used the proxy), `netguard_proxy_note` |
| output `matches` | `any` | One row per template and matcher, most severe first: `severity`, `template_id`, `name`, `matcher`, `matched_at` (the first), `cve`, `asset`, `key` |
| output `cves` | `any` | The CVE identifiers of the matched templates, sorted (also with `cve_findings: false`) |
| output `findings` | `findings` | `web-vuln` and `cve` findings. Absent if the check was not done in full |

The `findings` output is **not** emitted, and the findings from the previous
run stay open, when:

- the target does not answer the TCP probe (`result.reachable: false`);
- nuclei exits with an error after producing some rows (`result.warning`;
  the rows stay in `matches`);
- there are more than 10000 rows or more than 2000 findings
  (`result.warning`).

They instead become a node error: invalid config, target blocked by
`netguard` or unresolvable, `netguard_proxy` without the host's proxy
(`PLUGIN_NETGUARD_PROXY=0`), missing templates, nuclei that does not start,
the timeout, an output over 32 MiB or a row over 1 MiB.

The UI is a table with `severity`, `template_id`, `name`, `matcher`,
`matched_at`, `cve`.

## Findings

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `web-vuln` | `<template id>` or `<template id>/<matcher>` (e.g. `CVE-2021-41773/lfi`, `git-config`) | that of the template; `unknown` counts as `info` | The template matched |
| `cve` | the CVE ID (`CVE-2021-41773`) | that of the template | A CVE declared by a matched template |

**web-vuln.** Asset: for a URL, `scheme://host[:port]` plus the path, with no
trailing slash, query, fragment or credentials (`https://app.example.com`,
`https://app.example.com/base`); for a target without a scheme, the host in
lowercase or the IP. The matcher is `matcher-name` of the result, or
`extractor-name` if the template has no named matcher. Several results with
the same Key (the same template over http and https, or over several paths)
are a single finding, with the highest severity.

- `title`: the template name, with the matcher in parentheses;
- `detail`: the template's description and its remediation;
- `port`, `protocol`: the port of the first result, `tcp`;
- `evidence`: `template_id`, `template_name`, `matcher_name`, `type` (the
  template's protocol), `matched_at` (at most 10 URLs, with no credentials,
  query or fragment), `tags`, `cve`, `cwe`, `cvss`, `cvss_vector`,
  `template_severity` if it was `unknown`, `extracted` only with
  `include_extracted`;
- `references`: NVD for each CVE, then the template's http/https references
  (at most 10).

**cve.** The same form as cve-lookup and shodan-host: asset = the target's
**host** (without scheme or port), key = the ID in uppercase. On the same
host the three sources give the same finding, and at equal fingerprint the
host keeps the most severe version. `enrich.CVEDi` recognizes it, so
kev-check and epss-score enrich and re-emit it.

- `title`: `<host>: <CVE> confirmed by nuclei (CVSS 7.5)`;
- `evidence`: `cvss`, `cvss_vector`, `cwe` as in cve-lookup, and `nuclei`
  with `templates`, `matched_at`, `verified: true`;
- `references`: NVD.

With `cve_findings: true` (the default) a confirmed CVE counts twice in
[risk-score](risk-score.md): once as `web-vuln`, once as `cve`. If the score
must count it only once, turn off `cve_findings` or remove one kind with
[finding-filter](finding-filter.md) before risk-score; kev-check and
epss-score, however, see only the `cve` kind.

## Examples

The same examples as the manifest: in the console, the plugin detail view
lets you apply its config to the node.

### Known CVEs of a site, enriched with KEV and EPSS

```json
{"target": "https://app.example.com", "tags": ["cve"],
 "severities": ["medium", "high", "critical"], "timeout_ms": 300000}
```

Only the templates with the `cve` tag, from medium up. The `cve` findings go
to [kev-check](kev-check.md), which raises actively exploited CVEs to
critical, and to [epss-score](epss-score.md); `notify` delivers the result.

```
nuclei-scan ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ notify
```

### Exposures and misconfigurations, with a ticket

```json
{"target": "https://intranet.example.com", "tags": ["exposure", "misconfig"],
 "severities": ["low", "medium", "high", "critical"], "rate_limit": 20, "concurrency": 5}
```

Exposed files and panels and misconfigurations, at a measured pace for a
production site. [finding-filter](finding-filter.md) removes the accepted
exceptions and [jira-ticket](jira-ticket.md) opens a ticket for the rest.

```
nuclei-scan ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Only some template directories on an internal service

```json
{"target": "http://192.0.2.30:8080", "templates": ["http/cves/2024", "http/exposures/configs"],
 "severities": ["high", "critical"]}
```

The templates for the 2024 CVEs and the exposed configurations, on a service
reached by IP and port: far fewer requests than the whole directory. The
findings go to [risk-score](risk-score.md) and to
[remediation-advisor](remediation-advisor.md) for the remediation plan.

```
nuclei-scan ──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Redirects followed, but inside netguard

```json
{"target": "https://portal.example.com", "tags": ["exposure", "misconfig"],
 "follow_redirects": true, "netguard_proxy": true}
```

With `follow_redirects`, nuclei follows the templates' redirects even toward
other hosts. With `netguard_proxy`, every HTTP request goes through the
host's netguard proxy, which checks the resolved address on every
connection: a redirect toward `169.254.169.254` is rejected with a 403 and
the template does not match. The exposures found go to
[finding-filter](finding-filter.md) and to [notify](notify.md). With the
team's target check under `applica` the redirects are not followed anyway:
nuclei starts because the target is within the scopes, and a redirect would
take it where the policy has not looked.

```
nuclei-scan ──findings──▶ finding-filter ──findings──▶ notify
```

### All subdomains, high severities only

```json
{"severities": ["high", "critical"], "rate_limit": 30, "timeout_ms": 240000}
```

Without `target` the target comes from [subdomain-enum](subdomain-enum.md),
one subdomain per pass: it is a name with no scheme, so nuclei tries http and
https. `collect` gathers the findings and
[markdown-report](markdown-report.md) turns them into a single report. With
many subdomains the total time grows with the number of passes: keep
`timeout_ms` low.

```
subdomain-enum ──subdomain──▶ nuclei-scan ──findings──▶ collect ──▶ markdown-report
```

## Limits

- **One target per node.** No CIDR or lists: for several targets, iterate
  with `split`, `csv` or `subdomain-enum`.
- **The probe only says the target answers.** If nuclei then loses the
  connection halfway through, the templates that got no response do not match
  and their findings come out as resolved. nuclei does not distinguish, in
  its output, "no match" from "no response".
- **Templates without OAST.** With `-no-interactsh` and the `oast` tag
  excluded, the templates that detect a vulnerability only from an
  out-of-band interaction (many RCEs and blind SSRFs, Log4Shell) do not run.
- **Excluded protocols.** `javascript` is excluded because it includes the
  brute-force and login modules; with it, some network checks (SMB, LDAP,
  RDP) also disappear. `code`, `headless`, `file` and fuzzing (DAST) cannot
  be enabled.
- The flags used are those of nuclei v3. A version that does not know one of
  them exits with an error and the node fails with the first line of stderr.
- `rate_limit` is per run: with iteration, each pass has its own.
- The output is read up to 32 MiB and 10000 rows; a finding's `matched_at`
  entries are at most 10.
- Environment proxies (`HTTP_PROXY`, ...) do not reach nuclei; the only proxy
  is the netguard one, with `netguard_proxy`. The netguard proxy does not
  chain to a corporate proxy.

## Security

- No free-form argument reaches the command line: no `-o` or other flags that
  write files, no templates from arbitrary paths or URLs, no `-code`,
  `-headless`, `-dast`, `-file`, no environment variables in the templates.
  Tags, ids and paths come from an alphabet with no commas or spaces.
- Always excluded: OAST (interactsh would send the target's interactions to
  an external server), code execution on the scanner's machine, browser,
  fuzzing, DoS, intrusive templates, default credentials and brute force. The
  plugin attempts no logins.
- Credentials in the target URL are discarded before passing it to nuclei.
  Query and fragment do not appear in the asset, findings, `matches` or the
  errors (the first line of stderr reports the target reduced to the asset).
  The extracted values, which for exposure templates are the exposed secrets
  themselves, stay out of the findings unless `include_extracted` is enabled.
- `netguard` checks the target's addresses and the probe, but nuclei opens
  the connections itself: without `netguard_proxy`, a name that changes
  address between the check and the scan (DNS rebinding) or a redirect
  followed by a template (only with `follow_redirects`, which under `applica`
  is off) do not go through the check. With `netguard_proxy`, the HTTP
  requests go through the host's netguard proxy
  ([05-sandbox.md](../plugin-dev/05-sandbox.md#proxy-netguard-per-gli-strumenti-esterni)),
  which checks them one by one; the `network`, `ssl` and `dns` templates stay
  out. The proxy URL, with its single-run credential, reaches nuclei in a
  file in the temporary HOME, not in argv, and is removed from the error
  messages.
- With `NETGUARD_BLOCK_PRIVATE`, nuclei receives
  `-restrict-local-network-access`, which also applies to the connection to
  the proxy on loopback: in that case the proxy is not used
  (`result.netguard_proxy_note`) and the block stays the one from nuclei.
- The templates are those prepared by the operator in the rootfs: whoever can
  write there decides what nuclei sends to the targets.
- Only check targets you have the right to check: many templates send real
  payloads (path traversal, injection) to confirm the vulnerability.

## Related plugins

- [kev-check](kev-check.md), [epss-score](epss-score.md): enrich the `cve`
  findings.
- [cve-lookup](cve-lookup.md), [shodan-host](shodan-host.md): the same CVEs
  inferred from versions; on the same host they merge with nuclei's.
- [http-headers](http-headers.md), [http-exposure](http-exposure.md),
  [tls-check](tls-check.md): web checks with no system dependencies.
- [subdomain-enum](subdomain-enum.md): the targets to check.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md):
  prioritization, remediation, exceptions and tickets.
