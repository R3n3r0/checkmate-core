# finding-correlate

Category `transform`, binary `finding-correlate` (`plugins/correlate`),
subprocess runtime. It makes no network connections: it works on the findings
arriving from upstream nodes. A base rootfs is enough.

## What it does

It groups findings into **issues** according to correlation rules and, for each
issue, emits a `correlation` finding. A rule picks a **scope**, which divides
the findings into groups, and **conditions** that the group must satisfy:

| Scope | Group | Finding asset | Key |
|---|---|---|---|
| `asset` | same host (`https://web.example.com` and `web.example.com` are the same) | the host | `<rule>/<host>` |
| `port` | same host and same port (`port`, or the one in the URL) | the host, with `port` set | `<rule>/<host>/<port>` |
| `cve` | same CVE (looked up in the Key: `CVE-2024-6387`, `Debian/openssl/CVE-2024-0727`), on any asset | the CVE | `<rule>/<CVE>` |

For `cve` the finding's asset is the CVE itself: the issue concerns many
assets, which are listed in `evidence.assets`.

## Included rules

| Rule | Scope | When | Severity |
|---|---|---|---|
| `service-stack` | port | On the same port an `open-port` or `service-banner` plus at least one other kind, with at least one finding of severity ≥ low | the highest among members |
| `kev-exposed` | port | `open-port` + a `cve`/`package-vuln` with `evidence.kev` truthy | critical |
| `admin-exposed-vulnerable` | port | `open-port` on an administration port (22, 23, 139, 445, 2375, 2376, 3389, 5900, 5985, 5986, 6443, 9090, 10250) + a `cve` ≥ high | critical |
| `db-exposed-unauth` | port | `open-port` on a database port (1433, 1521, 2375, 2379, 3306, 5432, 5984, 6379, 8086, 9042, 9200, 9300, 10250, 11211, 27017) + `db-exposure` ≥ high | critical |
| `tls-expired-no-hsts` | asset | `tls-certificate` `expiry`/`expiry:*` ≥ medium + `http-header` `strict-transport-security` ≥ low | at least high |
| `legacy-tls-no-hsts` | asset | `tls-protocol` `tls1.0`/`tls1.1`/`ssl*` ≥ low + HSTS missing | the highest among members, raised by one level |
| `mail-spoofing` | asset | `dns-mail` `spf`/`spf-all` ≥ low + `dns-mail` `dmarc` ≥ low | at least high |
| `secrets-and-db` | asset | `http-exposure` of secrets (`/.env*`, `/.git/*`, `*.sql*`, `/backup*`, `/dump*`) ≥ medium + a `db-exposure` or `open-port` on a database port | critical |
| `cleartext-auth` | asset | At least two kinds among open Telnet (`open-port` `tcp/23`), `ftp` `cleartext-only`/`anonymous-login`, `smtp` `auth-cleartext`/`starttls-missing`, `snmp` `community/*` | the highest, raised by one level |
| `cve-spread` | cve | The same CVE on at least 3 assets (`cve_spread_min_assets`) | the highest among members |
| `secret-in-production` | secret | The same secret (same `evidence.hash` fingerprint from `secretmask`) in a `js-secret` from [js-secrets](js-secrets.md) and in a `code-secret` from [repo-scan](repo-scan.md) or [iac-scan](iac-scan.md) (only with the real secret's fingerprint, not that of the redacted line) | critical |

The rules live in `plugins/correlate/rules.json`, in the same format as the
user's own rules.

## The rule DSL

A rule is a JSON object. No field is evaluated as code: the conditions are
comparisons between values.

```json
{
  "name": "epss-alto-esposto",
  "title": "CVE con EPSS alto su un servizio esposto",
  "detail": "Testo libero, finisce nel dettaglio del finding.",
  "scope": "port",
  "all": [
    {"kind": "open-port"},
    {"kind": "cve", "min_severity": "medium", "evidence": {"epss": {"gte": 0.5}}}
  ],
  "none": [{"kind": "http-header"}],
  "severity": "critical",
  "references": ["https://www.first.org/epss/"]
}
```

| Field | Meaning |
|---|---|
| `name` | Lowercase, digits and hyphens, at most 63 characters. It goes into the Key: changing it creates new findings. A name matching an included rule replaces it |
| `title`, `detail` | Title (required, ≤ 200) and explanation |
| `scope` | `asset`, `port`, `cve` or `secret` (same `secretmask` fingerprint as a `js-secret` or `code-secret`; the issue's asset is `secret/<fingerprint>`) |
| `all` | Each condition must be satisfied by at least one finding in the group |
| `any` | At least one condition must be satisfied by at least one finding |
| `none` | No finding in the group may satisfy these conditions |
| `min_kinds` | Minimum number of distinct kinds among the members |
| `min_assets` | Minimum number of distinct hosts among the members (useful with `cve`) |
| `min_members` | Minimum members (default 1) |
| `severity` | Minimum severity of the issue: it raises it, never lowers it |
| `raise` | Number of levels to raise the severity (0–4), after `severity` |
| `references` | http(s) URLs, at most 10 |

The **members** are the findings in the group that satisfy at least one
condition in `all` or `any`. At least one condition in `all` or `any` is
required.

A **condition** holds for a finding if all the present fields hold:

| Field | Comparison |
|---|---|
| `kind`, `key`, `asset` | A glob or a list of globs (`*`, `?`), case-insensitive. `asset` is also compared against the host of the URL |
| `severity` | A severity or a list, equality |
| `min_severity`, `max_severity` | Severity within the two bounds |
| `port` | List of ports (the finding's port, or the one in the URL) |
| `evidence` | Object mapping path → comparison, at most 10 paths. The path is dotted (`cvss`, `kev.dateAdded`) |

Comparisons on `evidence`: a plain value is an equality (`true`/`false` for
truthiness: a non-empty KEV object is `true`; numbers by value; text
case-insensitive). Otherwise an object with one or more operators, all
required:

| Operator | Value | Holds if |
|---|---|---|
| `exists` | `true`/`false` | The field is present (not null) / absent |
| `truthy` | `true`/`false` | The field is truthy (`true`, `"yes"`, number ≠ 0, non-empty object) / not |
| `eq`, `ne` | anything | Equal / different (or absent) |
| `gt`, `gte`, `lt`, `lte` | number | Numeric comparison; a non-numeric field does not hold |
| `glob` | text | The field, as text, matches the glob |
| `in` | list | Equal to one of the values (at most 30) |

Limits: 50 user rules, 20 conditions per list, 30 patterns per field of at
most 200 characters, 100 ports per condition. Unknown operators or fields,
invalid severities and ports outside 1–65535 are rejected with an error that
names the rule.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `rules` | list | — | User rules (see above) |
| `disable` | list of strings | — | Included rules not to apply |
| `cve_spread_min_assets` | integer | 3 | Minimum assets for `cve-spread` (2–10000) |
| `expected_inputs` | integer | 1 | Inputs that must arrive for the node to emit `findings` (0–3) |

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `findings` | `findings` | Findings to correlate (required) |
| input `findings_b`, `findings_c` | `findings` | Other branches |
| output `issues` | `issues` | One entry per issue: `rule`, `scope`, `asset`, `port`, `key`, `fingerprint`, `title`, `severity`, `base_severity`, `members` (up to 200, with `fingerprint`, `asset`, `kind`, `key`, `severity`, `title`), `member_count` |
| output `findings` | `findings` | One `correlation` finding per issue |

Incoming `correlation` findings are ignored. The output is sorted by
descending severity, then by the order of the rules and groups. The UI is a
table with `severity`, `rule`, `asset`, `members`, `title`.

## Finding

Kind `correlation`, Key `<rule>/<group>` as in the scope table.

| Field | Content |
|---|---|
| `severity` | The highest among members, then the rule's `severity` and `raise` |
| `title` | `<rule title>: <host>[ port <n>]` or `: <CVE>` |
| `detail` | The rule's explanation and the first 10 members |
| `evidence` | `rule`, `scope`, `members` (sorted fingerprints, up to 200; `members_truncated` beyond), `member_count`, `kinds`, `assets` (up to 50), `asset_count`, `base_severity`, `raised` |
| `references` | Those of the rule |

**Ownership.** The node emits only its own `correlation` findings; the members
are not re-emitted and stay owned by the node that produced them, with their
history. An issue resolves when the rule no longer holds (a member was fixed),
and becomes "changed" when the severity changes.

**When the `findings` output is absent.** With fewer inputs than
`expected_inputs`, or more than 10000 incoming findings, the node emits
`issues` but not `findings`, and says so in `warning`. A chain like
`db-exposed-unauth` combines two plugins: if `db-exposure` did not look in this
run, the issue must not resolve. With the two scanners on `findings` and
`findings_b`, `expected_inputs: 2`.

## Workflow examples

Open port + unauthenticated database chain:

```
nmap-scan ──findings──▶ finding-correlate.findings     (expected_inputs: 2)
db-exposure ──findings──▶ finding-correlate.findings_b
finding-correlate ──findings──▶ notify (min_severity: high)
```

Campaign: the same CVE across many hosts from a CSV:

```
csv ──▶ nmap-scan ──result──▶ cve-lookup ──findings──▶ collect ──out──▶ finding-correlate ──issues──▶ template ──▶ notify
```

Correlation, then scoring and planning:
`finding-correlate ──findings──▶ risk-score` (critical issues raise the
asset's score, because they are findings like any other).

## Limits

- The rules see only the findings of this run: a chain between a finding from
  today and one from last week does not form.
- The `port` scope requires a port: findings without `port` and with an asset
  that is not a URL do not enter any port group.
- `cve-spread` counts distinct hosts, not services: the same CVE on two ports
  of the same host counts as one asset.

## See also

[risk-score](risk-score.md) for scoring after correlation,
[finding-filter](finding-filter.md) for exceptions,
[collect](collect.md) to correlate the findings of a cycle,
[jira-ticket](jira-ticket.md) for one ticket per issue.
