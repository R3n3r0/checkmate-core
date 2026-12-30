# osv-lookup

Category `scan`, binary `osv-lookup` (`plugins/osvlookup`), subprocess runtime.
It needs no system commands or keys: a base rootfs and HTTPS access to
`api.osv.dev` are enough.

## What it does

It looks up on [OSV](https://osv.dev) the known vulnerabilities of the
packages in an inventory, typically the one from
[package-inventory](package-inventory.md), or of a list of dependencies. It
works in two steps:

1. a `POST /v1/querybatch` (at most 1000 packages per request) finds the
   vulnerability identifiers of each package;
2. a `GET /v1/vulns/{id}` per vulnerability reads severity, fixed versions
   and references. Up to `max_details`, with 4 requests in parallel.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `asset` | string | — | Host of the inventory. Empty = `asset`/`host` of the data, otherwise the hostname of the machine the plugin runs on |
| `ecosystem` | string | — | OSV ecosystem for the rows that do not state it: `Debian:12`, `Alpine:v3.20`, `Ubuntu:22.04:LTS`, `PyPI`, `npm`, `Go`, `Maven`... Wins over the one inferred from the manager |
| `max_packages` | integer | 2000 | 1–10000. Packages queried; the rest end up in the warnings |
| `max_details` | integer | 100 | 1–500. Vulnerabilities whose details to read; the others stay `medium` |
| `timeout_ms` | integer | 120000 | 1–120000. Limits the whole run |

Out-of-range values are rejected, not reduced.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `packages` | `any` | Required. The `packages` output of `package-inventory`, or a list of `{name, version, ecosystem}` |
| output `vulns` | `any` | One row per vulnerability and package: `asset`, `ecosystem`, `name`, `version`, `id`, `severity`, `fixed`, `summary`, `score` |
| output `summary` | `any` | `queried`, `skipped`, `warnings`, `vulns`, `details` |
| output `findings` | `findings` | One vulnerability per package |

The output of `package-inventory` has the form
`{"manager": "dpkg", "packages": [{"name": "openssl", "version": "3.0.11-1~deb12u1"}]}`:
the ecosystem is derived from the manager (`dpkg` → `Debian`, `apk` →
`Alpine`), unless `ecosystem` states it. In the list, each row may have an
optional `asset` or `host`.

Rows without a name, version or ecosystem are skipped and reported in
`summary.skipped`. Duplicates are queried only once.

The UI is a table with the columns `ecosystem`, `name`, `version`, `id`,
`severity`, `fixed`, `summary`.

## Findings

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `package-vuln` | `<ecosystem>/<name>/<id>`, e.g. `Debian:12/openssl/DSA-5000-1` | from the advisory or the CVSS, see below | The installed version of the package is affected by the vulnerability |
| `package-vuln` | as above | `medium` | Severity unknown, or details not read (beyond `max_details`) |

The severity is taken, in this order:

1. `database_specific.severity` of the advisory (GHSA: `LOW`, `MODERATE`,
   `HIGH`, `CRITICAL`);
2. `severity` in `ecosystem_specific` or `database_specific` of the affected
   package (Ubuntu and similar; `negligible` and `unimportant` become
   `info`);
3. the CVSS v3 score computed from the `CVSS_V3` vector, with the standard
   bands (OSV reports the vector, not the number);
4. otherwise `medium`.

- `title`: `<name> <version>: <id> — <summary>`
- `detail`: summary and details truncated, plus "Fixed in: ..." with the
  `fixed` versions of the package's ranges
- `references`: the osv.dev page and up to 5 references
- `evidence`: `ecosystem`, `package`, `version`, `severity_source`, `cvss`,
  `cvss_v3`/`cvss_v4` (vectors), `aliases`, `fixed`, `modified`.
  `details: false` if the details were not read

When the ID ends with a CVE (`Debian:12/openssl/CVE-2024-0727`),
[kev-check](kev-check.md) and [epss-score](epss-score.md) enrich it.

## Examples

The same examples as the manifest: in the console, the plugin detail view
lets you apply its config to the node.

### Vulnerable packages of a Debian 12 server

```json
{"asset": "web01.example.com", "ecosystem": "Debian:12"}
```

With the release stated the comparison is precise (with only the `Debian`
inferred from `dpkg`, OSV compares against all releases). `asset` gives the
host a name in the findings: without it, the hostname of the machine the
plugin runs on would be used. The table has one row per vulnerability and
package, with the version that fixes it.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ markdown-report
```

### Alpine server with many packages

```json
{"asset": "192.0.2.30", "ecosystem": "Alpine:v3.20", "max_packages": 5000, "max_details": 300}
```

For a large image: with higher caps more vulnerabilities get their real
severity instead of `medium`. The warnings in `summary.warnings` say whether
a cap was reached. Each detail is a request: 300 details take more time, the
timeout stays at 2 minutes.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ finding-filter ──kept──▶ notify
```

### Dependencies of a project from a CSV

```json
{"asset": "app.example.com", "max_details": 200}
```

A [csv](../PLUGINS.md) node in `table` mode with the columns `name`,
`version` and `ecosystem` sends the whole list in one go: you check an
application's dependencies without installing it.

```
csv (mode: table) ──out──▶ osv-lookup ──findings──▶ markdown-report
```

Text of the example CSV:

```
name,version,ecosystem
requests,2.25.0,PyPI
lodash,4.17.15,npm
```

## Limits

- **Distribution ecosystem**: for Debian and Alpine, OSV distinguishes the
  releases (`Debian:12`, `Alpine:v3.20`). With only the `Debian` inferred
  from `dpkg` the match can be imprecise: it is best to state `ecosystem`
  with the release.
- **Package names**: `dpkg-query` reports the binary packages (`libssl3`),
  while the Debian advisories are per source package (`openssl`). Binary
  packages with a name different from the source are not found. It is the
  main limit with `package-inventory`.
- Only one page per package is read: if OSV returns a `next_page_token`, a
  warning flags it.
- Responses of at most 16 MiB (querybatch) and 2 MiB (detail).
- CVSS v4 is not computed: the vector stays in the evidence.
- If the querybatch fails the node fails; a detail not read becomes only a
  warning.

## Security

- It does not contact the assets. OSV receives the name, version and
  ecosystem of the packages, never the asset: the inventory still says what
  is installed, so consider it before using it on confidential systems.
- No key. The requests go through `netguard`.
- `OSV_LOOKUP_API_URL` replaces the API URL and exists for the tests: it is
  not in the node config, where it would allow sending the inventory
  elsewhere.

## Related plugins

- [package-inventory](package-inventory.md): the inventory of installed
  packages.
- [sbom-import](sbom-import.md): the inventory from a CycloneDX or SPDX SBOM,
  in the same form.
- [container-scan](container-scan.md): the vulnerabilities of a container
  image analyzed with trivy, with the same `package-vuln` kind.
- [kev-check](kev-check.md), [epss-score](epss-score.md): enrich the
  vulnerabilities with a CVE ID.
- [cve-lookup](cve-lookup.md): the CVEs of network services, from product and
  version.
- [finding-filter](finding-filter.md), [markdown-report](markdown-report.md):
  to filter the findings and turn them into a report.
