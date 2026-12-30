# fp-likelihood

Category `transform`, binary `fp-likelihood` (`plugins/fplikelihood`),
subprocess runtime. It requires no system commands: it needs HTTPS access to
`security-tracker.debian.org` (Debian), `api.osv.dev` (Ubuntu) and
`security.access.redhat.com` (Red Hat), only for the distributions of the hosts
being assessed. A base rootfs is enough.

## What it does

It estimates how likely it is that a vulnerability found upstream is a
**backport false positive** and, when it is, **proposes** the triage. It
suppresses nothing.

The typical case: [cve-lookup](cve-lookup.md) reads "OpenSSH 9.2p1" from nmap
and reports the CVEs of 9.2p1 upstream. Debian 12, however, fixed
CVE-2024-6387 in the package `1:9.2p1-2+deb12u3`, without changing the upstream
version: the scanner, which looks at the version, cannot know this.
fp-likelihood asks the host's distribution:

| Distribution | Source | How |
|---|---|---|
| Debian | [security tracker](https://security-tracker.debian.org/tracker/data/json), JSON bundle of all the CVEs | One download for all the CVEs missing from the cache, read in streaming one package at a time (≤ 512 MiB). Only the stable releases (9-14), not `sid` |
| Ubuntu | Canonical OSV records (`UBUNTU-CVE-…`) on osv.dev | One record per CVE (≤ 4 MiB), including the Ubuntu Pro (ESM) fixes |
| Red Hat, Rocky, AlmaLinux | [VEX CSAF](https://security.access.redhat.com/data/csaf/v2/vex/) per CVE | One file per CVE (≤ 64 MiB: the kernel ones are large), state by RHEL major and by stream (main, EUS, AUS) |

For each finding the plugin reconstructs the **context** (the host's
distribution and release, source package, installed version), in order of
trust:

1. the finding's **evidence**: `package`, `version` and `ecosystem` of
   `package-vuln` ([osv-lookup](osv-lookup.md), [container-scan](container-scan.md));
2. the package **inventory** on the `packages` port
   ([ssh-host-inventory](ssh-host-inventory.md) with `osv_names: source`,
   [package-inventory](package-inventory.md)): ecosystem (`Debian:12`,
   `Ubuntu:22.04:LTS`) and source package version; for RHEL the release is
   derived from the dist tag (`.el9_4`);
3. the `assets` **config**, for hosts without an inventory;
4. the service **banner** on the same port (`services` port, from
   [nmap-scan](nmap-scan.md) or [banner-grab](banner-grab.md)): only where the
   package writes its own revision, like Debian's OpenSSH
   (`OpenSSH_9.2p1 Debian-2+deb12u3`) and Ubuntu's
   (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`). `Apache/2.4.57 (Debian)` has no
   revision and gives no clues.

The package, if the evidence does not state it, comes from the CPE
(`vendor:product`) or from the nmap product via an internal table of the most
common services (openssh, apache2/httpd, nginx, openssl, bind9, postfix, exim4,
dovecot, samba, vsftpd, proftpd, squid, haproxy, sudo, curl, glibc, kernel…),
extended with `products`.

Then it compares the installed version with the source's state, with the
**exact** comparison of the family (dpkg per Debian Policy, rpmvercmp with
tilde and caret):

| Verdict | When | False-positive likelihood |
|---|---|---|
| `not-affected` | the distribution says the release's package was never vulnerable (Debian `fixed_version: 0`, Red Hat `known_not_affected`) | 0.95; 0.85 if the package comes from the product name |
| `fixed` | installed version ≥ the version fixed by the distribution | 0.9 from the inventory or the evidence; 0.75 from the banner |
| `affected` | version before the fix, or vulnerable package with no fix | 0.05 |
| `unknown` | something is missing: distribution, release, package, version, source record, or the CVE is under analysis | — |

The scale is fixed and documented, not a statistic: it starts from the
strength of the verdict and drops by 0.05 for each step that is inferred rather
than observed (release from the dist tag, version epoch taken from the fixed
one, distribution reconstructed from RHEL like Rocky and AlmaLinux). With the
version from the banner the reduction is a single one. A finding with multiple
CVEs (a Nessus plugin from [scanner-import](scanner-import.md)) is a false
positive only if it is one for **all** of them: a single confirmed or
unassessable CVE is enough not to propose it.

For Red Hat the fixed version is chosen in the host's **stream**: a package
`8.7p1-30.el9_2.4` (EUS 9.2) is compared with the EUS 9.2 fix, not with the
main stream's. Without a matching stream the highest fixed version is used, the
cautious choice.

### Why only a proposal

Removing a finding from the downstream nodes' list, or marking it as a false
positive on its own, could hide a true positive from the notifications: a
banner can be changed, an updated package does not mean a restarted process.
And a plugin neither sees nor sets the triage
([03-findings.md](../plugin-dev/03-findings.md#il-triage)). For this reason:

- the plugin **has no** output with the filtered findings, nor rules for
  [finding-filter](finding-filter.md); the notification nodes must be connected
  to the scanner, as always;
- the proposals go out on the `proposals` port and as **info** findings of kind
  `fp-candidate`, with the fingerprint of the originating finding: a person
  verifies them and, if they agree, applies the `false_positive` triage from
  the "Findings" page (or in bulk with `POST /api/findings/triage`), with the
  proposed reason;
- the originating finding stays with the scanner, with its severity and its
  notifications.

### Cache

The reduced data of each CVE (package → release → state) stays cached in the
process and in the node's **persistent state** for `cache_ttl_minutes`: the
Debian bundle is re-downloaded only when a new CVE appears or the cache
expires. If a source does not respond, a cached copy less than 30 days old
serves as a fallback, with a warning in the `summary`. The state keeps the
entries of the last run's CVEs, within 200 KiB.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `sources` | list | all | `debian`, `ubuntu`, `redhat`. Red Hat also applies to Rocky and AlmaLinux |
| `kinds` | list | `cve`, `package-vuln`, `scanner-vuln` | Kinds to assess. The derived kinds (`risk`, `ssvc`, `fp-candidate`…) are rejected |
| `assets` | JSON list or text | — | `[{"asset": "10.0.1.*", "distro": "ubuntu:22.04"}]`: the distribution of hosts without an inventory. `distro` is `debian:<n>`, `ubuntu:<yy.mm>`, `rhel:<n>` (or `redhat:`), `rocky:<n>`, `almalinux:<n>`; without a release the family applies and the release is looked up in the banner. The most specific glob wins; at most 500 |
| `products` | object | — | `{"php:php": "php8.2"}`: product (CPE vendor:product or lowercase nmap product) → source package, for products the internal table does not know. At most 200 |
| `min_likelihood` | number | 0.8 | 0.5–0.99. Minimum likelihood to propose |
| `use_banners` | boolean | true | Use the package revision in the banners |
| `require_packages` | boolean | false | Without the `packages` port the node does not emit `findings` |
| `expected_inputs` | integer | 1 | 0–3. Below this number of arrived finding inputs the node does not emit `findings` |
| `max_cves` | integer | 500 | 1–5000. Distinct CVEs to ask the sources; beyond that, the check is not complete |
| `cache_ttl_minutes` | integer | 1440 | 1–10080 |
| `timeout_ms` | integer | 300000 | 1000–900000. The first download of the Debian bundle can take a minute |

Unknown fields and out-of-range values are an error.
`FP_LIKELIHOOD_DEBIAN_URL`, `FP_LIKELIHOOD_UBUNTU_URL` and
`FP_LIKELIHOOD_REDHAT_URL` replace the source URLs (tests, the operator's
internal mirror): they are not in the node config, where they would let whoever
edits a workflow redirect the requests.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| `findings` (input) | `findings` | Required: the findings with CVEs. Accepts lists of lists (`collect`) and the `merge` object |
| `findings_b`, `findings_c` (input) | `findings` | Other branches (see `expected_inputs`) |
| `packages` (input) | `inventory` | Optional: the `packages` output of ssh-host-inventory or package-inventory, also as a list of inventories (collect). Rows with no host are discarded |
| `services` (input) | `any` | Optional: `services` or `result` from nmap-scan, the rows from banner-grab |
| `proposals` | `any` | One proposal per finding above `min_likelihood`: `fingerprint`, `asset`, `kind`, `key`, `severity`, `proposed_state` (`false_positive`), `reason` (≤ 900 characters, ready for triage), `likelihood`, `confidence`, `verdict`, `source`, `distro`, `references` |
| `assessments` | `any` | One row per assessed finding, highest likelihood first: verdict, likelihood, confidence (`alta`, `media`, `bassa`), reason, distribution and its origin, package, installed version and its origin, fixed version, each CVE's verdict (`per_cve`), `proposed` |
| `findings` | `findings` | The `fp-candidate` findings, one per proposal. Absent if a source did not respond without a cached copy, beyond `max_cves`, with fewer inputs than `expected_inputs`, or without an inventory when `require_packages` is set |
| `summary` | `any` | `findings_in`, `evaluated`, `without_cve`, `other_kinds`, `verdicts`, `proposals`, `cves`, `cves_over_limit`, `sources` (per source: CVEs, from the network, from the cache, stale copies, errors), `requests`, `inventory_hosts`, `service_hosts`, `warnings` |

The UI shows the `assessments` table.

## Finding

A derived finding per proposal:

| Field | Value |
|---|---|
| `kind` | `fp-candidate` |
| `asset` | that of the originating finding |
| `key` | `<kind>/<key>` of the originating finding, e.g. `cve/CVE-2024-6387`; `<kind>/<fingerprint>` if longer than 400 characters |
| `severity` | always `info` |
| `title` | `Probabile falso positivo (corretto dalla distribuzione): cve CVE-2024-6387` |
| `detail` | the reason, with source and versions, and the fingerprint of the originating finding |
| `port`, `protocol` | those of the originating finding |
| `evidence` | `origin_fingerprint`, `members`, `origin_kind`, `origin_key`, `origin_severity`, `verdict`, `likelihood`, `confidence`, `cves`, `distro`, `distro_source`, `package`, `installed`, `version_source`, `source`, `proposed_triage`, `proposed_reason`, `per_cve` |
| `references` | the CVE's page at the distribution |

It is the first of the [four models](../plugin-dev/03-findings.md#i-quattro-modelli):
a derived kind, the originating findings stay with the scanner. The title does
not contain the likelihood. The finding resolves when the proposal no longer
holds (the originating finding disappears, the source changes its mind) in a
complete run.

The plugin does not see the triage: an originating finding already marked as a
false positive still has its `fp-candidate`. Whoever applies the triage can
also mark the `fp-candidate` as acknowledged, or filter it downstream.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### OpenSSH backports seen from the banner

```json
{"min_likelihood": 0.7, "assets": [{"asset": "10.0.1.*", "distro": "ubuntu:22.04"}]}
```

```
nmap-scan ─result──▶ cve-lookup ─findings─▶ fp-likelihood ─assessments─▶ markdown-report
    └──services─────────────────────────────▶ fp-likelihood.services
```

cve-lookup reports the CVEs of the upstream version; fp-likelihood reads the
revision from nmap's banner (`9.2p1 Debian 2+deb12u3` gives Debian 12 on its
own, for Ubuntu the release comes from `assets`) and asks the distribution.
Proposals from the banner have a likelihood of 0.75: with `min_likelihood` 0.7
they become `fp-candidate` to verify.

### SSH inventory for nmap's CVEs

```json
{"require_packages": true, "sources": ["debian", "redhat"]}
```

```
nmap-scan ─result─▶ cve-lookup ─findings─▶ fp-likelihood ─findings─▶ finding-events
ssh-host-inventory ─packages──────────────▶ fp-likelihood.packages
```

The CVEs that cve-lookup finds on the services seen by nmap are compared with
the version actually installed, read from ssh-host-inventory (with
`osv_names: source`, the default): the proposals have a high likelihood.
`require_packages` prevents the `fp-candidate` findings from resolving and
reappearing on the next run in a run where the inventory does not arrive.
finding-events downstream flags only the new proposals. The same inventory
connected to [osv-lookup](osv-lookup.md) already gives findings with the
distribution's data: there fp-likelihood is of little use.

### Imported scanners and RHEL hosts

```json
{"assets": [{"asset": "*.prod.example.com", "distro": "rhel:9"}], "products": {"php:php": "php"}, "kinds": ["scanner-vuln", "cve"]}
```

```
scanner-import ─findings─▶ fp-likelihood ─proposals─▶ jira-ticket
```

The Nessus plugins have the CVEs in `evidence.cves`: the finding is proposed
only if all the CVEs turn out to be fixed or not affected for RHEL 9. Without
an inventory the installed version is missing, and only the `not-affected`
ones can go out. The PHP product, which the internal table does not know, is
connected with `products`. The proposals become a verification ticket for
whoever manages the servers.

## Limits

- **Only Debian, Ubuntu and the RHEL family.** SUSE, Alpine and Windows give
  `unknown`; application packages (npm, PyPI) have no backports and are not
  assessed.
- **Ubuntu does not say "not affected".** The OSV record lists only the
  affected releases: a missing release says nothing, and the verdict is
  `unknown`.
- **The banner is almost never enough.** Only Debian's and Ubuntu's OpenSSH
  writes the package revision; without an inventory the other services need the
  version in the evidence. A banner can be modified, and the running process
  can predate the update: this is why the likelihood stays below the default
  threshold.
- **The package name from the product is a table.** PHP, PostgreSQL, MySQL and
  Tomcat have the version in the source package name and must be indicated with
  `products`.
- **Rocky and AlmaLinux** use Red Hat's data: they usually match, but a rebuild
  can arrive days later.
- The first run downloads the entire Debian bundle (tens of MiB); the later
  ones use the cache until a new CVE appears.

## Security

- It does not contact the assets. Only the CVE identifier reaches the sources
  (in the path, or none for the Debian bundle): never hosts, packages or
  versions from the inventory.
- All requests go through `netguard`; redirects to another host are rejected.
  The source URLs are not configurable from the node.
- Caps on every download (bundle, record, VEX), on the packages per CVE, on the
  versions per state and on the node state; the source fields are truncated.
- No secrets: the sources are public and keyless.
- No suppression: the plugin has no output that filters the findings, produces
  no rules for finding-filter and does not change the triage.

## Related plugins

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [scanner-import](scanner-import.md), [container-scan](container-scan.md):
  the CVE sources.
- [ssh-host-inventory](ssh-host-inventory.md),
  [package-inventory](package-inventory.md): the package inventory.
- [nmap-scan](nmap-scan.md), [banner-grab](banner-grab.md): the banners.
- [csaf-advisory](csaf-advisory.md): the vendor advisories, with the VEX rules
  for finding-filter when the product identity is certain.
- [finding-events](finding-events.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): getting the proposals to whoever
  verifies them.
- [remediation-advisor](remediation-advisor.md): the steps to verify an
  `fp-candidate`.
