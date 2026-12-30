# kev-check

Category `scan`, binary `kev-check` (`plugins/kevcheck`), subprocess runtime.
Needs no system commands and no keys: a base rootfs and HTTPS access to the
CISA site are enough.

Compares the CVE findings arriving from upstream against the **Known Exploited
Vulnerabilities** catalog from CISA
(`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).
A CVE in the catalog is actively exploited: the finding rises to `critical` and
receives in evidence the dates and the action required by CISA.

It is an **enrichment** plugin: it produces no findings of its own, it passes
downstream those it receives. The rules common to the enrichment plugins (`kev-check`,
`epss-score`, `dnsbl-check`, `asn-lookup`, `threat-intel`, `shodan-host`)
are in [Passing findings and ownership](#passaggio-dei-finding-e-proprietà);
the other pages refer back here.

## Which findings it concerns

- `kind: cve` with a key in the canonical form `CVE-AAAA-NNNN` (cve-lookup,
  shodan-host);
- `kind: package-vuln` whose key ends with a CVE ID
  (`Debian/openssl/CVE-2024-0727`, from osv-lookup). GHSA, OSV and similar
  IDs are not in the KEV and are not touched;
- `kind: scanner-vuln`, `vendor-advisory` and `ssvc`: the key if it is a CVE, then
  the CVEs in the `evidence.cves` list (at most 50). It is enough for one to be in the
  catalog; in evidence `kev` describes the one used in ransomware campaigns,
  if there is one, otherwise the first, and with more CVEs it adds `cveID` (the one
  described) and `cves` (all those in the KEV).

All the other findings pass unchanged. The rule is
[in the kind catalog](../plugin-dev/03-findings.md#le-cve-di-un-finding).

## Input

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | The list of findings to enrich (required). Also accepts the output of `collect` (a list of lists) |

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `severity` | `critical` \| `high` \| `medium` \| `low` \| `info` | `critical` | **Minimum** severity for CVEs in the KEV. Never lowers the one arriving in input |
| `cache_ttl_minutes` | integer | 360 | 1–1440. Validity of the in-memory copy of the catalog |
| `timeout_ms` | integer | 120000 | At most 120000 |

## Outputs

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | **All** the input findings; those in the KEV enriched. Absent if the catalog is not available |
| `matched` | `findings` | Only the findings in the KEV. Absent if there are none |
| `unchecked` | `findings` | The input findings unchanged, only when `findings` is missing |
| `result` | `any` | One row per finding in the KEV: `asset`, `cve`, `severity`, `date_added`, `due_date`, `ransomware`, `vendor`, `product`, `kind`, `key` |
| `summary` | `any` | `input`, `discarded`, `cves`, `matched`, `catalog_version`, `catalog_date`, `catalog_entries`, `source_ok`, `warnings` |

The UI shows the `result` table.

## Enrichment

A finding in the KEV comes out with:

- the same `asset`, `kind`, `key`, hence the same fingerprint, and the same
  `title`, `port`, `protocol`;
- `severity` = the higher of the one in input and `severity` from the config;
- `evidence.kev`: `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`
  (`Known`/`Unknown`), `requiredAction` (truncated to 500 characters),
  `vulnerabilityName`, `vendorProject`, `product`, `catalogVersion`. The other
  keys of `evidence` remain;
- `references`: the catalog page and up to three URLs from the CISA notes
  are added, without duplicates, at most 15 in all.

## Catalog and cache

The catalog (about 1.5 MB, a little over a thousand entries) is downloaded only if the
input has at least one CVE, and stays in memory for `cache_ttl_minutes`: the
subprocess serves several runs. Caps: 32 MiB of response and 100000
entries, beyond which the catalog is rejected. Entries without a valid `cveID` are
ignored.

If the update fails and there is an in-memory copy less than 7 days old,
the plugin uses that and reports it in `summary.warnings`. Otherwise the
check is not done: no `findings`, findings unchanged on `unchecked`.

`KEV_CHECK_URL` replaces the catalog URL. It exists for tests: it is not
in the node config.

## Passing findings and ownership

This section applies to all the enrichment plugins.

**Choice: all the input findings come out on `findings`**, enriched or
unchanged, with the same fingerprint. The plugin's own findings (for
`dnsbl-check`, `asn-lookup`, `threat-intel`, `shodan-host`) are added.

**When `findings` comes out.** Only if

1. the `findings` input port carried a value (or, for the plugins that
   accept it, the `assets` port arrived), and
2. the intel source responded for **all** the elements to be checked.

If the source does not respond, even for a single block, list or asset,
`findings` is missing, the host resolves nothing and the input findings come out
unchanged on `unchecked`.

**Why.** For the host a node that emits `findings` "has looked", and at the
end of the run it resolves the open findings it owns if that node has not
reported them. The owner is the node that produced the saved
version: at equal fingerprint the host keeps the higher severity, and at equal
severity the version of the node run earlier, that is the upstream one. The
evidence and references of the two versions merge anyway: `kev` stays
saved even on a CVE that was already `critical`.

- By passing everything, the set of findings from the enricher is
  equal to that of the upstream node. A finding is missing from the enricher's
  output only if it is missing from the upstream node's, that is if it has
  really disappeared. Whether the owner is one or the other, the outcome of the
  resolution is the same.
- The enricher becomes owner only of the findings whose severity it raises.
  It does not "take" the others.
- The upstream node emits `findings` only if it has looked. Without that value
  the port does not fire and the enricher does not run. The "I looked" signal
  thus passes along the chain: the enricher cannot claim to have
  looked in place of an upstream node that has not done so.
- The chains compose: `cve-lookup → kev-check → epss-score → notify`
  sees all the findings at every step.

The discarded alternative is to emit only the touched findings. It is equally
safe for resolution, but it breaks the chains: `epss-score` after
`kev-check` would see only the KEV CVEs. To get only the touched ones there is the
`matched` port, which the host does not collect: it is named differently from
`findings`.

**Limits, due to the host's behavior:**

- **At equal severity the upstream node's version wins.** If a CVE is
  already `critical` for the CVSS, the `kev` evidence is in the node's output and
  reaches the downstream nodes (notify), but not the saved finding. It is saved only
  when the severity rises.
- **Source down after a rise.** If a run raises a CVE to `critical` and in a
  later run the catalog is not available, the CVE returns to the severity of
  `cve-lookup`. It counts as "changed", not resolved, and comes back `critical` on the next
  run. To avoid it, connecting `unchecked` does not help: what helps is the source
  responding. The 7-day cache copy covers short outages.
- **Connect `findings` directly.** Between the node that produces the findings and
  the enricher you must not put nodes that emit a value even when the
  upstream node has not emitted `findings` (for example a `constant` or a
  `merge` with another branch). The enricher would run and would claim to have
  looked.

**Source down without losing the downstream data.** An input accepts a single
connection: the console does not allow a second one, and the engine would keep
only the last. To avoid stopping the chain when the KEV does not respond, you
connect `unchecked` to a separate branch, for example a second `epss-score` or
a `notify` that warns that the check was not done:

```
cve-lookup ─findings─▶ kev-check ─findings──▶ epss-score ─▶ notify
                                  └unchecked─▶ notify ("KEV non raggiungibile")
```

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Actively exploited CVEs among those found

```json
{}
```

The default config is enough: the CVEs in the catalog rise to `critical`. All
the findings pass downstream, the table shows only those in the KEV.

```
nmap-scan (detect_versions) ──result──▶ cve-lookup ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ markdown-report
```

- [cve-lookup](cve-lookup.md) produces the CVEs with the CVSS severity;
- `kev-check` raises to `critical` those actively exploited;
- [epss-score](epss-score.md) adds the exploitation probability;
- [markdown-report](markdown-report.md) receives the complete, enriched
  list.

The host saves one finding per fingerprint, with the most severe version: the CVE in the
KEV comes out `critical`, with the evidence from `cve-lookup` and `kev`.

### Urgent alert only on the KEV CVEs

```json
{"severity": "high"}
```

The `matched` port carries only the findings in the catalog: connected to the
`findings` port of `notify` it becomes a separate urgent channel, while `findings` continues with
the complete list. Here the KEV CVEs rise to at least `high`: for those who
prefer to keep `critical` for the CVSS alone.

```
cve-lookup ──findings──▶ kev-check ──findings──▶ markdown-report
                                    └─matched──▶ notify (findings port, urgent channel)
```

### Vulnerable packages actively exploited

```json
{"cache_ttl_minutes": 720, "timeout_ms": 60000}
```

After [osv-lookup](osv-lookup.md) the `package-vuln` findings whose key ends
with a CVE ID are checked
(`Debian:12/openssl/CVE-2024-0727`); GHSA, DSA and similar advisories pass
unchanged. With one run every hour, a 12-hour cache avoids re-downloading the
catalog on every run.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──findings──▶ markdown-report
```

## Limits

- The catalog does not say whether the CVE is exploitable on the specific
  configuration: it is worth as much as the upstream finding (for `cve-lookup`, the
  CPE match).
- `dueDate` is the deadline for US federal agencies (BOD 22-01), not an
  obligation for others.
- It recognizes only CVE IDs in the canonical form: vulnerabilities known only
  by other identifiers are not compared.

## Security

- Does not contact the assets and sends no data: it downloads only CISA's public
  catalog, without parameters.
- The request goes through `netguard`. The catalog URL is not configurable
  from the node.
- The catalog texts copied into evidence are truncated (required action to
  500 characters, name to 200).

## Related plugins

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [shodan-host](shodan-host.md): the sources of the CVE findings.
- [epss-score](epss-score.md): the other CVE enrichment, to put
  in the chain.
- [risk-score](risk-score.md): uses KEV and EPSS to rank the findings.
- [markdown-report](markdown-report.md), [notify](notify.md): reports and alerts.
