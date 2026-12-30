# endpoint-coverage

Category `diff`, binary `endpoint-coverage` (`plugins/endpointcoverage`),
subprocess runtime. Requires no system commands: a base rootfs is enough.

## What it does

It compares the devices that EDR and MDM know about with the hosts that the
scanners saw on the network ([smb-audit](smb-audit.md),
[port-scan](port-scan.md), a [csv](csv.md)) and with the Active Directory
computers ([ad-ldap-audit](ad-ldap-audit.md)). It tells which hosts have no
agent, which have it stopped or compromised, where the antivirus is turned
off and which devices are non-compliant.

Sources of this first phase, with a **single Entra ID app** and **read-only**
application permissions:

| Source (`providers`) | API | Permission | What it reads |
|---|---|---|---|
| `defender` | Defender for Endpoint, `GET /api/machines` | `Machine.Read.All` (WindowsDefenderATP) | `computerDnsName`, `lastSeen`, `healthStatus`, `onboardingStatus`, `defenderAvStatus`, `lastIpAddress`, `agentVersion` |
| `intune` | Microsoft Graph, `GET /v1.0/deviceManagement/managedDevices` | `DeviceManagementManagedDevices.Read.All` | `deviceName`, `complianceState`, `lastSyncDateTime`, `operatingSystem` |

The token comes from Entra ID with the client credentials flow. Pages are
followed with `@odata.nextLink`, which must stay on the same host as the first
request. Defender allows roughly 100 calls per minute per tenant: the plugin
makes at most 90 and respects `429` and `Retry-After`. Licenses, apps and
administrator consent are the customer's. CrowdStrike, SentinelOne and Jamf
are planned for later phases.

### How a host is matched to a device

Each incoming host carries all the known names and IPs (from the smb-audit
rows `host`, `hostname`, `netbios_name`; from the AD computers `host`,
`dns_hostname`, `name`). Hosts with an FQDN or an IP in common, for example
the same machine seen by smb-audit and by AD, become one. Then, for each
source:

1. **Exact FQDN** (lowercased, without trailing dot).
2. **Short name**, only if one of the two sides has no domain: `web.dmz` and
   `web.lab` stay different machines.
3. **IP**, the last one the device reported.

Multiple devices with the same name are the same machine reinstalled: the
most recent one wins. An **ambiguous match** (equal short names with
different names, the same short name in another domain, an IP reported by
different devices, a host known only by IP that no device reports) goes to
the `uncertain` output, **never** among the uncovered.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `providers` | list | — | **Required.** `defender`, `intune` |
| `tenant_id` | string | — | **Required.** Tenant GUID or domain |
| `client_id` | string | — | **Required.** App GUID |
| `client_secret_env` | string | — | **Required.** Name of the environment variable with the app's secret, to be listed in `PLUGIN_ENV_ALLOW` |
| `defender_region` | string | `global` | Defender API endpoint: `global`, `eu`, `us`, `uk` |
| `host_path` | string | — | Host field in the `discovered` objects, if it is not `host` |
| `exclude` | list | — | Globs of hosts, names or IPs not to evaluate (`printer-*`, `10.0.9.*`), at most 200 |
| `edr_stale_days` | integer | 7 | Agent stale after this many days without contact, 1–365 |
| `mdm_stale_days` | integer | 30 | MDM device stale after this many days without sync, 1–365 |
| `require_mdm` | boolean | false | Emits `mdm/missing` for the hosts Intune does not know; requires `intune` |
| `ip_only_uncovered` | boolean | false | A host known only by IP and without a device with that address is uncovered instead of uncertain |
| `include_stale_computers` | boolean | false | Also evaluate AD computers that are stale or disabled |
| `expected_inputs` | integer | 0 | Below this number of inputs received (0–2) the node emits no findings |
| `max_discovered` | integer | 50000 | Hosts at most, up to 200000 |
| `max_devices` | integer | 200000 | Devices at most per source, up to 1000000 |
| `timeout_ms` | integer | 60000 | Per request, maximum 300000 |

The API URLs are not configurable from the workflow: whoever edits it could
divert the token to a server of their own. Out-of-range values and unknown
fields are rejected.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `discovered` | `any` | **Required.** Discovered hosts: strings, objects (`hosts` of smb-audit, `result` of port-scan, csv rows), lists of lists from [collect](collect.md) |
| input `computers` | `any` | Optional: the `computers` of ad-ldap-audit. Stale or disabled ones are not evaluated |
| output `result` | `any` | `hosts`, `uncovered`, `covered`, `uncertain`, `counts` (by state and source), `providers` (devices, pages, devices not matched to any host, error), `complete`, `warnings` |
| output `uncovered` | `any` | Hosts without effective protection: `host`, `names`, `ips`, `sources`, `edr_status` (`missing`, `stale`, `impaired`), `mdm_status`, the matched device in `edr`/`mdm`. It is the list to send to [split](split.md) and to a scanner |
| output `covered` | `any` | Hosts with an active agent, with the matched device and the match basis (`fqdn`, `name`, `ip`) |
| output `uncertain` | `any` | Hosts with an ambiguous match and the reason in `reason` |
| output `findings` | `findings` | `endpoint-coverage` findings |

## Findings

Asset: the host as it arrives as input (the IP for the smb-audit rows, the
DNS name for the AD computers), so the findings end up under the same asset
as the scanners.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `endpoint-coverage` | `edr/missing` | `medium` | No Defender device for the host, or only one seen by device discovery and not onboarded |
| `endpoint-coverage` | `edr/stale` | `medium` | The matched device has not reported in over `edr_stale_days`, or Defender marks it `Inactive` |
| `endpoint-coverage` | `edr/impaired` | `medium` | `healthStatus` `NoSensorData` or `ImpairedCommunication` |
| `endpoint-coverage` | `edr/av-disabled` | `high` | `defenderAvStatus` `Disabled` |
| `endpoint-coverage` | `edr/outdated` | `low` | `defenderAvStatus` `NotUpdated` |
| `endpoint-coverage` | `mdm/noncompliant` | `medium` | `complianceState` `noncompliant`, `conflict` or `error` |
| `endpoint-coverage` | `mdm/stale` | `low` | No sync with Intune in over `mdm_stale_days` |
| `endpoint-coverage` | `mdm/missing` | `low` | Only with `require_mdm`: no Intune device for the host |

Dates, device IDs and the match basis are in evidence. Uncertain hosts
produce no findings.

The `findings` output, and with it `uncovered`, `covered` and `uncertain`,
is **not** emitted if a source was not read in full (token rejected,
permission missing, page in error, `@odata.nextLink` to another host, devices
over `max_devices`), if the hosts exceed `max_discovered`, or if the inputs
received are fewer than `expected_inputs`. A half-read list would make the
hosts of the missing pages look uncovered. The reason is in `result.warnings`.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### SMB hosts and AD computers without Defender

```json
{"providers": ["defender"], "tenant_id": "contoso.onmicrosoft.com",
 "client_id": "00000000-0000-0000-0000-000000000000", "client_secret_env": "ENTRA_COVERAGE_SECRET",
 "defender_region": "eu", "expected_inputs": 2}
```

smb-audit's `hosts` go into `discovered`, ad-ldap-audit's `computers` into
`computers`. With `expected_inputs: 2` the findings do not resolve if one of
the two branches does not arrive. [servicenow-ticket](servicenow-ticket.md)
opens a ticket for each host without an agent.

```
smb-audit ──hosts──────▶ endpoint-coverage ──findings──▶ servicenow-ticket
ad-ldap-audit ──computers──┘
```

### Unprotected hosts under deep scan

```json
{"providers": ["defender"], "tenant_id": "11111111-2222-3333-4444-555555555555",
 "client_id": "00000000-0000-0000-0000-000000000000", "client_secret_env": "ENTRA_COVERAGE_SECRET",
 "host_path": "host", "ip_only_uncovered": true, "exclude": ["10.0.9.*"]}
```

The hosts from [port-scan](port-scan.md) are known only by IP: with
`ip_only_uncovered` those that no device reports count as uncovered. The
`uncovered` output passes from [split](split.md) to
[nmap-scan](nmap-scan.md), then to [cve-lookup](cve-lookup.md) and
[kev-check](kev-check.md): the machines no one is watching are the first to
look at.

```
port-scan ──result──▶ endpoint-coverage ──uncovered──▶ split ──▶ nmap-scan ──▶ cve-lookup ──▶ kev-check
```

### Intune compliance of laptops

```json
{"providers": ["defender", "intune"], "tenant_id": "contoso.onmicrosoft.com",
 "client_id": "00000000-0000-0000-0000-000000000000", "client_secret_env": "ENTRA_COVERAGE_SECRET",
 "require_mdm": true, "mdm_stale_days": 30}
```

Defender and Intune together on the AD computers: beyond the agents, the
devices that are non-compliant or have not synced in 30 days and, with
`require_mdm`, those Intune does not know. [notify](notify.md) sends the
summary.

```
ad-ldap-audit ──computers──▶ endpoint-coverage ──findings──▶ notify
```

## Limits

- Only Defender for Endpoint and Intune. CrowdStrike, SentinelOne and Jamf
  will arrive in later phases.
- The match is by name and IP: two machines with the same name in the same
  domain (a clone) look like one, and a device that recently changed IP does
  not match a host known only by the old address.
- `defenderAvStatus` is not reported by all tenants: without it,
  `edr/av-disabled` and `edr/outdated` are not emitted.
- The EDR devices that no scanner has seen are counted (`unmatched_devices`)
  but produce no findings: they may be laptops off-site.
- A tenant with more than `max_devices` devices per source produces no
  findings: raise the cap.

## Security

- **Read-only**: GET only. No action on the devices (isolation, antivirus
  scan, offboarding, wipe), and the permissions requested are the read-only
  ones.
- The app's secret comes from the variable whose name is in
  `client_secret_env`; secret and token never appear in results, findings,
  logs or errors. Entra ID errors report only the AADSTS code.
- The API URLs are fixed in the binary (with only Defender's regional
  variants); `@odata.nextLink` to another host is rejected, so the token
  never leaves the Microsoft domains.
- Responses are treated as hostile: caps of 64 MiB per page, truncated
  fields, control characters stripped.
- Every request goes through the netguard client, which rejects redirects to
  another host: cloud metadata and link-local are always blocked.

## Related plugins

- [ad-ldap-audit](ad-ldap-audit.md): the domain computers for the
  `computers` input.
- [smb-audit](smb-audit.md), [port-scan](port-scan.md): the hosts seen on
  the network for the `discovered` input.
- [split](split.md), [nmap-scan](nmap-scan.md): to dig deeper into the
  uncovered hosts.
- [finding-correlate](finding-correlate.md),
  [servicenow-ticket](servicenow-ticket.md): joining a host without EDR to
  SMBv1 or to a CVE on the same host, and opening the ticket.
- [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md): framework controls and
  remediation steps for `endpoint-coverage`.
