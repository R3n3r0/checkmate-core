# lan-discovery

Category `scan`, binary `lan-discovery` (`plugins/landiscovery`), subprocess
runtime. Requires no system commands: a base rootfs is enough. It declares the
`CAP_NET_BIND_SERVICE` capability, needed only for the passive listening of
NBT-NS, which the administrator grants to the plugin and to it alone (see
[Security](#security)).

## What it does

Discovers the devices on the **scanner's network segment** using the discovery
protocols that devices speak on their own. No login, no spoofed response. Each
probe opens a single UDP socket on an ephemeral port, writes to every target at
the configured `rate` and collects the responses for `timeout_ms`; those that
do not answer get `retries` new attempts. Only datagrams from addresses among
the targets are accepted.

- **NBNS NBSTAT** (RFC 1002) in unicast on udp/137: NetBIOS name, workgroup or
  domain, roles (`file-server`, `domain-controller`, `master-browser`) and MAC.
  Names with suffix 0x03 other than the machine's own are the logged-in users:
  the plugin does not read them.
- **mDNS/DNS-SD** (RFC 6762, 6763) in unicast on udp/5353, as a "legacy unicast
  query": first the service types (`_services._dns-sd._udp.local`) and the
  `.local` name of the address, then, only for those that replied, the instances
  of each type with port (SRV), TXT and address.
- **SSDP** (UPnP 1.1) with a unicast M-SEARCH on udp/1900, `ST: ssdp:all`. With
  `upnp_description` the plugin downloads the XML descriptor pointed to by
  `LOCATION`, **only if it points to the IP that replied** (http or https, no
  redirect followed, at most 256 KiB): device type, manufacturer, model,
  services. No SOAP action: no `AddPortMapping` and no `GetExternalIPAddress`.
- **WS-Discovery** with a unicast Probe on udp/3702: types (printer, ONVIF
  camera, Windows computer), scopes and XAddrs. The XAddrs are not contacted.

With **`passive`** the plugin listens, alongside the probes and for
`passive_seconds`, to the name-resolution queries that the hosts on the segment
send:

- **LLMNR** (RFC 4795) on the group 224.0.0.252, port 5355;
- **NBT-NS** in broadcast on port 137, which requires `CAP_NET_BIND_SERVICE`;
- **mDNS** on the group 224.0.0.251, port 5353.

Whoever resolves names this way accepts the first response that arrives:
Responder and similar tools answer in place of the server and get the NTLM hash
sent to them. The plugin **never writes** to the listening sockets; it only
records the queries (not the responses) of the in-scope addresses and, for each,
the first ten names requested. The scanner's own queries do not count.

The **estimated type** of each device (`router`, `printer`, `camera`, `nas`,
`media`, `computer`, `unknown`) comes from the advertised services: IGD for the
router, `_ipp._tcp` or `PrintDeviceType` for the printer, ONVIF for the camera.
It lives only in `devices`, to route with [list-ops](list-ops.md): it does not
enter the findings.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `targets` | list | — | IPs, IPv4 networks up to /22 or hostnames (resolved to the first IPv4), at most 64 entries and 1024 addresses in all. Empty = taken from the `host` port. The network and broadcast address of a network up to /30 are skipped |
| `host_path` | string | — | Field to read the host from when an object or a list of objects arrives as input |
| `probes` | list | all | `nbns`, `mdns`, `ssdp`, `wsd`, with no repeats |
| `upnp_description` | boolean | `true` | Downloads the UPnP descriptor from the IP that replied |
| `passive` | boolean | `false` | Enables passive listening |
| `passive_protocols` | list | all | `llmnr`, `nbns`, `mdns`. Only with `passive` |
| `passive_seconds` | integer | 60 | Listening duration, 5–900 |
| `interface` | string | — | Interface for multicast listening, e.g. `eth0`. Empty = the default one |
| `rate` | integer | 100 | Datagrams per second, 1–1000 |
| `retries` | integer | 1 | New sends to those that did not reply, 0–3 |
| `timeout_ms` | integer | 2000 | Wait for responses after the last send, 100–10000 |

Out-of-range values, unknown fields, a network wider than /22, IPv6 addresses
and `passive_protocols` without `passive` are rejected with an error. Addresses
blocked by netguard (cloud metadata, link-local; private networks with
`NETGUARD_BLOCK_PRIVATE=1`) are discarded with a warning.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Targets: a string (IP, network, hostname), a list, an object with `ip`, `host` or `address` (or `host_path`), a list of objects |
| output `result` | `landiscovery` | `targets`, `responded`, `probes` (per probe: `sent`, `replies`, `hosts`, `error`), `passive` (`protocols`, `seconds`, `received`, `emitters`, `out_of_scope`, `errors`), `findings_emitted`, `warnings` |
| output `devices` | `any` | One object per device: `ip`, `host`, `type`, `name`, `protocols`, `netbios_name`, `workgroup`, `roles`, `mac`, `mdns_hostnames`, `mdns_services`, `mdns_instances`, `ssdp`, `upnp`, `upnp_error`, `wsd`, `model`, `queries` |
| output `hosts` | `any` | The assets that replied (or sent queries), as a list of strings for [split](split.md) |
| output `services` | `any` | One row per service (`host`, `port`, `protocol`, `service`, `product`, `version`, `source`), in the shape of [banner-grab](banner-grab.md): the SSDP server (`MiniUPnPd 2.1`), the UPnP device, the DNS-SD instances with their port |
| output `findings` | `findings` | `lan-service` findings, see below |

## Findings

Asset: the device's IP, or the hostname if it was given as a target. `protocol`
= `udp`, `port` the one of the protocol.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `lan-service` | `nbns/enabled` | `low` | Responds to NBSTAT: NetBIOS over TCP/IP is active and reveals name, workgroup, roles and MAC (in evidence) |
| `lan-service` | `mdns/unicast-response` | `low` | The mDNS responder answers unicast queries from any port: it advertises services and names, and beyond the segment it lends itself to amplification |
| `lan-service` | `ssdp/exposed` | `info` | Responds to M-SEARCH. Server and search target in evidence |
| `lan-service` | `upnp/igd-exposed` | `medium` | UPnP Internet Gateway Device router (from the ST or the descriptor): anyone on the network opens inbound ports without authentication |
| `lan-service` | `wsd/exposed` | `info` | Responds to WS-Discovery. Types and scopes in evidence |
| `lan-service` | `llmnr/query-emitted` | `medium` | With `passive`: the host sent LLMNR queries. Count, names and listening duration in evidence |
| `lan-service` | `nbns/query-emitted` | `medium` | With `passive`: the host sent broadcast NBT-NS name queries |
| `lan-service` | `mdns/query-emitted` | `low` | With `passive`: the host sent mDNS queries |

The `findings` output is **not** emitted if:

- no device responded to any probe (and none sent queries): usually the scanner
  is not on the segment, or a firewall isolates it;
- a probe could not open the socket or send;
- the requested passive listening did not start for a protocol (port 137 without
  the capability, port already in use by avahi or nmbd, nonexistent interface)
  or was interrupted. The `result` says which and why.

A device powered off in a run where the others respond shows up without
services, and its findings are resolved: with UDP a host's silence is
indistinguishable from a service that is off.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Inventory of the office segment

```json
{"targets": ["192.168.10.0/24"]}
```

The four unicast probes on a /24. The table has one row per device with
estimated type, NetBIOS or mDNS name, protocols and UPnP model. UPnP IGD routers
become medium findings; [risk-score](risk-score.md) sorts them and
[notify](notify.md) delivers them.

```
lan-discovery ──findings──▶ risk-score ──prioritized──▶ notify
```

### Printers found and then checked

```json
{"targets": ["10.0.20.0/23"], "probes": ["mdns", "ssdp", "wsd"], "rate": 50}
```

`devices` lists the devices; [list-ops](list-ops.md) with `where type equals
printer` keeps the printers and [split](split.md) passes them one at a time to
[printer-bmc-audit](printer-bmc-audit.md), which reads IPP and the raw port
without login (with `host_path` `ip`).

```
lan-discovery ──devices──▶ list-ops (where type = printer) ──▶ split ──▶ printer-bmc-audit
```

### Who emits LLMNR and NBT-NS

```json
{"targets": ["10.1.0.0/22"], "probes": ["nbns"], "passive": true, "passive_seconds": 120}
```

Two minutes of listening on the users' network, with the NBNS probe alone. Hosts
that resolve names with LLMNR or NBT-NS become medium findings;
[finding-correlate](finding-correlate.md) joins them with those of
[smb-audit](smb-audit.md) on non-mandatory SMB signing, the precondition for
NTLM relay. Listening on 137 requires `CAP_NET_BIND_SERVICE` granted to the
plugin: without it, the `result` says so and the `findings` output is absent
(remove `nbns` from `passive_protocols` to listen only to LLMNR and mDNS).

```
lan-discovery (passive) ──findings──▶ finding-correlate ──▶ notify
smb-audit ──findings_b──────────────────▲
```

### Segment services toward the CVEs

```json
{"targets": ["192.168.1.0/24"], "probes": ["ssdp", "mdns"], "upnp_description": true}
```

The `services` output carries the UPnP servers (`MiniUPnPd 2.1`, the descriptor
model with its number) in the shape of banner-grab:
[cve-lookup](cve-lookup.md) searches the CVEs of the products with a version and
[kev-check](kev-check.md) flags the exploited ones.

```
lan-discovery ──services──▶ cve-lookup ──findings──▶ kev-check
```

## Limits

- **Only the scanner's L2 segment.** NBNS, mDNS and SSDP do not cross routers;
  in Docker you need the host network (`network_mode: host`) or a macvlan on the
  segment.
- IPv4 only in v1. No active multicast probe: the given addresses are queried,
  one by one. The passive mode listens to multicast and broadcast, but IPv4
  only.
- The estimated type is a heuristic on the advertised services.
- UPnP descriptor: the first `LOCATION` toward the IP that replied is
  downloaded; a `LOCATION` toward another address or a name is ignored and the
  reason goes into `upnp_error`.
- mDNS: at most 16 types and 32 instances per device, 8 TXT per instance; 16
  responses per protocol and device; 9000-byte datagrams.
- Passive: at most 4096 emitters and 10 names per emitter and protocol. A host
  that did not look up names in those seconds does not show up, even if LLMNR is
  active: longer listening gives more stable results.

## Security

- No spoofed response, ever: the listening sockets are not written to. The
  plugin is not Responder.
- No action after discovery: no UPnP SOAP, no requests to the WS-Discovery
  XAddrs, no NetBIOS sessions.
- The names of the logged-in users (NetBIOS suffix 0x03) are not read: they are
  personal data not needed for the check.
- Every datagram passes first through `netguard.Verifica`, the UPnP descriptor
  through `netguard.Transport`: cloud metadata and link-local are always
  blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1` (to be listed in
  `PLUGIN_ENV_ALLOW`).
- The responses are hostile: caps on bytes, counts and depth, XML with
  `encoding/xml` (no external entities), control characters removed.
- **Per-plugin capability.** The manifest declares
  `Capabilities: ["CAP_NET_BIND_SERVICE"]`. Declaring grants nothing: the
  administrator grants it with `PUT /api/plugins/:id/capabilities`
  (`{"granted":["CAP_NET_BIND_SERVICE"]}`) or from the console's Plugin page, and
  the host applies it only to this plugin, in its rootfs, bound to the binary's
  checksum. In Docker the container must have
  `cap_add: [NET_BIND_SERVICE]` (see `docker-compose.yml`). Without the grant the
  active probes and the listening of LLMNR and mDNS still work. See
  [05-sandbox.md](../plugin-dev/05-sandbox.md#capability-per-plugin).

## Related plugins

- [printer-bmc-audit](printer-bmc-audit.md): the check of the printers and BMCs
  found.
- [smb-audit](smb-audit.md), [finding-correlate](finding-correlate.md): for the
  risk of NTLM relay (LLMNR/NBT-NS plus non-mandatory SMB signing).
- [port-scan](port-scan.md), [remote-access-audit](remote-access-audit.md): on
  the `hosts` found, with [split](split.md).
- [cve-lookup](cve-lookup.md), [kev-check](kev-check.md): on the `services`.
- [snmp-check](snmp-check.md): the other protocol with which network devices
  describe themselves.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md): to sort, fix and map the findings.
