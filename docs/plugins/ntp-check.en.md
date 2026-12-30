# ntp-check

Category `scan`, binary `ntp-check` (`plugins/ntpcheck`), subprocess
runtime. It needs no system commands (no `ntpq` or `ntpdc`): the NTP
packets are built inside the plugin, so a base rootfs is enough.

It tells you whether a reachable NTP server can be used as an amplifier for
DDoS attacks, or whether it reveals its version and operating system to
anyone. It also reports the clock offset.

## What it checks

It queries the server over UDP 123 with three requests.

1. **Client query (mode 3).** Clock offset, delay, stratum, reference, root
   delay and dispersion. At stratum 0 the plugin reports the kiss-o'-death
   code (`RATE`, `DENY`...).
2. **READVAR (mode 6).** A control query. If the server answers, it reveals
   the ntpd version, operating system, processor and state: information
   disclosure.
3. **MON_GETLIST (mode 7, "monlist").** If the server answers, it returns up
   to 600 client addresses in exchange for a 48-byte packet: it is a DDoS
   amplifier (CVE-2013-5211). **A single request is sent, with no
   retries**. The response is read for at most 20 packets or 16 KiB, and
   reading stops 500 ms after the last packet.

The UDP socket goes through the `netguard` Dialer, which checks the
resolved address for `udp` too. The whole run stays under 2 minutes.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = taken from the `host` port |
| `host_path` | string | — | Field to read the host from when the input is an object |
| `port` | integer | 123 | UDP port, 1–65535 |
| `timeout_ms` | integer | 2000 | Per request, maximum 5000 |
| `retries` | integer | 1 | Retries of the client query and the READVAR, 0–2. The monlist is never retried |
| `skip_mode6` | boolean | false | Does not send the READVAR |
| `skip_monlist` | boolean | false | Does not send the MON_GETLIST |
| `assume_clean_on_silence` | boolean | false | If the server answers nothing, it still emits an empty list and closes open findings. See below |

Unknown fields and out-of-range values are rejected with an error.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| input `host` | `any` | Host to check (string or object, see `host_path`) |
| output `result` | `ntpresult` | `host`, `port`, `responded`, `port_closed`, `client` (`version`, `stratum`, `leap`, `refid` or `kiss_code`, `offset_ms`, `delay_ms`, `root_delay_ms`, `root_dispersion_ms`, `precision`), `mode6` (`answered`, `error`, `variables`, `count`), `monlist` (`answered`, `enabled`, `error_code`, `packets`, `bytes`, `entries`, `amplification`, `truncated`) |
| output `findings` | `findings` | `ntp` findings, see below. May be absent, see "When the findings output is missing" |

The UI shows a `check`, `value`, `severity` table.

## Findings

Asset: the host. `port` and `protocol` = `udp`.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `ntp` | `mode6-readvar` | `low` | The READVAR gets a response with no error bit. The evidence contains `version`, `system`, `processor`, `stratum`, `refid`, `leap`, `peer` (those present) and the number of variables |
| `ntp` | `mode7-monlist` | `high` | The MON_GETLIST gets a response with code 0, or 4 (`INFO_ERR_NODATA`: feature active, list still empty). The evidence contains packets, bytes, entries and the amplification factor (bytes received / 48) |

A response with an error code (e.g. 1, `INFO_ERR_IMPL`) means monlist is not
available: no finding.

### When the findings output is missing

UDP cannot tell a host that is off from a service that stays silent. For
this reason:

- if at least one of the three requests gets a response, or the system
  reports the port closed (ICMP port unreachable), the check is done:
  `findings` is emitted, even empty. The typical case: the server answers
  the client query and stays silent on mode 6 and 7, as with
  `restrict default noquery`. That silence correctly closes the findings;
- if nothing answers, `findings` is **not** emitted;
- with `assume_clean_on_silence: true`, total silence too closes open
  findings.

## Examples

The same examples as the manifest: in the console, the plugin detail view
lets you apply its config to the node.

### NTP server reachable from the Internet

```json
{"host": "203.0.113.5"}
```

The three requests with the default values against a public address. An
active monlist yields a `high` finding (DDoS amplifier), a READVAR that
answers a `low` finding; the table also reports offset and stratum.
[finding-filter](finding-filter.md) lets through only what deserves an
alert, and `notify` delivers it.

```
ntp-check ──findings──▶ finding-filter ──kept──▶ notify
```

### The clock only, no control queries

```json
{"host": "ntp.example.com", "skip_mode6": true, "skip_monlist": true}
```

It sends only the client query: to check the offset and stratum of a server
you trust, without the control queries that end up in its logs. It produces
no findings: the `findings` output is empty if the server answers, and
[markdown-report](markdown-report.md) can still summarize the result
alongside other nodes.

```
ntp-check ──findings──▶ markdown-report
```

### NTP amplifiers in a list of addresses

```json
{"host_path": "ip", "timeout_ms": 1500, "retries": 0}
```

A [csv](../PLUGINS.md) node with an `ip` column iterates row by row. A short
timeout and no retries keep the pass over silent addresses fast (at most
three 1.5-second requests each plus the monlist read). `collect` gathers the
findings and [markdown-report](markdown-report.md) turns them into a single
report.

```
csv (ip) ──out──▶ ntp-check ──findings──▶ collect ──▶ markdown-report
```

### Internal NTP server that must stop answering

```json
{"host": "198.51.100.123", "retries": 2, "assume_clean_on_silence": true}
```

After closing mode 6 and 7 (`restrict default noquery`, or a port filter)
the server may fall completely silent to the scanner, and without the option
the findings would stay open forever. With `assume_clean_on_silence` the
silence closes them; the two retries reduce false "clean" results caused by
a lost packet. Use it only if the host is definitely up.

```
ntp-check ──findings──▶ risk-score ──▶ markdown-report
```

## Limits

- The monlist is tried only with the `IMPL_XNTPD` (3) implementation and the
  `MON_GETLIST_1` request, as `ntpdc` does. A very old ntpd that answers only
  `IMPL_XNTPD_OLD` is not seen.
- The READVAR is read for at most 16 fragments and 16 KiB of data, and at
  most 100 variables are counted. Out-of-order fragments are reassembled by
  offset.
- The offset measures the scanner's clock against the server's: it is useful
  only if the scanner's clock is synchronized. It produces no finding.
- Datagrams are read up to 2048 bytes.
- On some systems the ICMP port unreachable does not reach the socket: a
  closed port then looks like silence.

## Security

- Three read-only requests: never configuration commands (`:config`, mode 6
  write, mode 7 other than `MON_GETLIST`).
- The monlist starts only once per run and the response is read with a cap on
  packets and bytes: the scanner does not itself become a target of the
  amplification.
- The UDP socket goes through `netguard`: cloud metadata and link-local are
  always blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1` (to be
  listed in `PLUGIN_ENV_ALLOW`). No other environment variable.

## Related plugins

- [snmp-check](snmp-check.md): the other UDP service often exposed by mistake
  on network devices.
- [port-scan](port-scan.md), [shodan-host](shodan-host.md): to find the hosts
  to check.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): to rank, filter and remediate
  the findings.
