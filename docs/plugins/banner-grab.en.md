# banner-grab

Category `scan`, binary `banner-grab` (`plugins/bannergrab`), subprocess
runtime. It needs no system commands: a base rootfs is enough.

## What it does

It connects to a host's TCP ports and reads the banner the service sends on
its own. From the banner it derives service, product and version.

The plugin sends nothing, with one exception: on HTTP-type ports, if the
service does not speak within `wait_ms`, it sends a single harmless request,
`HEAD / HTTP/1.0`, and reads the response.

The `services` output has the fields [cve-lookup](cve-lookup.md) reads
(`host`, `port`, `protocol`, `product`, `version`). This way the chain
port-scan → banner-grab → cve-lookup works without nmap.

## Where the ports come from

On the `target` input port:

| Data | Use |
|---|---|
| `result` from `port-scan` | `host` and `open` |
| `result` from `nmap-scan` | `host` and `services` (`port`, `protocol`, `state`, `service`). Rows that are not `tcp` or not `open` are skipped. An `http` service without `tunnel` turns on the HTTP probe on that port |
| `open_ports` from `port-scan`, or a list of numbers | The ports. The host comes from the configuration |
| A string | The host. The ports come from the configuration |

`ports` in the configuration, if set, replaces the ports from the upstream
node. `host` in the configuration wins over the one from the data. `host_path`
reads the host from another field of the incoming object.

## Recognition

| Service | How | Product (nmap name) |
|---|---|---|
| `ssh` | `SSH-x.y-software` | `OpenSSH`, `Dropbear sshd`, otherwise the software name |
| `smtp` | `220` with `SMTP`/`MAIL`, or ports 25/465/587 | `Exim smtpd`, `Postfix smtpd`, `Sendmail`, `Microsoft Exchange smtpd`, `OpenSMTPD` |
| `ftp` | `220` with `FTP`, or port 21 | `vsftpd`, `ProFTPD`, `Pure-FTPd`, `FileZilla ftpd`, `Microsoft ftpd` |
| `pop3` | `+OK` | `Dovecot pop3d` |
| `imap` | `* OK` | `Dovecot imapd`, `Cyrus imapd`, `Courier Imapd` |
| `mysql` | Handshake packet (protocol 10) or error packet | `MySQL`, `MariaDB` (the version strips the `5.5.5-` prefix) |
| `redis` | `-DENIED Redis…`, `-NOAUTH` | `Redis key-value store` |
| `http` | `HTTP/x.y nnn`, product from the `Server` header | `nginx`, `Apache httpd`, `Microsoft IIS httpd`, `lighttpd`, `Jetty`, otherwise the header name |

The product names are nmap's: they are the ones cve-lookup knows how to
translate into a CPE (its `prodottiNoti` table). A product cve-lookup does not
know ends up among its `skipped`.

An unrecognized banner is reported anyway, with `service` empty.

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = taken from the upstream node |
| `host_path` | string | — | The field to read the host from |
| `ports` | list of integers | — | At most 100. Empty = from the upstream node |
| `http_ports` | list of integers | 80, 81, 591, 2080, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8180, 8888, 9000, 9090, 9200 | Ports to send `HEAD /` on if the service is silent. At most 100 |
| `timeout_ms` | integer | 3000 | Connection timeout per port, maximum 10000 |
| `wait_ms` | integer | 2000 | Wait for the banner (and for the response to `HEAD`), maximum 5000. After the first bytes, another 300 ms are waited for banners split across segments |
| `concurrency` | integer | 8 | Ports queried together, maximum 32 |

The worst case (rounds × (`timeout_ms` + 2 × `wait_ms`)) must stay under 115
seconds, otherwise the configuration is rejected.

## Outputs

| Port | Content |
|---|---|
| `result` | `host`, `scanned`, `ports` (one row per port: `port`, `state` = `open`/`closed`/`filtered`, `service`, `product`, `version`, `banner`, `probe`), `services` |
| `services` | One row per port with a banner: `host`, `port`, `protocol` (`tcp`), `state`, `service`, `product`, `version`, `banner` |
| `findings` | See below |

The UI shows the table of ports. Banners are stripped of control characters,
with lines joined by ` | `, and truncated to 512 characters.

## Findings

| Kind | Key | Severity | When |
|---|---|---|---|
| `service-banner` | `tcp/<port>` | info | The port sent a banner. Title: service, product and version. Evidence: `banner`, `service`, `product`, `version`, `probe` |

`asset` = the host, `port` = the port, `protocol` = `tcp`. The Key is the same
form as `open-port`: it stays stable if recognition improves or the version
changes, which make the finding "changed".

The `findings` output is emitted if at least one port accepted the connection,
or if all refused it (the host responds). If all timed out the host was
probably unreachable: no `findings`, and open ones stay open.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply its config to the node.

### Banner of the ports found by port-scan

```json
{"concurrency": 16}
```

Host and ports come from the `result` of [port-scan](port-scan.md): only open
ports are queried, 16 at a time. The `services` output goes to
[cve-lookup](cve-lookup.md); [finding-filter](finding-filter.md) lets only the
CVEs that matter be notified.

```
port-scan ──result──▶ banner-grab ──services──▶ cve-lookup ──findings──▶ finding-filter ──kept──▶ notify
```

The `result` of [nmap-scan](nmap-scan.md) works too: banner-grab reads its
`services` and sends `HEAD /` on the ports nmap recognized as `http`.

### Mail and database services of a host

```json
{"host": "192.0.2.30", "ports": [21, 22, 25, 110, 143, 3306, 6379]}
```

Without an upstream scan: host and ports are in the configuration. Each banner
becomes a `service-banner` finding, which shows as "changed" when the server
declares a different version. [markdown-report](markdown-report.md) turns it
into a report.

```
banner-grab ──findings──▶ markdown-report
```

### Web server on a port outside the list

```json
{"host": "198.51.100.12", "ports": [22, 10080], "http_ports": [10080], "wait_ms": 1000}
```

Port 10080 is not among the default HTTP ports: by listing it in
`http_ports`, if the service is silent for a second a single `HEAD /` request
is sent and the product is read from the `Server` header. Note: `http_ports`
replaces the default list, it does not extend it.

```
banner-grab ──services──▶ cve-lookup ──findings──▶ markdown-report
```

## Limits

- Cleartext TCP only. On TLS ports (443, 8443, 993, 995…) no handshake is
  done: a service that waits for the client sends nothing and shows as `open`
  without a banner. For TLS use [tls-check](tls-check.md).
- The HTTP probe only starts on HTTP ports. A web server on a port outside the
  list must be added to `http_ports`, or it must arrive from nmap-scan as an
  `http` service.
- Redis only answers a connection in protected mode. Otherwise it is silent,
  and no probe is sent.
- Recognition is signature-based: a modified or generic banner gives empty
  `service` or `product`. Versions are the declared ones, without
  distribution backports.
- At most 100 ports, 4096 bytes read per port, 1000 input rows.

## Security

- On non-HTTP ports it sends nothing: it only reads. On HTTP ports it sends at
  most a `HEAD / HTTP/1.0` with `User-Agent: checkmate-banner-grab`, which
  modifies nothing on the server.
- Every connection goes through `netguard`: cloud metadata and link-local are
  always blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`. A blocked
  port makes the node fail with the reason, instead of showing as closed.
- The host is validated (hostname and IP only); banners are stripped of
  control characters and truncated before ending up in the table and in the
  findings.
- Maximum duration 2 minutes per execution; a configuration that would exceed
  it in the worst case is rejected immediately.

## Environment variables

None. `NETGUARD_BLOCK_PRIVATE` applies as for the other network plugins, and
must be listed in `PLUGIN_ENV_ALLOW`.

## Related plugins

- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md): provide host and open
  ports.
- [cve-lookup](cve-lookup.md): CVEs of the recognized products.
- [tls-check](tls-check.md): for TLS services, which banner-grab does not open.
- [ssh-audit](ssh-audit.md), [smtp-check](smtp-check.md),
  [ftp-check](ftp-check.md): deeper checks of the individual services.
