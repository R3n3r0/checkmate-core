# reach

Category `healthcheck`, binary `reach` (`plugins/reach`), subprocess runtime.
It needs no system commands: a base rootfs is enough (with the CA certificates
in `/etc/ssl/certs` to verify HTTPS).

## What it does

It checks whether a domain or service is reachable, at three levels (`mode`):

| Mode | Check | Reachable if |
|---|---|---|
| `dns` | Resolves the name | The name has at least one address |
| `tcp` | Resolves and opens a TCP connection on the port | The connection succeeds |
| `http` (default) | Resolves and makes a `GET` to the URL | The server responds; with `expect_status`, only on one of the given statuses |

A bare domain in `http` mode becomes `https://<domain>`. On HTTPS responses it
also reports the expiry of the server's certificate.

The result comes out on two different ports, `up` or `down`: the flow branches
without a condition node, and the nodes downstream of the branch that did not
emit are not executed. An unreachable target does not make the node fail: it
is the result.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `target` | string | — | Domain, `host:port` or URL. Empty = from the upstream node |
| `target_path` | string | — | Field to read it from when the input is an object (e.g. `domain`) |
| `mode` | `http` \| `tcp` \| `dns` | `http` | Level of the check. Any other value counts as `http` |
| `port` | integer | from the URL, otherwise 443 (80 with `http://`) | Port for `tcp` mode. In `http` mode the URL's port is what counts |
| `expect_status` | list of integers | — | HTTP statuses that count as reachable. Empty = any response, even a 500 |
| `timeout_ms` | integer | 8000 | Timeout of the whole check (DNS + connection + response) |
| `no_redirect` | boolean | `false` | Do not follow redirects: the status of the first 3xx counts |
| `insecure_tls` | boolean | `false` | Accept invalid certificates. The expiry is reported anyway |

Without `insecure_tls`, an invalid certificate (expired, self-signed, wrong
name) results in `down` with the error in `detail`.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `target` | `any` | Domain or URL (string or object, see `target_path`) |
| output `result` | `reachresult` | Full result, always emitted |
| output `up` | `reachresult` | The same result, only if reachable |
| output `down` | `reachresult` | The same result, only if not reachable |

The result contains `target`, `mode`, `host`, `reachable`, `resolved` (the
addresses), `status` (HTTP), `latency_ms`, `detail` (HTTP status or reason for
the error, e.g. `DNS: no such host`), `port` (`tcp` mode) and, on HTTPS
responses, `tls_expires` and `tls_days_left`.

The UI is a table with `target`, `reachable`, `status`, `latency_ms`,
`detail`. It emits no findings: for certificate problems as findings, use
[tls-check](tls-check.md).

## Examples

The same examples as the manifest: in the console, the plugin detail view lets
you apply its config to the node.

### A site that must respond 200, with an alert if it is down

```json
{"target": "https://www.example.com/", "expect_status": [200], "timeout_ms": 5000}
```

A periodic availability check. Only a 200 (after any redirects) counts as
reachable: a 500, a TLS error or a timeout come out on `down`, which goes to
`alert` and `notify`.

```
reach ──down──▶ alert ──▶ notify
```

### A port of an internal service

```json
{"target": "db.example.com", "mode": "tcp", "port": 5432, "timeout_ms": 3000}
```

In `tcp` mode no request is sent: it is enough that the port accepts the
connection. Useful for databases and non-HTTP services. `template` composes
the message from `host`, `port` and `detail`.

```
reach ──down──▶ template ──out──▶ notify
```

### A list of domains: the certificate only for those that respond

```json
{"target_path": "domain", "mode": "http"}
```

A [csv](../PLUGINS.md) node with a `domain` column iterates row by row. The
domains that respond come out on `up` and go to [tls-check](tls-check.md),
configured with `"host_path": "host"` to read the host from the result; the
domains that are down stop there. `collect` and
[markdown-report](markdown-report.md) gather tls-check's findings.

```
csv (domain) ──out──▶ reach ──up──▶ tls-check ──findings──▶ collect ──▶ markdown-report
```

## Limitations

- It checks only the first address the connection succeeds on; it does not
  verify every address behind a name.
- The certificate expiry is informational: `reach` does not turn `down` for a
  certificate that is about to expire, only for an invalid one.
- Of the HTTP response body it reads at most 32 KiB, discarding them: it does
  not verify their content.
- `timeout_ms` has no maximum of its own; the node's timeout applies anyway.

## Security

- The TCP and HTTP connections go through `netguard`: cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`. A blocked target comes out on `down` with the
  reason. Redirects too are limited by netguard.
- DNS resolution uses the system resolver and does not contact the target.
- `insecure_tls` disables certificate verification: use it only to monitor
  services with internal certificates, never to send data.

## Related plugins

- [tls-check](tls-check.md): full certificate verification, with findings.
- [http-headers](http-headers.md): security headers of the same site.
- [port-scan](port-scan.md): placing it after `reach` avoids closing the
  `open-port` findings when the host is merely powered off.
- `alert`, `notify`, `template`: to turn `down` into an alert (see
  [PLUGINS.md](../PLUGINS.md)).
