# tls-check

Category `scan`, binary `tls-check` (`plugins/tlscheck`), subprocess runtime.
It needs no system commands: a base rootfs is enough.

## What it checks

It connects to the given TLS service and checks:

- the certificate: subject, issuer, SAN, expiry and days remaining;
- the chain, verified against the system roots. An error is not fatal: it
  becomes a finding;
- the name: the certificate must cover the SNI (or the host, if there is no
  SNI);
- weak keys: RSA under 2048 bits, EC under 256 bits, DSA;
- weak signatures: SHA-1 and MD5 on leaf and intermediates. The self-signed
  root does not count;
- the negotiated TLS version and cipher suite;
- whether the server accepts TLS 1.0 and TLS 1.1, with a separate handshake
  for each version.

The connection goes through `netguard`, so cloud metadata endpoints and
link-local are blocked. With `NETGUARD_BLOCK_PRIVATE=1` loopback and private
networks are blocked too.

It performs up to three handshakes: the main one (minimum TLS 1.0, Go's default
suites) and the two legacy probes. No application data travels on any
connection.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | Hostname, IP, `host:port` or URL (`https://host:8443/`). Empty = from the upstream node |
| `host_path` | string | — | Field to read the host from if an object arrives on input |
| `port` | integer | 443 | Service port. Wins over the URL's. 1-65535 |
| `sni` | string | the host, if it is not an IP | Name presented to the server and verified against the certificate |
| `timeout_ms` | integer | 10000 | Timeout of **each** handshake. Maximum 120000 |
| `warn_days` | integer | 30 | Below this threshold the expiry becomes `medium`. 1-3650 |

Out-of-range values are rejected, not clamped. Errors never report a URL with
credentials, path or query.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to check (string or object, see `host_path`) |
| output `result` | `tlsresult` | Full outcome, always emitted |
| output `findings` | `findings` | `tls-certificate` and `tls-protocol` findings |

`result` contains `host`, `port`, `sni`, `reachable`, `error`, `tls_version`,
`cipher_suite`, `subject`, `issuer`, `sans`, `serial`, `fingerprint_sha256` and
`fingerprint_sha1` (fingerprints of the leaf certificate, which
[cti-ioc-match](cti-ioc-match.md) compares against x509 indicators), `not_before`,
`not_after`, `days_left`, `key_type`, `key_bits`, `signature_algorithm`,
`chain_valid`, `chain_error`, `hostname_valid`, `hostname_error`, `chain`
(at most 10 certificates), `tls10` and `tls11` (`{accepted, detail}`) and
`findings` (the number of findings).

If the main handshake fails (closed port, non-TLS service, netguard block) the
node does **not** fail. `result` reports `reachable: false` and `error`, and
the `findings` output does not emit: without a handshake nothing has been
checked, and an empty list would make the host believe that the previous run's
findings are resolved.

The UI is a table with the columns `check`, `ok`, `severity`, `detail`, with
one row per check, including those that passed.

## Findings

Asset: the host. On port 443 the key is the name of the check; on other ports
it also carries the number (`expiry:8443`), so two TLS services on the same host
stay distinct.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `tls-certificate` | `expiry` | `high` | Expired certificate |
| `tls-certificate` | `expiry` | `medium` | Expires within `warn_days` days |
| `tls-certificate` | `expiry` | `info` | Valid certificate. Always emitted, so a renewal shows up as a changed finding |
| `tls-certificate` | `chain` | `high` | The chain does not verify: self-signed certificate, unknown CA, missing intermediate or rejected signature. Not emitted if the only problem is expiry, already covered by `expiry` |
| `tls-certificate` | `hostname` | `high` | The certificate does not cover the SNI or the host |
| `tls-certificate` | `hostname` | `low` | Service reached by IP without `sni`, and the certificate does not cover the IP |
| `tls-certificate` | `weak-key` | `high` | RSA < 2048, EC < 256 or DSA key in the chain |
| `tls-certificate` | `weak-signature` | `medium` | SHA-1 signature in the chain |
| `tls-certificate` | `weak-signature` | `high` | MD5 or MD2 signature in the chain |
| `tls-protocol` | `tls1.0` | `medium` | The server accepts TLS 1.0 |
| `tls-protocol` | `tls1.1` | `medium` | The server accepts TLS 1.1 |

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Certificate expiry of a site

```json
{"host": "example.com", "warn_days": 21}
```

Periodic check of an HTTPS site. Below 21 days the `expiry` finding becomes
`medium`, with an expired certificate `high`. The table has one row per check,
including those that passed.

```
tls-check ──findings──▶ markdown-report ──report──▶ notify
```

[markdown-report](markdown-report.md) summarizes the outcome by severity and
`notify` delivers it to whoever handles renewals.

### TLS service on a non-standard port, reached by IP

```json
{"host": "192.0.2.10", "port": 8443, "sni": "api.example.com", "timeout_ms": 5000}
```

For a panel or an API exposed on a port other than 443 and reached by address.
With `sni` the server gets the right name and the certificate is verified
against that name; without it, the `hostname` check drops to `low` because a
certificate rarely covers the IP.

```
tls-check ──findings──▶ risk-score ──▶ markdown-report
```

### Certificates of a list of sites

```json
{"host_path": "host", "warn_days": 30}
```

A [csv](../PLUGINS.md) node with a `host` column iterates row by row, so
`tls-check` runs once per site; `collect` gathers the results and
[markdown-report](markdown-report.md) makes a single report of them.

```
csv (host) ──out──▶ tls-check ──findings──▶ collect ──▶ markdown-report
```

As a complete flow:

```json
{
  "name": "certificati",
  "nodes": [
    {"key": "elenco", "name": "Siti", "plugin_id": "csv@subprocess",
     "config": {"text": "host\nexample.com\nmail.example.com:8443\n"}},
    {"key": "tls", "name": "TLS", "plugin_id": "tls-check@subprocess",
     "config": {"host_path": "host", "warn_days": 30}}
  ],
  "edges": [
    {"from_key": "elenco", "from_port": "out", "to_key": "tls", "to_port": "host"}
  ]
}
```

## Limits

- **TLS 1.0/1.1 probes.** Go's `crypto/tls` client offers these versions only
  when explicitly requested (`MinVersion`), and only with the suites it
  implements. The probes list them all, including the insecure ones (RSA key
  exchange, 3DES, RC4). A server that accepts TLS 1.0 only with suites Go does
  not know (DHE, CAMELLIA, SEED…) shows up as "not accepted". False negatives
  are therefore possible, never false positives. SSLv3 cannot be checked. In
  FIPS mode (`GODEBUG=fips140=only`) the probes always fail.
- The chain is verified against the roots of the system the plugin runs on: the
  rootfs needs the CA certificates (`/etc/ssl/certs`). Without them, every
  chain shows up as invalid.
- It does not check revocation (OCSP/CRL), Certificate Transparency or the weak
  cipher suites accepted: it reports only the negotiated one.
- It does not do STARTTLS (SMTP, IMAP, LDAP…): the service must speak TLS from
  the first byte.
- It analyzes only the first address the connection succeeds to: with multiple
  addresses behind a name, the other servers are not checked.

## Security

- It only does TLS handshakes: no HTTP request, no application data.
- The connection goes through `netguard`: cloud metadata and link-local are
  always blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`.
- Errors never report credentials, path or query of a URL.

## Related plugins

- [http-headers](http-headers.md): the security headers of the same site.
- [http-exposure](http-exposure.md): files and panels exposed by mistake.
- [smtp-check](smtp-check.md): for STARTTLS on mail servers, which `tls-check`
  does not do.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md):
  to sort the findings by risk and remove the accepted exceptions before
  notifying them.
