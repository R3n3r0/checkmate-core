# tls-deep

Category `scan`, binary `tls-deep` (`plugins/tlsdeep`), subprocess runtime.
It needs no system commands: ClientHello, STARTTLS, JARM and revocation are
implemented in the plugin. A base rootfs is enough.

It examines a service's TLS configuration in depth, **on all the A/AAAA
addresses** of the name: the cipher suites accepted for each version and the
server's order, the JARM, certificate revocation and, if requested, the
certificate against abuse.ch's SSL Blacklist. It speaks STARTTLS with SMTP,
IMAP, POP3, FTP, LDAP and PostgreSQL. Where [tls-check](tls-check.md) looks at
the certificate and the versions with a Go handshake, tls-deep enumerates what
the server actually accepts, including suites Go cannot even offer.

## What it does

For each port in `ports` (default the URL's, or 443) and each address of the
name (at most `max_addresses`, only the first with `all_addresses: false`):

1. **Suite enumeration.** For each version in `versions` (SSLv3, TLS 1.0, 1.1,
   1.2, 1.3) the plugin hand-writes a ClientHello that offers the entire
   catalog (about 130 IANA suites for versions up to 1.2, including EXPORT,
   NULL, anon, RC4, DES, 3DES, IDEA, SEED, CAMELLIA, ARIA, CCM; the five of
   TLS 1.3 for 1.3), reads the suite chosen in the ServerHello, removes it and
   repeats until the server refuses. **The handshake is never completed**:
   after the ServerHello (or the alert) the connection is closed. A version is
   accepted only if the ServerHello confirms it (`supported_versions` for TLS
   1.3, HelloRetryRequest included).
2. **Server order.** With two or more suites, a ClientHello with the order
   reversed tells whether the server imposes its own order (`server_order`).
3. **JARM** (`jarm`, default on, only on implicit-TLS ports): the ten
   ClientHellos of Salesforce's JARM fingerprint and the 62-character hash. It
   is a Go rewrite of the reference implementation (`jarm.py`, BSD-3-Clause):
   same packets, same parsing, same hash.
4. **Revocation** (`revocation`, default on), **CRL first of all**: a full
   handshake with crypto/tls reads the chain (without verifying it) and the
   stapled OCSP response, if any; the CRL listed in the certificate
   (`http`/`https`, at most two distribution points) is downloaded, its
   signature is verified with the issuer certificate sent by the server, and
   the serial number is looked up. Only if the certificate does not list a CRL
   is OCSP used: first the stapled one, then the AIA responder. CRLs hold for
   the execution: multiple addresses with the same certificate cost a single
   download.
5. **SSLBL** (`sslbl`, default off): the SHA-1 of the certificate against
   abuse.ch's [SSL Blacklist](https://sslbl.abuse.ch/), the certificates used
   by malware command-and-control servers. The list is downloaded once every 6
   hours per process; `sslbl_key_env` gives, if needed, the variable with the
   abuse.ch Auth-Key.

**A port's service** decides the dialogue before the ClientHello:

| Ports | Service | Dialogue |
|---|---|---|
| 25, 587 | `smtp` | banner 220, `EHLO`, `STARTTLS` announced, `STARTTLS` → 220 |
| 143 | `imap` | `* OK`, `cm1 STARTTLS` → `cm1 OK` |
| 110 | `pop3` | `+OK`, `STLS` → `+OK` |
| 21 | `ftp` | 220, `AUTH TLS` → 234 |
| 389 | `ldap` | ExtendedRequest StartTLS (OID 1.3.6.1.4.1.1466.20037) → resultCode 0 |
| 5432 | `postgres` | SSLRequest → `S` |
| 465, 993, 995, 990, 636 | `smtps`, `imaps`, `pop3s`, `ftps`, `ldaps` | implicit TLS |
| all others | `tls` | implicit TLS |

`starttls` changes a port's service (`{"2525": "smtp"}`). Each handshake opens
a new connection and repeats the dialogue.

**The cap.** Every connection counts as one handshake, per address and port: a
typical TLS 1.2 server costs about thirty handshakes for enumeration, plus 10
for the JARM and one for the certificate. Beyond `max_handshakes` (default 150)
the enumeration is **partial** and the node does not emit `findings`.
`delay_ms` puts a pause between two handshakes, for services behind an IDS that
counts connections.

A ClientHello with no response within `handshake_timeout_ms` counts as a
refusal (some servers stay silent on versions they do not know) and is counted
in the address's warnings.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | text | — | Hostname, IP or URL (`https://host:port`). Empty = from the `host` port |
| `host_path` | text | — | Field to read the host from if an object arrives on input |
| `ports` | list of integers | 443 | Ports to examine (at most 10). Empty = the URL's |
| `starttls` | object | — | Service per port: `tls`, `smtp`, `imap`, `pop3`, `ftp`, `ldap`, `postgres`, `smtps`, `imaps`, `pop3s`, `ftps`, `ldaps` |
| `sni` | text | the host | Name presented to the server; empty and host IP = no SNI |
| `versions` | list of texts | all | Among `ssl3`, `tls1.0`, `tls1.1`, `tls1.2`, `tls1.3` |
| `all_addresses` | boolean | true | All A/AAAA, not just the first |
| `max_addresses` | integer | 4 | Addresses per name (1–16) |
| `max_handshakes` | integer | 150 | Per address and port (20–400) |
| `delay_ms` | integer | 0 | Pause between two handshakes (0–2000) |
| `jarm` | boolean | true | Computes the JARM on implicit-TLS ports |
| `revocation` | boolean | true | Checks certificate revocation |
| `sslbl` | boolean | false | Compares the certificate against the SSLBL |
| `sslbl_key_env` | text | — | Name of the environment variable with the abuse.ch Auth-Key (to be listed in `PLUGIN_ENV_ALLOW`); only with `sslbl` |
| `handshake_timeout_ms` | integer | 5000 | Per connection, maximum 30000 |
| `timeout_ms` | integer | 300000 | Whole execution, maximum 900000 |

Unknown fields, unknown ports or services, unknown versions, out-of-range caps,
an SNI that is not a hostname, and a value in place of the variable name in
`sslbl_key_env` are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to examine (string or object, see `host_path`) |
| output `result` | `tlsdeepresult` | `host`, `sni`, `addresses`, `ports` (per port `port`, `service`, `addresses`: per address `versions` with `accepted`, `suites` in the order of choice and `server_order`, `jarm`, `revocation`, `sha1`, `sslbl`, `handshakes`, `warnings`, `error`), `warnings`, `findings`, `error` or `incomplete` |
| output `jarm` | `any` | The fingerprints: `host`, `address`, `port`, `jarm`, `id` (`jarm/<host>:<port>/<ip>`). Absent if no JARM was computed |
| output `findings` | `findings` | `tls-cipher`, `tls-protocol`, `tls-revocation`, `threat-intel` findings |

The UI is a table with the columns `port`, `address`, `check`, `outcome`,
`severity`, `detail`.

**When the `findings` output is absent.** If the name does not resolve, if a
connection does not open, if STARTTLS is not offered or is refused, if the
handshake cap is reached, if the certificate cannot be read, if the CRL or the
OCSP do not respond (with `revocation`), if the SSLBL cannot be downloaded
(with `sslbl`), or if time runs out: a partial enumeration would make the host
resolve the findings of the suites not retried. `result` says why.

## Findings

Asset: the host as given (name or IP). Port and `tcp` protocol in the finding;
`addresses` in evidence lists the addresses it applies to. A finding is one per
port even if it applies on several addresses: the severity is the highest.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `tls-cipher` | `<port>/<version>/<suite>` | `high` | NULL, anon, EXPORT or RC4 suite accepted |
| `tls-cipher` | `<port>/<version>/<suite>` | `medium` | 3DES (SWEET32), DES, RC2 or IDEA suite |
| `tls-cipher` | `<port>/<version>/<suite>` | `low` | Key exchange without forward secrecy (`TLS_RSA_*`, static DH/ECDH), CCM_8 tag, draft ChaCha20 |
| `tls-protocol` | `<service>/<port>/ssl3` | `high` | SSLv3 accepted, on any service |
| `tls-protocol` | `<service>/<port>/tls1.0`, `…/tls1.1` | `medium` | TLS 1.0 or 1.1 on a STARTTLS or implicit-TLS service other than `tls` (mail, FTP, LDAP, PostgreSQL) |
| `tls-revocation` | `<port>/revoked` | `high` | Revoked certificate. Evidence: `serial`, `issuer`, `method` (`crl`, `ocsp`, `ocsp-stapled`), `source`, `revoked_at`, `reason` |
| `tls-revocation` | `<port>/no-revocation-info` | `low` | The certificate lists neither CRL nor OCSP (internal CAs, self-signed) |
| `tls-revocation` | `<port>/ocsp-stapling` | `info` | The certificate lists an OCSP responder but the server does not staple the response |
| `threat-intel` | `sslbl/certificate` (`:<port>` outside 443) | `high` | SHA-1 of the certificate in the SSLBL. Evidence: `sha1`, `reason` |

Evidence of `tls-cipher`: `suite`, `id`, `version`, `service`, `weakness`
(`null`, `anon`, `export`, `rc4`, `3des`, `des`, `legacy-cipher`,
`no-forward-secrecy`, `short-tag`, `draft`), `preference` (position in the
server's choice) and `server_order`. Strong suites stay in the result.

TLS 1.0 and 1.1 on a `tls` service (HTTPS and generic ports) belong to
[tls-check](tls-check.md) (`tls-protocol` with Key `tls1.0`): tls-deep does not
re-emit them, so as not to have the same problem twice with two Keys. A missing
OCSP is not a weakness: since 2025 Let's Encrypt no longer offers it.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### TLS suites of cloud servers for PCI DSS

```json
{"host_path": "host", "jarm": false, "delay_ms": 50}
```

[cloud-inventory](cloud-inventory.md) sends one public asset per turn; tls-deep
reads its host and enumerates its suites on every address. The weak suites
become `tls-cipher`, which [compliance-map](compliance-map.md) maps back to PCI
DSS 4.2.1, and [defectdojo-push](defectdojo-push.md) brings them into the
vulnerability management program.

```
cloud-inventory ──asset──▶ tls-deep ──findings──▶ compliance-map ──▶ defectdojo-push
```

### Mail server with STARTTLS

```json
{"host": "mail.example.com", "ports": [25, 587, 465, 143, 993, 110, 995], "revocation": true}
```

Inbound and submission SMTP, IMAP and POP3 with STARTTLS, plus the
implicit-TLS ports. TLS 1.0 on a mail service becomes `tls-protocol`
(`smtp/25/tls1.0`), an EXPORT suite a `tls-cipher` high.
[finding-filter](finding-filter.md) removes the `info` before
[notify](notify.md). That is about 7 × 40 handshakes per address: with an IDS
in front, add `delay_ms`.

### JARM and certificates of known C&Cs

```json
{"host": "www.example.com", "versions": ["tls1.2", "tls1.3"], "sslbl": true}
```

Only the modern versions, the JARM of each address and the certificate against
the SSLBL: a certificate of a known C&C on one of your own hosts is a
`threat-intel` high finding. In the [report](markdown-report.md) the JARM
groups hosts with the same TLS stack, and a JARM different from that of the
other addresses of the same name reveals a non-standard server.

### Internal service on a non-standard port

```json
{"host": "10.0.0.15", "ports": [6432, 389], "starttls": {"6432": "postgres"}, "sni": "db.intranet.example", "delay_ms": 200, "max_handshakes": 200}
```

A pgbouncer on 6432 and an LDAP on 389, reached by IP with the name to present
in `sni` and a pause between handshakes. [risk-score](risk-score.md) weights
the findings per host, the [report](markdown-report.md) gathers them.

## Limits

- The enumeration stops at the first suite the server chooses outside those
  offered (it happens with buggy stacks): the result says so (`(non offerta)`)
  and the following suites are not seen.
- SSLv2 is not tried. The groups offered are x25519, P-256/384/521 and
  ffdhe2048/3072: a server that accepts an ECDHE suite only with other curves
  refuses it. The weaknesses of DH groups (Logjam with 1024-bit DH) are not
  measured.
- The server order is inferred from a single reversed ClientHello: a server
  with preferences for groups of suites (ChaCha20 only for clients without
  AES) may show up as "client order".
- The JARM takes on `jarm.py` even in its limits: it reads at most 1484 bytes
  of the response, and the same server behind different load balancers can give
  different JARMs.
- Revocation applies to the leaf certificate; a CRL signed by a delegated key,
  or a chain where the server does not send the issuer, are read without
  verifying their signature (`crl_signature_unchecked`) or, for OCSP, not
  verified at all (incomplete outcome).
- STARTTLS without SASL authentication and without XMPP, NNTP, RDP: for these
  services the dialogue is absent.

## Security

- All connections, the CRLs, the OCSP and the SSLBL go through netguard; the
  HTTP requests do not follow redirects to other hosts.
- No application data: after the ServerHello the connection is closed, and the
  single full handshake (for the certificate) sends nothing. The STARTTLS
  dialogue uses only the commands that lead to TLS.
- The per-address cap, the optional pause and the per-connection timeout limit
  the load; responses are treated as hostile (records and ServerHello capped,
  STARTTLS lines ≤ 1024 bytes, CRL ≤ 32 MiB, OCSP ≤ 64 KiB, SSLBL ≤ 16 MiB).
- The abuse.ch Auth-Key is read from an environment variable given by name and
  goes only in the header of the request to the SSLBL: never in result,
  finding, log or errors. The SSLBL URL is replaced only with
  `TLSDEEP_SSLBL_URL`, which exists for tests and is not in the node config.

## Related plugins

- [tls-check](tls-check.md): certificate (expiry, chain, name, keys) and TLS
  1.0/1.1 on HTTPS ports.
- [smtp-check](smtp-check.md), [ftp-check](ftp-check.md): STARTTLS absent or
  cleartext credentials.
- [threat-intel](threat-intel.md): the other abuse.ch sources.
- [cloud-inventory](cloud-inventory.md), [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md).
