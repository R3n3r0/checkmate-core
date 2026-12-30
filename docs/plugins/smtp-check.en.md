# smtp-check

Category `scan`, binary `smtp-check` (`plugins/smtpcheck`), subprocess
runtime. It requires no system commands: the SMTP dialogue and STARTTLS are
in the plugin, a base rootfs is enough.

Check of an SMTP mail server **without sending mail**. The plugin reads
the banner, asks for the extensions with `EHLO`, tries `VRFY` with a harmless
name, runs `STARTTLS` if offered and, only if requested, does an open relay
test. `DATA` is never sent: no message can leave.

## What it checks

- Banner and recognizable software (Postfix, Exim, Sendmail, Exchange,
  OpenSMTPD, qmail, Haraka, MDaemon), with the version when the banner
  declares it.
- `EHLO` extensions: `STARTTLS`, `AUTH` mechanisms (including the historical form
  `AUTH=`), `SIZE`, `VRFY`, and `EXPN` announced. If `EHLO` is refused it
  falls back to `HELO`, without extensions.
- `VRFY postmaster`: `postmaster` exists by RFC 5321 on every mail server,
  so asking for it reveals nothing. 250/251 means that `VRFY` confirms
  accounts; 252 and the 5xx do not.
- `STARTTLS`: TLS version, cipher, subject, issuer, and the certificate's
  expiry, then `EHLO` again for the `AUTH` mechanisms offered on the encrypted
  channel. The certificate is not verified: verification is the job of
  [tls-check](tls-check.md), which however does not do STARTTLS.
- `AUTH PLAIN` or `AUTH LOGIN` offered **before** `STARTTLS`.
- Open relay, only with `test_relay: true`: `MAIL FROM:<relay_from>`,
  `RCPT TO:<relay_to>`, then always `RSET` and `QUIT`. If `RCPT` is accepted the
  server acts as a relay. The test uses the encrypted session if there is one. If the
  TLS handshake fails, the test is repeated on a second cleartext connection.

Command sequence: `EHLO`, `VRFY postmaster`, `STARTTLS`, `EHLO`,
[`MAIL FROM`, `RCPT TO`, `RSET`], `QUIT`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = taken from the `host` port |
| `host_path` | string | — | Field to read the host from if an object arrives as input |
| `port` | integer | 25 | 1–65535. For submission, 587 |
| `helo_name` | string | `checkmate.invalid` | Hostname presented with `EHLO`. For the relay test a real name is advisable: some servers refuse `RCPT` from a non-resolvable HELO, and the test would give a false negative |
| `timeout_ms` | integer | 15000 | Maximum 120000. Covers the whole dialogue, including the second connection |
| `test_relay` | boolean | false | Enables the open relay test |
| `relay_from` | string | — | Sender of the test. Required with `test_relay` |
| `relay_to` | string | — | Recipient of the test: an address **external** to the server, that you control. Required with `test_relay` |

The addresses are validated (`name@domain`, without spaces, `<`, `>`, CR, LF).
Unknown fields and out-of-range values are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to check (string or object, see `host_path`) |
| output `result` | `smtpresult` | `host`, `port`, `banner`, `banner_code`, `software`, `esmtp`, `extensions`, `starttls`, `auth_mechanisms`, `size`, `vrfy_advertised`, `expn_advertised`, `vrfy` (`code`, `text`, `enabled`), `tls` (`ok`, `version`, `cipher`, `cert_not_after`, `cert_days_left`, `cert_subject`, `cert_issuer`, `auth_mechanisms` or `error`), `relay` (`tested`, `open`, `over_tls`, `mail_from_code`, `rcpt_to_code`, `reason`), `complete`, `note` |
| output `findings` | `findings` | `smtp` findings, see below. Absent if the check did not reach the end |

The UI shows a `check`, `value`, `severity` table.

## Findings

Asset: the host. `port` and `protocol` = `tcp`.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `smtp` | `banner` | `info` | Always. Banner and software are in the title and evidence |
| `smtp` | `starttls-missing` | `medium` | `STARTTLS` not announced, refused, or with a failing handshake |
| `smtp` | `auth-cleartext` | `high` | `AUTH PLAIN` or `LOGIN` offered before `STARTTLS`: the passwords travel in cleartext |
| `smtp` | `vrfy-enabled` | `low` | `VRFY postmaster` answers 250 or 251: the server confirms the existence of accounts. The evidence also says whether `EXPN` is announced |
| `smtp` | `open-relay` | `critical` | `RCPT TO` toward `relay_to` accepted (250/251). The evidence reports the codes and the recipient's domain |

The `findings` output is **not** emitted if:

- the banner is not 220 (e.g. `554` for an IP in a blacklist);
- `EHLO` and `HELO` are both refused;
- `test_relay` is on but the test did not conclude. A 4xx response
  (greylisting) to `MAIL` or `RCPT` does not allow saying anything.

In these cases the open findings stay open. With the host unreachable the
node fails with an error.

## Examples

The same examples as the manifest: in the console, the plugin's detail
view lets you apply its config to the node.

### Inbound mail server, without the relay test

```json
{"host": "mail.example.com"}
```

Periodic check of an MX on port 25: banner, `STARTTLS` with TLS version
and days to the certificate's expiry, cleartext `AUTH`, and `VRFY`.
No `MAIL` or `RCPT` is sent. [finding-filter](finding-filter.md)
lets through only what deserves an alert, `notify` delivers it.

```
smtp-check ──findings──▶ finding-filter ──kept──▶ notify
```

### Submission port 587 of mail clients

```json
{"host": "smtp.example.com", "port": 587, "helo_name": "scanner.example.com"}
```

On the port used by clients to send, what matters most is `STARTTLS` and the
`AUTH` mechanisms: if `PLAIN` or `LOGIN` are offered before encryption
the `auth-cleartext` finding is `high`. [risk-score](risk-score.md) orders the
findings, [markdown-report](markdown-report.md) summarizes them.

```
smtp-check ──findings──▶ risk-score ──▶ markdown-report
```

### Open relay test toward an external mailbox

```json
{"host": "198.51.100.25", "helo_name": "scanner.example.org", "test_relay": true,
 "relay_from": "relay-test@example.com", "relay_to": "relay-check@example.org"}
```

Sends `MAIL FROM` and `RCPT TO` toward `relay_to`, then `RSET`: if the
external recipient is accepted the `open-relay` finding is `critical`. The
message never leaves, because `DATA` is not sent. `relay_to` must
be a mailbox **external** to the server under test and controlled by you;
`helo_name` is a real name so the `RCPT` is not refused and yields a
false negative. With greylisting (4xx) the `findings` output stays silent.

```
smtp-check ──findings──▶ markdown-report ──report──▶ notify
```

### All the MX records of a domain

```json
{"host_path": "host"}
```

[dns-mail](dns-mail.md) finds the domain's MX records and puts them in
`result.mx`, a list of `{host, pref}`. `split` with `path: mx` sends them one
at a time, and `smtp-check` reads the name from the `host` field of each.
`collect` gathers the findings of all the mail servers and
[markdown-report](markdown-report.md) makes a single report from them.

```
dns-mail ──result──▶ split (path: mx) ──out──▶ smtp-check ──findings──▶ collect ──▶ markdown-report
```

## Limits

- Only SMTP with explicit `STARTTLS`. Implicit TLS (465, SMTPS) is not
  handled: for that port use [tls-check](tls-check.md).
- A server that offers `AUTH` only to trusted addresses, or that decides the relay
  based on the source address, is seen from the scanner's point of view, not
  that of an external client.
- The relay test says that `RCPT` was accepted. Some servers accept
  everything and refuse after `DATA`, which the plugin never sends: in that case the
  finding is a false positive, to be verified by hand.
- At most 100 lines per response, 2048 bytes per line, 50 extensions.

## Security

- No message can leave: `DATA` is never sent, and after the relay
  test `RSET` and `QUIT` always follow.
- `VRFY` asks only for `postmaster`, which exists by standard: accounts are
  not enumerated.
- Addresses and `helo_name` are validated, and commands with CR or LF refused:
  the configuration cannot inject SMTP commands.
- The connection passes through `netguard`: cloud metadata and link-local are
  always blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1` (to be
  listed in `PLUGIN_ENV_ALLOW`). No other environment variable.

## Related plugins

- [dns-mail](dns-mail.md): the domain's MX, SPF, DMARC, and MTA-STS, and where
  to get the servers to check.
- [tls-check](tls-check.md): for SMTPS on 465 and to verify the certificate's
  chain.
- [dnsbl-check](dnsbl-check.md): whether the server's IP is in a blacklist (a
  `554` banner often says so).
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): to order, filter, and
  fix the findings.
