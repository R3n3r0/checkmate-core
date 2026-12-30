# ftp-check

Category `scan`, binary `ftp-check` (`plugins/ftpcheck`), subprocess
runtime. It needs no system commands: the FTP protocol is implemented inside
the plugin, so a base rootfs is enough.

Checks an FTP server: banner, anonymous login and `AUTH TLS` support
(explicit FTPS, RFC 4217). It tells you whether an FTP server lets anyone in
without credentials and whether passwords and files travel in the clear.

If anonymous login succeeds, the plugin only runs `PWD` and a `LIST` of the
initial directory, reading at most 50 entries. It downloads nothing, writes
nothing and never changes directory. `RETR`, `STOR`, `DELE`, `MKD`, `CWD`,
`PORT` and the like are never sent.

## What it checks

- Banner, including multi-line ones (`220-` … `220 `). A `120` ("ready in n
  minutes") is followed by the real greeting.
- `FEAT`: the advertised features. If they list `AUTH TLS` (or `AUTH SSL`),
  support is confirmed.
- Anonymous login: `USER anonymous`, then `PASS` with the configured address.
  230 (or 202) means the login succeeded; 530, 332 and the other 5xx codes
  mean it was refused.
- On a successful login: `PWD`, then `EPSV` (or `PASV`) and `LIST`.
- If `FEAT` says nothing about `AUTH TLS`, the plugin requests it on a
  dedicated connection and closes it right after the reply: after a `234` the
  server waits for the handshake, and the session is no longer usable. The
  handshake is not performed.

The data connection goes **to the address of the control connection**. The
address declared in the `PASV` reply is ignored and only its port is used. A
hostile server therefore cannot redirect the connection to another host (FTP
bounce).

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = taken from the `host` port |
| `host_path` | string | — | Field to read the host from when an object arrives on the input |
| `port` | integer | 21 | 1–65535 |
| `timeout_ms` | integer | 15000 | Maximum 120000. Covers the whole check, including every connection |
| `anonymous_password` | string | `checkmate@example.com` | Address sent with `PASS`. Validated as an email address (`name@domain`, no spaces or newlines) |
| `skip_list` | boolean | false | On a successful login it skips `PWD` and `LIST` |

Unknown fields and out-of-range values are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to check (string or object, see `host_path`) |
| output `result` | `ftpresult` | `host`, `port`, `banner`, `banner_code`, `features`, `auth_tls` (`yes`/`no`/`unknown`), `auth_tls_source` (`feat`/`auth`), `anonymous` (`yes`/`no`/`unknown`), `user_code`, `pass_code`, `pwd`, `entries` (at most 50 `LIST` lines), `entries_truncated`, `list_error`, `complete`, `note` |
| output `findings` | `findings` | `ftp` finding, see below. Absent if the check did not run to the end |

The UI shows a `check`, `value`, `severity` table.

## Finding

Asset: the host. `port` and `protocol` = `tcp`.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `ftp` | `banner` | `info` | Always. The banner is in the title and evidence: compare it with known CVEs |
| `ftp` | `anonymous-login` | `high` | `USER anonymous` / `PASS` accepted. The evidence reports the codes and the directory, not the file list, which changes from one run to the next |
| `ftp` | `cleartext-only` | `medium` | `AUTH TLS` not supported (5xx): credentials and files travel in the clear |

The `findings` output is **not** emitted if the banner is not 220 (e.g. `421`
too many users), or if the outcome of the anonymous login or of `AUTH TLS` is
uncertain (4xx replies, dropped connection): a partial list would close
findings that might still be true. If the host is unreachable the node fails
with an error.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply their config to the node.

### Anonymous login on an FTP server

```json
{"host": "ftp.example.com"}
```

A periodic check on port 21 with the default values. If the server accepts
`anonymous` the finding is `high` and `result` reports the initial directory
and up to 50 entries; without `AUTH TLS` you also get `cleartext-only`
(`medium`). [finding-filter](finding-filter.md) lets through only what
deserves an alert, and `notify` delivers it.

```
ftp-check ──findings──▶ finding-filter ──kept──▶ notify
```

### FTP on an alternate port, without listing files

```json
{"host": "192.0.2.40", "port": 2121, "skip_list": true}
```

For a server on a port other than 21, when you do not want the plugin to list
the directory even if anonymous login succeeds: the `anonymous-login` finding
still arrives, with no file names in the result.
[risk-score](risk-score.md) ranks the findings and
[remediation-advisor](remediation-advisor.md) suggests how to close anonymous
access.

```
ftp-check ──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### FTP servers from a list

```json
{"host_path": "host", "timeout_ms": 10000, "anonymous_password": "security@example.com"}
```

A [csv](../PLUGINS.md) node with a `host` column iterates row by row, so
`ftp-check` runs once per server. `anonymous_password` is the address that
shows up in the server logs: with an address from your team, whoever runs the
server recognizes the scan. `collect` gathers the results and
[markdown-report](markdown-report.md) turns them into a single report.

```
csv (host) ──out──▶ ftp-check ──findings──▶ collect ──▶ markdown-report
```

## Limits

- Only FTP with explicit `AUTH TLS`: implicit FTPS (990) is not handled. For
  that port use [tls-check](tls-check.md).
- `AUTH TLS` support is inferred from `FEAT` or from the `234`. The plugin
  does not verify that the handshake succeeds, nor that the server *enforces*
  TLS before login.
- No write test. An anonymous access that allows uploads is more serious than
  the finding says: it must be checked by hand.
- At most 50 `LIST` entries, 64 KiB of data, 200 lines per reply, 2048 bytes
  per line. The wait for the `226` after the `LIST` is capped at 3 seconds.

## Security

- Read-only commands: `FEAT`, anonymous `USER`/`PASS`, `PWD`, `EPSV`/`PASV`,
  `LIST`, `AUTH TLS`, `QUIT`. Never downloads, uploads, deletions or directory
  changes.
- The data connection always goes to the address of the control server: no
  FTP bounce to other hosts.
- Commands containing CR or LF are rejected: the anonymous password cannot
  append commands.
- Every connection, including the data one, passes through `netguard`: cloud
  metadata and link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1` (to be listed in `PLUGIN_ENV_ALLOW`). No other
  environment variable.

## Related plugins

- [port-scan](port-scan.md), [banner-grab](banner-grab.md): to find FTP
  servers and read the banner alongside the other services.
- [cve-lookup](cve-lookup.md): to compare the server version with known CVEs.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): to rank, filter and
  remediate the findings.
