# ssh-host-inventory

Category `inventory`, binary `ssh-host-inventory` (`plugins/sshhostinventory`),
subprocess runtime. It needs no system commands: the SSH client is in the
binary (golang.org/x/crypto/ssh, BSD-3) and a base rootfs is enough.

## What it does

Logs into a Linux host over SSH with a **read-only** account provided by the
operator and runs a **fixed list** of query commands:

| Check (`checks`) | Commands | What it gathers |
|---|---|---|
| always | `cat /etc/os-release` (or `/usr/lib/os-release`), `uname -snrm` | Distribution, release, kernel, hostname, architecture |
| `packages` | `dpkg-query -W`, `rpm -qa --qf`, `cat /lib/apk/db/installed` | Installed packages with version, source package and architecture |
| `listening` | `ss -H -tuln`; if missing, `cat /proc/net/{tcp,tcp6,udp,udp6}` | Listening sockets |
| `updates` | `apt-get -s upgrade`, `dnf`/`yum -q -C --security check-update`, `zypper --no-refresh patch-check` | Pending updates and how many are security ones |
| `reboot` | `test -e /var/run/reboot-required`, `needs-restarting -r`, `zypper needs-rebooting` | Reboot required |
| `sshd` | `sudo -n sshd -T` (only with `sudo: true`) | Effective sshd configuration |

Each command runs in its own session, with `LC_ALL=C`, an output cap (32 MiB
for packages, 1 MiB for the rest) and a timeout. No command writes to the
system: `apt-get -s` simulates, `dnf -C` and `zypper --no-refresh` use the
metadata cache without refreshing it.

**The config chooses which checks to run, never what to execute.** A
"command" field would turn anyone who can edit a workflow into a user with a
shell on every host in the inventory.

The release is compared against [endoflife.date](https://endoflife.date)
(library `plugins/eol`, with a cache and an embedded table) for Debian,
Ubuntu, RHEL, CentOS, Rocky, AlmaLinux, Oracle Linux, Amazon Linux, Fedora,
Alpine, SLES and openSUSE Leap. Only the `ID` from os-release counts, not
`ID_LIKE`: a derivative (Linux Mint) has its own cycles and is left without a
verdict.

The package inventory comes out in the shape of
[package-inventory](package-inventory.md), with the release's **OSV
ecosystem** on each row (`Debian:12`, `Ubuntu:22.04:LTS`, `Alpine:v3.20`,
`Rocky Linux:9`, `AlmaLinux:9`, `SUSE:Linux Enterprise Server 15 SP6`,
`openSUSE:Leap 15.6`) and, by default, the name and version of the **source
package**, that is the ones OSV uses to index distributions: `libssl3`
becomes `openssl`. [osv-lookup](osv-lookup.md) reads it without
configuration, and for the first time an rpm estate too gets its
vulnerabilities.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `host` | string | — | IP or hostname. Empty = taken from the `host` port |
| `host_path` | string | — | Field to read the host from if an object arrives on the input |
| `port` | integer | 22 | SSH port |
| `user` | string | — | **Required.** Account dedicated to the inventory |
| `password_env` | string | — | Name of the environment variable holding the password |
| `private_key_env` | string | — | Name of the variable holding the private key (PEM or OpenSSH) |
| `passphrase_env` | string | — | Name of the variable holding the key passphrase |
| `known_hosts` | string | — | known_hosts lines with the expected keys (hashed too, with `@revoked`) |
| `host_key_fingerprints` | list | — | Accepted `SHA256:...` fingerprints (`ssh-keygen -lf`) |
| `checks` | list | all except `sshd` | `packages`, `listening`, `updates`, `reboot`, `sshd` |
| `sudo` | boolean | false | Allows only `sudo -n sshd -T`; required for `sshd` |
| `osv_names` | string | `source` | `source` (source package) or `binary` |
| `max_packages` | integer | 20000 | Cap on inventory rows, maximum 100000 |
| `skip_eol` | boolean | false | Does not compare the release against endoflife.date |
| `eol_source` | string | `online` | `online`: endoflife.date via netguard, with the embedded table if it does not answer within 10 seconds. `embedded`: the table only |
| `timeout_ms` | integer | 15000 | Connection and handshake, maximum 60000 |
| `command_timeout_ms` | integer | 60000 | Per command, maximum 300000 |

You need at least one of `password_env` and `private_key_env`, and at least
one of `known_hosts` and `host_key_fingerprints`. The `*_env` fields hold the
**name** of the variable, which must also be listed in `PLUGIN_ENV_ALLOW`; a
value that does not have the shape of a name is rejected, so as not to write a
password into the config by mistake. Out-of-range values and unknown fields
are rejected.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `host` | `any` | Host to inventory: string, object with `host_path` or with a `host` field; one per iteration downstream of [split](split.md) or [csv](csv.md) |
| output `packages` | `inventory` | `asset`, `manager`, `ecosystem`, `names`, `truncated` and `packages`: rows of `name`, `version`, `ecosystem`, `binary`, `arch` |
| output `listening` | `portlist` | Listening TCP ports outside loopback, sorted: the shape of `open_ports` from [port-scan](port-scan.md) |
| output `facts` | `any` | `os`, `eol`, `packages` (count), `listening` (all sockets), `updates`, `reboot_required`, `sshd` (the relevant directives), `checks` (status of each check: `ok`, `error`, `n/a`, `off`), `warnings` |
| output `findings` | `findings` | `host-config` and `os-eol` findings |

`packages` and `listening` are missing if their check is not enabled or
failed. A failed connection, host-key verification or authentication makes
the node fail.

## Findings

Asset: the host as given.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `os-eol` | `os-eol/<slug>/<cycle>` | `medium`; `high` if out of support for more than a year and without extended support | Release out of ordinary support according to endoflife.date (`os-eol/debian/10`, `os-eol/centos/7`). `evidence.extended_only` says whether there is still paid support (ELTS, ESM) |
| `host-config` | `security-updates-pending` | `medium` | Security updates not installed. The counts and the first 50 packages are in evidence, not in the title |
| `host-config` | `reboot-required` | `low` | Updates installed, awaiting a reboot |
| `host-config` | `sshd/permit-root-login` | `medium` | `PermitRootLogin yes` |
| `host-config` | `sshd/permit-empty-passwords` | `high` | `PermitEmptyPasswords yes` |
| `host-config` | `sshd/password-authentication` | `low` | `PasswordAuthentication yes` |
| `host-config` | `sshd/hostbased-authentication` | `medium` | `HostbasedAuthentication yes` |
| `host-config` | `sshd/x11-forwarding` | `low` | `X11Forwarding yes` |
| `host-config` | `sshd/max-auth-tries` | `low` | `MaxAuthTries` over 6 |

Apt counts as security updates those coming from a `*-security` origin; dnf
and yum those from `--security`; zypper the patches in the security category.

The `findings` output is **not** emitted if an active check that produces
findings has no certain verdict: release not read, EOL source unreadable,
updates, reboot or sshd command failed or timed out. The reason is in
`facts.warnings`. A check that does not apply to the host (apk does not
distinguish security updates, `needs-restarting` not installed, a
distribution not covered by endoflife.date) is instead a stable verdict: the
findings are emitted and the table says why that check is missing.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Package vulnerabilities on a Debian server

```json
{"host": "web01.example.com", "user": "inventory", "private_key_env": "INVENTORY_SSH_KEY",
 "known_hosts": "web01.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9mJwjrTzgD6zEii7xtoqab8UqCDXk9SMKU5UllFOqA"}
```

The `packages` output carries the `Debian:12` ecosystem and the source names:
[osv-lookup](osv-lookup.md) looks up the vulnerabilities,
[kev-check](kev-check.md) and [risk-score](risk-score.md) rank them,
[jira-ticket](jira-ticket.md) opens the tickets.

```
ssh-host-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──▶ risk-score ──▶ jira-ticket
```

### Listening ports against those seen from outside

```json
{"user": "inventory", "password_env": "INVENTORY_SSH_PASSWORD",
 "host_key_fingerprints": ["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"], "checks": ["listening"]}
```

[expect](expect.md) compares the `listening` output with `open_ports` from
[port-scan](port-scan.md): a listening port that port-scan does not see is
filtered by the firewall, one that port-scan sees and the host does not is
another host or a NAT. [alert](alert.md) warns when the comparison changes.

```
port-scan ──result──▶ ssh-host-inventory ──listening──▶ expect ◀──open_ports── port-scan
                                                            └──▶ alert
```

### Linux estate hygiene with sshd -T

```json
{"host_path": "host", "user": "inventory", "private_key_env": "INVENTORY_SSH_KEY",
 "known_hosts": "*.corp.example ssh-ed25519 AAAA...", "sudo": true,
 "checks": ["updates", "reboot", "sshd"], "eol_source": "embedded"}
```

A [csv](csv.md) with a `host` column runs the node once per server. The user
must be able to launch **only** `sshd -T` without a password:

```
# /etc/sudoers.d/inventory
inventory ALL=(root) NOPASSWD: /usr/sbin/sshd -T
```

[collect](collect.md) reunites pending updates, reboots and weak sshd
configurations, [remediation-advisor](remediation-advisor.md) proposes the
steps and [markdown-report](markdown-report.md) gathers them.

```
csv (host) ──out──▶ ssh-host-inventory ──findings──▶ collect ──▶ remediation-advisor ──▶ markdown-report
```

## Limits

- Linux only, with dpkg, rpm or apk. Other distributions have release,
  sockets and EOL (if covered) but no packages, updates or reboot.
- Pending updates depend on the metadata already present on the host: the
  plugin does not run `apt-get update` or `dnf makecache`, which write. A
  host with stale indexes underestimates.
- Red Hat Enterprise Linux has no OSV ecosystem derivable from os-release
  (OSV also wants the repository): the rows come out without `ecosystem` and
  osv-lookup skips them, unless it is told so in its config. Rocky and
  AlmaLinux do.
- `needs-restarting` requires dnf-utils or yum-utils: without them, the
  reboot status of a RHEL host cannot be assessed.
- `sshd -T` requires root; without `sudo` the check is not done. The plugin
  uses `sudo -n`: a rule that asks for a password makes the check fail, it
  does not wait.
- `/proc/net` does not say which process is listening; nor does `ss` without
  root.
- The inventory is the host's, not that of the containers running on it: for
  images there is [container-scan](container-scan.md).

## Security

- **Secret-host binding**: the password goes only to the bound hosts (for a fleet, `NAME@*.corp.example.com` or `NAME@10.0.0.0/8`); the private key and passphrase do not travel, because the server receives only a signature. The variable must be bound to the host in `PLUGIN_SECRET_HOSTS` (`NAME@host`, see [SECURITY](../SECURITY.md#legame-segreto-host)): without a binding the secret does not leave and the node fails.
- **Host key required**, from known_hosts or from fingerprints: no trust on
  first connection (TOFU). The negotiation is restricted to the key types
  known for the host, so a new ed25519 key does not error out a known_hosts
  with RSA only. A different or revoked key stops the node before
  authentication, and the error reports the fingerprint seen (public) for
  comparison.
- **No command from the config**: the list is in the binary, and the tests
  verify it. The only privileged command is `sudo -n sshd -T`, and it runs
  only with `sudo: true`.
- Secrets arrive only from environment variables whose name is in the config:
  they never appear in results, findings, logs or errors. keyboard-interactive
  answers only the password prompt: OTPs and password changes get no answer.
- Command output comes from the host and is treated as hostile: size caps,
  control characters stripped, fields truncated. stderr is discarded.
- Every connection goes through `netguard.Dialer`: cloud metadata and
  link-local are always blocked, private networks with
  `NETGUARD_BLOCK_PRIVATE=1`. With `eol_source: online` the request to
  endoflife.date also goes through netguard.
- Recommended account: a dedicated user, without administration privileges,
  with the single `sshd -T` sudoers rule if needed. None of the inventory
  commands requires root.

## Related plugins

- [osv-lookup](osv-lookup.md), [kev-check](kev-check.md),
  [vuln-priority-intel](vuln-priority-intel.md): package vulnerabilities and
  their priority.
- [package-inventory](package-inventory.md): the same inventory, but of the
  machine where checkmate runs.
- [port-scan](port-scan.md), [expect](expect.md): comparison between the
  listening ports and the reachable ones.
- [ssh-audit](ssh-audit.md): the algorithms offered by sshd, seen from
  outside and without credentials.
- [smb-audit](smb-audit.md), [ad-ldap-audit](ad-ldap-audit.md): `os-eol` for
  Windows with the same Key shape.
- [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md): framework checks and
  remediation steps for `host-config` and `os-eol`.
