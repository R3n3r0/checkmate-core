# package-inventory

Category `inventory`, binary `package-inventory` (`plugins/package_inventory`),
subprocess runtime. It needs `dpkg-query` (Debian, Ubuntu) or `apk` (Alpine)
in the environment where the plugin runs.

## What it does

It lists the installed system packages, with name and version. It is the
basis for package vulnerability analysis: knowing which version of which
package is present lets you, downstream, compare it with the known advisories
([osv-lookup](osv-lookup.md)).

It reads the packages of the machine **the plugin runs on**: the scanner
host, or the plugin rootfs if it runs in an isolated rootfs. It does not
query remote systems.

It uses only query commands:

- `dpkg-query -W -f='${Package}\t${Version}\n'`: name and version separated
  by a tab;
- `apk info -v`: `<name>-<version>-r<release>` lines, from which the version
  is derived from the tail (`ca-certificates-bundle-20240705-r0` →
  `ca-certificates-bundle`, `20240705-r0`).

The plugin is read-only: it does not install or remove packages.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `manager` | `auto` \| `dpkg` \| `apk` | `auto` | Package manager. `auto` uses `dpkg-query` if present, otherwise `apk` |
| `filter` | string | — | Keeps only the packages whose name contains the text, case-insensitive |

A manager other than these fails the node, as does the absence of
`dpkg-query` and `apk` with `auto`.

## Inputs and outputs

| Port | Type | Contents |
|---|---|---|
| output `packages` | `inventory` | `{"manager": "dpkg", "packages": [{"name": "openssl", "version": "3.0.15-1~deb12u1"}]}` |
| output `count` | `number` | Number of packages found (after the filter) |

No input. The UI is a table with the columns `name` and `version`.

The `manager` field of the output is used by `osv-lookup` to infer the
ecosystem (`dpkg` → `Debian`, `apk` → `Alpine`).

## Findings

None: the inventory is a datum, not a problem. The findings come from
`osv-lookup`.

## Examples

The same examples as the manifest: in the console, the plugin detail view
lets you apply its config to the node.

### Full inventory for vulnerability research

```json
{"manager": "auto"}
```

It detects the manager on its own and lists everything installed. Connected
to `osv-lookup`, the `packages` output becomes the list of known
vulnerabilities; it is best to state the release (`ecosystem: Debian:12`) and
the host name (`asset`) in `osv-lookup`.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──findings──▶ markdown-report
```

### Only the OpenSSL packages

```json
{"filter": "ssl"}
```

With `ssl`, `openssl` and the libraries `libssl3`, `libssl-dev`... remain.
Useful to quickly check a version after an advisory. The filter looks at the
name of the installed package: `openssl` alone would exclude `libssl3`, which
is where the library lives.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ notify
```

### Alpine image with apk

```json
{"manager": "apk"}
```

Forces `apk` instead of auto-detection, which with both managers present
would choose `dpkg`. The versions come out in the apk form (`3.3.2-r0`) and
`osv-lookup` compares them with the `Alpine` ecosystem (better
`Alpine:v3.20` with the release, stated in `osv-lookup`).

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ finding-filter ──kept──▶ markdown-report
```

## Limits

- Only `dpkg` and `apk`: no `rpm` (RHEL, Fedora, SUSE), Homebrew, language
  packages (pip, npm) or binaries installed by hand. For an application's
  dependencies you can give `osv-lookup` a list from a `csv`.
- It reports the **binary** packages (`libssl3`), not the sources
  (`openssl`): the Debian advisories are per source package, and `osv-lookup`
  does not find the ones with a different name.
- It does not report the architecture or the package state: with `dpkg`, even
  a package that is removed but has its configuration left behind shows up in
  the list.
- In an isolated rootfs it sees the packages of the rootfs, not of the host:
  to inventory the host the plugin must run outside a rootfs.

## Security

- Read-only: no install or removal, and no network.
- It accepts no commands or arguments from the config: `manager` chooses
  between two fixed commands.
- The inventory says what is installed and in which version: it is
  information useful to an attacker too, to be treated as confidential data.

## Related plugins

- [osv-lookup](osv-lookup.md): looks up the vulnerabilities of the listed
  packages.
- [kev-check](kev-check.md), [epss-score](epss-score.md): enrich the
  vulnerabilities with a CVE ID.
- [import-inventory](import-inventory.md): the other inventory plugin, for the
  baseline of expected ports.
