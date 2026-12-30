# repo-scan

Category `scan`, binary `repo-scan` (`plugins/reposcan`), subprocess
runtime. Requires `betterleaks` in the plugin's rootfs (`Requires`);
`opengrep` is needed only with `sast` and is optional. In the Docker image
Betterleaks 1.10.1 is always present, opengrep 1.33.1 with `--build-arg OPENGREP=1`
(about +45 MB), both downloaded with a verified sha256.

```sh
make rootfs NAME=repo-scan CMDS="betterleaks opengrep" DATA=/etc/ssl/certs
```

## What it does

It analyzes a **git repository** and brings out three things:

- the **committed secrets** (tokens, cloud keys, private keys), with the
  rules of [Betterleaks](https://github.com/betterleaks/betterleaks) (MIT,
  from the authors of gitleaks): in the HEAD tree and in the file versions
  of the last `history_depth` commits. A secret removed from the code but
  still present in the history stays a finding: whoever clones the repository
  can still read it, until it is revoked;
- the **SAST** results of [opengrep](https://github.com/opengrep/opengrep)
  (LGPL-2.1, a fork of Semgrep CE), optional (`sast`), with the included
  rules and those mounted by the operator;
- the **packages** from HEAD's lockfiles (package-lock, yarn, pnpm, go.mod,
  requirements, poetry, Pipfile, Cargo, composer, Gemfile, pom.xml, NuGet),
  with the same parser as [lockfile-inventory](lockfile-inventory.md)
  (`plugins/lockfilekit`), on the `packages` output for
  [osv-lookup](osv-lookup.md).

The **clone** is done by the plugin, with go-git: it is a plugin connection like
any other, so it passes through netguard (cloud metadata and link-local always
blocked, private networks with `NETGUARD_BLOCK_PRIVATE=1`), with a cap on the bytes
downloaded (`max_download_mb`). It is shallow (`history_depth` commits), of a
single reference (the default branch, `branch`, or `tag`) and without tags. Nothing
in the repository is executed: go-git has no hooks, filters, or local
configuration, and there is no checkout. The plugin reads the objects and writes into
a 0700 folder of its own `/tmp`, deleted at the end of the execution, only the files
it analyzes:

- the HEAD tree in `files/h/`;
- each distinct version of a file in the earlier commits, once only, in
  `files/v/<n>/`, with the oldest commit (within `history_depth`) that
  contains it.

Symbolic links and submodules never become files; binary files (a null byte
in the first 8000), those over `max_file_kb`, and those in
`exclude_paths` are skipped and counted in `result.skipped`.

**The repository's suppressions do not count**, except with
`honor_suppressions`: the `.gitleaksignore`, `.betterleaksignore`, and
`.semgrepignore` files are not written, and the `gitleaks:allow` and
`nosemgrep` comments are ignored (`--ignore-gitleaks-allow`, `--disable-nosem`).
Whoever writes the code must not be able to turn the check off on their own; the
exceptions are decided with [finding-filter](finding-filter.md) or with
triage.

### SAST rules and licenses

The included rules (`plugins/reposcan/regole/checkmate.yaml`) are **written
for checkmate** and distributed under its license: few, cautious, for
defects recognizable from the syntax (TLS verification disabled in Go,
Python, and Node.js, `yaml.load` without a safe Loader, `shell=True` and `sh -c`
with a non-constant command, dynamic `eval`, `pickle`, MD5 and SHA-1 in
Java). They have `checkmate-*` ids.

The **Semgrep Registry rules are not included and must not be included**: the
Semgrep Rules License v1.0 does not allow distributing them in a commercial
product or SaaS. The opengrep-rules repository has been archived since November
2025. A broader pack, with a suitable license (permissive or AGPL if that works
for the installation), is **mounted in the plugin's rootfs** and pointed to in
`sast_rules_dir`: it is the operator's choice, who verifies its license.
opengrep receives only local files, never a registry name or `auto`.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `repo_url` | string | — | `https://host/path(.git)`. No credentials in the URL, no query or fragment. Empty = from the upstream node |
| `source_path` | string | — | Field to read the URL from if an object arrives as input (without it: the object's `repo_url`) |
| `asset` | string | — | The findings' asset. Empty = the URL without `.git`, like [iac-scan](iac-scan.md) |
| `branch`, `tag` | string | — | At most one. Empty = the default branch |
| `history_depth` | integer | 50 | 1–1000 commits, from the most recent. 1 = HEAD only |
| `secrets` | boolean | true | Secrets with Betterleaks |
| `sast` | boolean | false | SAST with opengrep: without opengrep in the rootfs the node fails with a clear error |
| `packages` | boolean | true | Packages from HEAD's lockfiles |
| `builtin_rules` | boolean | true | The included SAST rules |
| `sast_rules_dir` | string | — | Absolute path, in the plugin's rootfs, of a folder of opengrep rules (`.yaml`, `.yml`, at most 4096 files). Only with `sast` |
| `honor_suppressions` | boolean | false | Honors `.gitleaksignore`, `.betterleaksignore`, `.semgrepignore`, `gitleaks:allow`, and `nosemgrep` |
| `exclude_paths` | list | — | Up to 50 globs on the repository's paths (`*` also matches `/`), e.g. `vendor/*`, `*.min.js` |
| `include_dev` | boolean | false | Keeps the lockfiles' development dependencies |
| `min_severity` | string | — | `low`, `medium`, `high`, `critical` |
| `token_env` | string | — | **Name** of the environment variable with the private repository's token (to be listed in `PLUGIN_ENV_ALLOW`) |
| `token_kind` | string | — | `github` (user `x-access-token`), `gitlab` (`oauth2`) or `basic` (user in `token_user`). Goes with `token_env` |
| `token_user` | string | — | Only with `token_kind` `basic` |
| `token_host` | string | — | Host the token may go to. Empty = that of `repo_url`; required with the source from the upstream node |
| `max_download_mb` | integer | 200 | 1–2048 MiB downloaded by the clone |
| `max_files` | integer | 20000 | 1–100000 files written (HEAD plus versions); beyond that, the rest is not analyzed and `result.warnings` says so |
| `max_file_kb` | integer | 1024 | 1–16384 KiB per file. HEAD's lockfiles go to the inventory up to 32 MiB |
| `max_findings` | integer | 5000 | Maximum 10000. Beyond the cap the `findings` output is not emitted |
| `max_packages` | integer | 10000 | Maximum 50000. Beyond the cap the `packages` output is not emitted |
| `timeout_ms` | integer | 300000 | Maximum 540000, below the node timeout |

Out-of-range values and unknown fields are rejected with an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `source` | `any` | The repository URL: a string, an object with `repo_url`, or the `source_path` field |
| output `result` | `any` | `source`, `asset`, `commit` (HEAD), `branch`/`tag`, `history_commits`, `files` (of HEAD), `versions` (earlier), `skipped` (by reason: `symlink`, `submodule`, `binary`, `too_large`, `excluded`, `suppression_file`, …), `checks` (`secrets`, `sast`, `packages`: `done`, `failed`, `off`), `findings`, `by_severity`, `by_kind`, `packages`, `findings_emitted`, `suppressions_honored`, `warnings` |
| output `issues` | `any` | One line per secret or SAST result: `kind`, `rule`, `file`, `line`, `severity`, `in_head`, `title` (and `masked` for secrets). It is the UI table |
| output `packages` | `inventory` | `{source: "repo-scan", asset, packages, files, dev_skipped}`: each package with `asset`, `name`, `version`, `ecosystem`, `purl`, `file`, `origin` (`repo`), `dev`. The lockfile-inventory shape, for [osv-lookup](osv-lookup.md) |
| output `findings` | `findings` | `code-secret` and `sast` findings, see below |

The node **fails** if the clone does not succeed (host refused by netguard,
wrong token, over `max_download_mb`, timeout): no output, the
findings of earlier runs stay open. If a check fails after the
clone (Betterleaks or opengrep with an error), the node succeeds but **does not emit
`findings`**: `checks` says which check failed and why, and the open
findings are not resolved for a check that did not happen. With `secrets` and
`sast` both off the `findings` output is never present.

## Findings

Asset: the repository URL without `.git` and trailing slash
(`https://github.com/example/shop`), like iac-scan, or `asset` from the
config. Findings have no port.

| Kind | Key | Severity | Meaning |
|---|---|---|---|
| `code-secret` | `<rule>/<file>/<fingerprint>` (`secretmask`) | high if the secret is in HEAD, medium if it is only in the recent history | A committed secret. Evidence: `masked`, `hash`, `ruleset` (`betterleaks`), `ruleset_version`, `mask_version`, `rule`, `file`, `in_head`, `commit`, `start_line`, `end_line`, `occurrences` (versions where it appears), `context` (the line with the masked secret), `description` |
| `sast` | `<rule>/<file>/<fingerprint of the lines>` | `ERROR` high, `WARNING` medium, `INFO` low (and opengrep's `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) | A result from a rule. The fingerprint is sha256[:12] of the matched lines (at most 10) with normalized whitespace: moving or reindenting the code does not create a new finding, modifying it does. Evidence: `rule`, `file`, `start_line`, `end_line`, `snippet_hash`, `rule_source` (`builtin`, `operator`), `cwe`, `owasp`, `confidence`, `commit`. Never the code |

The same secret in the same file, in HEAD and in earlier versions, is a
single finding, with the line and commit of HEAD. The fingerprint is that of
`plugins/secretmask`: the same as [js-secrets](js-secrets.md) for the
same secret in the public bundle, and the `secret-in-production` rule of
[finding-correlate](finding-correlate.md) ties them into a critical issue.

The id of the SAST rules in the Key is the one written in the rule: opengrep
prepends the path of the rules file, which the plugin strips, so that
moving the mount does not change the findings.

Examples: `github-pat/.env/da6666163a06`,
`checkmate-python-yaml-unsafe-load/src/app.py/118300808fa1`.

## Examples

The same examples as the manifest: in the console, the plugin's detail
view lets you apply its config to the node.

### Secrets in the repository and in the public bundle

```json
{"repo_url": "https://github.com/example/shop", "history_depth": 50}
```

repo-scan looks for secrets in the last 50 commits of the repository and
[js-secrets](js-secrets.md) in the site's JavaScript.
[finding-correlate](finding-correlate.md) ties the same secret (same
fingerprint) found in both with the `secret-in-production` rule:
it reached production, and [notify](notify.md) alerts right away.

```
repo-scan ──findings──▶ finding-correlate ──findings──▶ notify
js-secrets ──findings──▶ finding-correlate.findings_b
```

### A private repository's dependencies toward osv-lookup

```json
{"repo_url": "https://gitlab.example.com/platform/api.git", "branch": "main", "secrets": false, "token_env": "GITLAB_REPO_TOKEN", "token_kind": "gitlab"}
```

The token comes from the `GITLAB_REPO_TOKEN` variable (to be listed in
`PLUGIN_ENV_ALLOW`) and goes only to `gitlab.example.com`, as user `oauth2`.
Only HEAD's lockfiles: the `packages` output goes to
[osv-lookup](osv-lookup.md) and [vuln-priority-intel](vuln-priority-intel.md)
decides the priority. From there [remediation-pr](remediation-pr.md) can propose
the bump after an approval.

```
repo-scan ──packages──▶ osv-lookup ──findings──▶ vuln-priority-intel
```

### SAST with the operator's mounted rules

```json
{"repo_url": "https://github.com/example/api", "sast": true, "sast_rules_dir": "/opt/rules", "min_severity": "medium", "exclude_paths": ["vendor/*", "*.min.js"], "history_depth": 1}
```

With opengrep in the image (`--build-arg OPENGREP=1`) and a rules pack
with a suitable license mounted in `/opt/rules` of the plugin's rootfs, in addition
to the included rules. The medium and higher results remain, outside
`vendor/` and the minified files; [finding-filter](finding-filter.md) removes
the exceptions and [github-issue](github-issue.md) opens the issues.

```
repo-scan ──findings──▶ finding-filter ──kept──▶ github-issue
```

### A list of repositories from a CSV

```json
{"source_path": "repo", "history_depth": 20, "timeout_ms": 240000}
```

A [csv](csv.md) node with a `repo` column runs the node once per
repository; [collect](collect.md) gathers the findings into a single report.
Without `token_env` it works only with public repositories; with the token it also
needs `token_host`.

```
csv (repo) ──out──▶ repo-scan ──findings──▶ collect ──▶ markdown-report
```

## Limits

- go-git does not support partial clone (`--filter=blob:limit`): the clone is
  shallow and the cap is on the bytes downloaded. A repository with many large
  binaries in the recent history reaches `max_download_mb` quickly: lower
  `history_depth`.
- The history is limited to `history_depth` commits on the chosen reference: an
  older secret, or one only in another branch, is not seen. A secret
  present in a version beyond the limit and then removed shows as resolved,
  but stays valid until it is revoked.
- The earlier versions are the files of each commit's tree, not the
  diffs: a secret added and removed between two commits inside the limit is seen;
  the line is that of the file's version.
- SAST only on HEAD, and only with the included rules (few) or mounted ones. No
  inter-file analysis or opengrep Pro taint.
- Betterleaks does not read archives or encoded content beyond what it does on
  its own (`--max-archive-depth 0`): a secret in a committed zip is not
  seen. Binary files are skipped.
- A lockfile that is not parsed is a warning, not an error; unresolved
  versions (pom properties, ranges) do not go to osv-lookup.

## Security

- **Secret-host binding**: the token goes only to the repository's host; `github.com` and `gitlab.com` are always allowed. The variable must be bound to the host in `PLUGIN_SECRET_HOSTS` (`NAME@host`, see [SECURITY](../SECURITY.md#legame-segreto-host)): without the binding the secret does not leave and the node fails.
- No arbitrary argument reaches the command lines: typed
  options, the paths are those of the run's folder, and the target is
  always after `--`. Betterleaks runs **without `--validation`**: no
  call to the providers' APIs with the found secret. Neither Betterleaks nor
  opengrep loads configuration from the repository (`--config` only with the
  plugin's files, never `--unsafe-auto-load-config`).
- The two tools must not do networking: they run with `HTTP_PROXY` and
  `HTTPS_PROXY` toward a closed port on 127.0.0.1, without the environment's
  `*_TOKEN`, `BETTERLEAKS_*`, `GITLEAKS_*`, `SEMGREP_*`, and `OPENGREP_*`
  variables, with `HOME` and `TMPDIR` in the run's folder and opengrep's version
  check off.
- The **secret never leaves the process**: Betterleaks reports it in
  plain text on stdout, the plugin computes its fingerprint and masks it
  (`secretmask.Evidenza`, `secretmask.Redigi` for the context), and does not
  write it in Key, title, evidence, result, log, or errors. The tools' errors
  report only the first line of stderr. The tests verify it
  with `secretmask.Trapela`.
- The repository's token reaches go-git as HTTP authentication, never in
  a URL or in argv; it goes only to the host of `token_host` (or of `repo_url`), and
  is stripped from error messages.
- Commit author and email are not read or reported: the evidence has
  only the commit SHA.
- The clone cannot leave the run's folder: names with `..`, `.git`, with
  slashes or null bytes in the trees are rejected, files are created with
  `O_EXCL` and 0600 permissions.

## Related plugins

- [js-secrets](js-secrets.md) and [finding-correlate](finding-correlate.md):
  the same secret in the public bundle and in the repository
  (`secret-in-production`).
- [iac-scan](iac-scan.md): the infrastructure-as-code configurations
  of the same repository, with the same asset.
- [lockfile-inventory](lockfile-inventory.md): the same lockfile parser,
  from a URL or from a mount.
- [osv-lookup](osv-lookup.md), [kev-check](kev-check.md),
  [vuln-priority-intel](vuln-priority-intel.md): the package
  vulnerabilities.
- [remediation-pr](remediation-pr.md): the bump PR, after
  [approval-gate](approval-gate.md).
- [sarif-export](sarif-export.md), [github-issue](github-issue.md):
  the results in code scanning or in issues.
