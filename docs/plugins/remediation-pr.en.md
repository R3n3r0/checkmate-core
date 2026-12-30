# remediation-pr

Category `alert`, binary `remediation-pr` (`plugins/remediationpr`),
subprocess runtime, pure Go: no external tools.

Proposes fixes as **draft pull requests** on GitHub (including
Enterprise Server) or **draft merge requests** on GitLab. It never
merges: the PR is reviewed and merged by whoever maintains the repository.

The node does **not** emit a `findings` output: the host attributes findings to
the node that emits them, and a node that delivers must not be able to resolve
them. The finding is resolved when the upstream scanner no longer finds it, after
the merge.

## What it does

It works in **two stages**, separated by [approval-gate](approval-gate.md):

1. **`dry_run`** (the default). It reads the findings on the `findings` port, reads
   the files from the target branch, and computes the **plan**: each PR with its
   branch, file, and the exact lines to change (before and after). It writes
   nothing. The plan comes out on `plan`, only if there is at least one PR to open.
2. **`apply`**. A second node receives the plan on the `plan` port and opens
   exactly those PRs, without recomputing them: what gets opened is what a
   person saw and approved.

The `plan` port has **`RequiresApproval`** (see
[02-contract](../plugin-dev/02-contract.md)): on that port the host accepts
only what comes out of approval-gate's `approved` output. A workflow
that connects it directly to the dry run, or to the gate's `pending` or `rejected`
output, is rejected at creation time; and a value on the port that did not
pass through the gate in the same run (for example from `POST
/api/plugins/execute` or from an agent) is rejected before the
plugin is started. The guarantee is the host's, not the plugin's.

Fixes are of two kinds:

- **Dependency bump** for the `package-vuln` findings from
  [osv-lookup](osv-lookup.md) (from [repo-scan](repo-scan.md) or
  [lockfile-inventory](lockfile-inventory.md)) in the `go.mod`,
  `package.json`, `requirements*.txt`, and `pom.xml` manifests. For each
  vulnerability it takes the lowest fixed version above the installed one and in
  the same branch, then the highest among these: **patch and minor only** (with
  major 0 even a minor is a break, as in semver). Pre-releases
  don't count. Vulnerabilities that would require a major stay listed in the PR as
  open. The package must be declared in the manifest: a transitive dependency is
  fixed by updating whoever requires it, and the node says so.
- **Infrastructure-as-code patch** for the `iac-misconfig` findings
  from [iac-scan](iac-scan.md), from a small set of **reviewed
  templates** (`plugins/remediationpr/modelli.json`): privileged container
  (`KSV-0017`), `allowPrivilegeEscalation` (`KSV-0001`), the
  four flags of the S3 public access block (`AWS-0086`, `0087`,
  `0091`, `0093`). Each template changes a single line, which must have
  exactly the expected form and sit among the lines that trivy points to for the
  finding. If the misconfiguration comes from a missing attribute (the
  most frequent case) the template does not apply and the fix stays
  manual: the node does not invent YAML or HCL.

**Lockfiles are not regenerated**: without the package manager it cannot be done
reliably. The CI (or a person) does it before the merge, and the PR
declares it with the command to use (`go mod tidy`, `npm install`, ...).

The **branch** derives from the content of the fix:
`<branch_prefix><package or template>-<id>`, with `id` = sha256[:12] of
provider, host, repository, target branch, file, and lines. The same
fix always has the same branch: if it already exists, the PR is not
re-proposed (`exists`), neither in dry run nor in apply.

The plan carries a **digest** sha256 of its content, and each PR an `id`
derived from its lines: a plan modified after the dry run (by hand, or by
a node in between) is rejected. In apply the file is re-read from the target
branch: if one of the plan's lines is no longer the same, the PR is not
opened (`skipped`, "re-run the dry run"). The write uses the sha of the blob
(GitHub) or the latest commit (GitLab) read at that moment, so that a
commit that arrived in the meantime makes the write fail instead of being
overwritten.

On GitHub: branch from `git/refs`, a commit with the contents API, the PR with
`draft: true`, the labels. On GitLab: a commit with `start_branch` (which
creates the branch) and the merge request with the `Draft:` prefix and
`remove_source_branch`. If opening the PR fails after the branch is created,
the branch is removed, so it does not block the next run.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `mode` | string | `dry_run` | `dry_run` or `apply` |
| `provider` | string | — | Required. `github` or `gitlab` |
| `base_url` | string | `https://api.github.com` or `https://gitlab.com/api/v4` | Enterprise Server: `https://github.azienda.it/api/v3`. Only `https://` (except with `allow_insecure_http`); the host must be in `REMEDIATION_PR_ALLOWED_HOSTS` if the list is set |
| `repo` | string | — | Required. `owner/name` on GitHub, `group/…/project` (up to 10 levels) on GitLab |
| `base_branch` | string | — | Target branch. Empty = the repository's default branch, read in dry run and fixed in the plan |
| `token_env` | string | — | Required. **Name** of the environment variable with the token (to be listed in `PLUGIN_ENV_ALLOW`), never the value |
| `manifests` | list | `go.mod`, `package.json`, `requirements.txt`, `pom.xml` | Up to 20 paths in the repository, relative and without `..` |
| `iac_templates` | boolean | true | IaC patch from the reviewed templates |
| `asset` | string | — | Glob on the findings' asset. Empty = only the findings whose asset is the repository URL (`https://…/<repo>`, with or without `.git`) |
| `min_severity` | severity | `medium` | |
| `max_prs` | integer | 5 | Maximum 20. PRs per execution, in dry run and in apply |
| `branch_prefix` | string | `checkmate/fix-` | Letters, digits, `.`, `_`, `/`, `-`, at most 40 characters |
| `labels` | list | — | Up to 10 labels, ≤ 50 characters, without commas |
| `allow_insecure_http` | boolean | false | Lab only |
| `ca_file`, `server_name`, `insecure_skip_verify` | | | As in [jira-ticket](jira-ticket.md#configurazione), for a server with an internal CA |
| `retries` | integer | 2 | Maximum 5. Retries on 429 and 5xx (writes only on 429, 503, or if the request never left) |
| `timeout_ms` | integer | 120000 | Maximum 300000 |

Out-of-range values and unknown fields are rejected with an error.

Operator variables (to be listed in `PLUGIN_ENV_ALLOW`):

| Variable | Effect |
|---|---|
| `REMEDIATION_PR_ALLOWED_REPOS` | Comma-separated list of repositories (`owner/name` or `host/owner/name`). **Required in apply**: without it, the node does not write. The token is fine-grained, but the list prevents a workflow from using it on another repository it can reach |
| `REMEDIATION_PR_ALLOWED_HOSTS` | List of hosts allowed for `base_url` |

The token is also needed in dry run, to read the files. On GitHub a
fine-grained token limited to the repository with *Contents* and *Pull requests*
write access is enough (read-only for dry run alone); on GitLab a project
access token with `api`.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `findings` | `findings` | Only in `dry_run`: the `package-vuln` and `iac-misconfig` findings to fix. Other kinds and finding-events' `resolved` findings are ignored |
| input `plan` | `any`, **`RequiresApproval`** | Only in `apply`: the dry run's plan, from approval-gate's `approved` output |
| output `plan` | `any` | Only in dry run and only with at least one PR: `format`, `provider`, `base_url`, `repo`, `base_branch`, `summary` (one line per PR, for the approver), `digest`, `items` (per PR: `id`, `type` `dependency-bump` or `iac-template`, `branch`, `file`, `title`, `changes` with `line`, `before`, `after`, and `ecosystem`, `package`, `from`, `to`, `fixes`, `still_open` or `template`, `checks`, `description`; `findings` with the fingerprints) |
| output `prs` | `any` | One line per PR: `action` (`planned`, `opened`, `exists`, `skipped`, `error`), `id`, `branch`, `file`, `title`, `number`, `url`, `reason` |
| output `summary` | `any` | `mode`, `provider`, `repository`, `actions` (counts), `plan_digest`, `warnings` (findings of other assets, below threshold, without a fixed version or without a template) |

Using the same port for the wrong data is an error: `plan` in dry run,
`findings` in apply. In apply the node **fails** only if no PR
opens and at least one errors; otherwise the errors stay in the `prs`
lines.

## Findings

None: the node does not emit `findings`.

## Examples

The same examples as the manifest: in the console, the plugin's detail
view lets you apply its config to the node.

### Plan of bumps from lockfile vulnerabilities

```json
{"provider": "github", "repo": "example/shop", "token_env": "REMEDIATION_PR_TOKEN", "min_severity": "high", "max_prs": 3}
```

[repo-scan](repo-scan.md) reads the repository's lockfiles,
[osv-lookup](osv-lookup.md) finds the vulnerabilities, and remediation-pr in
dry run computes the manifest bump PRs, without writing. The plan goes to
[approval-gate](approval-gate.md), which sends the request with
[notify](notify.md).

```
repo-scan ──packages──▶ osv-lookup ──findings──▶ remediation-pr (dry_run) ──plan──▶ approval-gate.in
                                                                        approval-gate ──pending──▶ notify
```

### Opening the approved PRs

```json
{"mode": "apply", "provider": "github", "repo": "example/shop", "token_env": "REMEDIATION_PR_TOKEN", "max_prs": 3, "labels": ["security", "dependencies"]}
```

The second node receives on the `plan` port only what comes out of `approved` and
opens the plan's draft PRs, with the given labels. The repository
must be in `REMEDIATION_PR_ALLOWED_REPOS`.

```
remediation-pr (dry_run) ──plan──▶ approval-gate ──approved──▶ remediation-pr (apply).plan
```

### IaC patch on GitLab

```json
{"provider": "gitlab", "base_url": "https://gitlab.example.com/api/v4", "repo": "platform/infra", "base_branch": "main", "token_env": "GITLAB_REMEDIATION_TOKEN", "min_severity": "medium"}
```

The [iac-scan](iac-scan.md) misconfigurations with a reviewed
template (privileged containers, S3 public access block)
become draft merge requests on the `main` branch, after approval
(a second node with `"mode": "apply"`).

```
iac-scan ──findings──▶ remediation-pr (dry_run) ──plan──▶ approval-gate ──approved──▶ remediation-pr (apply)
```

## Limits

- One file per PR: a bump that should touch two manifests (a monorepo)
  becomes the bump of the first manifest in the list that declares the package.
- Only versions written in plain form: in `package.json` an exact version or
  one with `^`, `~`, `>=`, `=`; in `requirements` only `==` (with `--hash` it must be
  regenerated with pip-compile); in `pom.xml` only `<version>` on the same
  line, not the `${…}` properties, the `dependencyManagement`, or the parent; in
  `go.mod` not the modules with `replace`, `+incompatible`, or pseudo-versions.
  In these cases the `prs` line is `skipped` with the reason.
- Versions are compared as numbers (semver, PEP 440, and Maven in common
  cases), not with the full rules of each ecosystem.
- If the manifest already requests the fixed version (for example `^4.17.21`
  with a lockfile stuck at 4.17.15) there is nothing to change in the manifest:
  the lockfile must be regenerated, and the node says so.
- The IaC templates are few by choice: a new template is code that writes
  into someone else's repository and is added only after a review.
- An approved plan holds until the lines change: after a commit on the
  file, the dry run must be redone.

## Security

- **Secret-host binding**: the token goes only to the host of `base_url`; `api.github.com` and `gitlab.com`, the defaults, are always allowed. The variable must be bound to the host in `PLUGIN_SECRET_HOSTS` (`NAME@host`, see [SECURITY](../SECURITY.md#legame-segreto-host)): without the binding the secret does not leave and the node fails.
- No write without approval: the `plan` port has
  `RequiresApproval` and the host verifies it both at workflow creation
  and before every execution. Ports are read by exact name, without
  the name tolerance of other nodes.
- In apply the plan is re-checked field by field as untrusted data:
  strict decoding, digest, provider, `base_url`, and repository equal to the
  config, `id` and branch recomputed from the lines, branch inside
  `branch_prefix`, relative paths without `..` or `.git`, lines without a
  newline and at most 4096 characters.
- **Never merge**, never force push, never writes to existing branches: the node
  creates only new branches under `branch_prefix` and draft PRs.
- The token is given by variable name, goes only to the host of `base_url`,
  and is stripped from reported errors and responses. All traffic passes through
  netguard.
- The PR body is Markdown with every field coming from a finding or file
  passed through escaping, mentions (`@`, `#`) neutralized, and the changed
  lines in a code block that the content cannot close.
- Findings of another repository do not become PRs: without `asset` in
  config only those with the asset of the given repository count.

## Related plugins

- [approval-gate](approval-gate.md): the decision between dry run and apply.
- [osv-lookup](osv-lookup.md), [repo-scan](repo-scan.md),
  [lockfile-inventory](lockfile-inventory.md): the dependency
  vulnerabilities.
- [iac-scan](iac-scan.md): the infrastructure misconfigurations.
- [vuln-priority-intel](vuln-priority-intel.md), [kev-check](kev-check.md):
  to propose the fixes that matter first.
- [github-issue](github-issue.md): an issue for what is not fixed with
  a PR.
