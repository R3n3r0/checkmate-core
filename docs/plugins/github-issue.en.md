# github-issue

Opens or updates GitHub issues from the findings of a run: one issue per
finding, with no duplicates from one run to the next. Works with github.com
and with GitHub Enterprise Server (`base_url`).

The node does **not** emit a `findings` output: the host attributes findings
to the node that emits them, and a delivery node must not be able to resolve
them.

GitLab is not supported: the issue, label and search APIs differ enough to
deserve a separate plugin (future work).

## Input

Port `findings` (type `findings`), required: same as
[jira-ticket](jira-ticket.md#ingresso). Findings are processed in order of
decreasing severity.

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `base_url` | string | `https://api.github.com` | Enterprise Server: `https://github.azienda.it/api/v3` |
| `owner` | string | — | Required. User or organization |
| `repo` | string | — | Required |
| `token_env` | string | — | Required. **Name** of the environment variable holding the token |
| `min_severity` | severity | `medium` | |
| `labels` | list | — | Additional labels, at most 20, ≤ 50 characters, no commas. The `checkmate-` prefix is reserved |
| `dedupe` | `label` \| `marker` | `label` | See "Deduplication" |
| `on_existing` | `update` \| `comment` \| `skip` | `update` | What to do with an open issue whose finding has changed |
| `update_on_title_change` | boolean | false | Treats a different title as a change too |
| `on_closed` | `skip` \| `reopen` \| `create` | `skip` | What to do if only a closed issue exists |
| `max_issues` | integer | 20 | Maximum 200. Writes per run |
| `max_findings` | integer | 200 | Maximum 2000. Each one costs a search request |
| `dry_run` | boolean | false | Searches but does not write |
| `allow_insecure_http` | boolean | false | Lab only |
| `ca_file`, `server_name`, `insecure_skip_verify` | | | As in [jira-ticket](jira-ticket.md#configurazione), for an Enterprise Server with an internal CA |
| `retries` | integer | 2 | Maximum 5. Retries on 429 and 5xx |
| `timeout_ms` | integer | 120000 | Maximum 300000 |

## Outputs

| Port | Content |
|---|---|
| `issues` | One item per finding: `action`, `issue` (number), `url`, `fingerprint`, `label`, `asset`, `kind`, `key`, `severity`, `title`, `reason` |
| `summary` | `actions`, `below_threshold`, `discarded`, `dry_run`, `repository` |

Actions: `created`, `updated`, `commented`, `reopened`, `unchanged`,
`skipped`, `error`, and in dry run `would_create`, `would_update`,
`would_comment`, `would_reopen`.

## Deduplication

Each issue created carries the labels `checkmate`, `checkmate-<fingerprint[:16]>`
and `checkmate-sev-<severity>`, and in the body a hidden marker:

```
<!-- checkmate:fingerprint=<fingerprint> -->
```

- **`dedupe: label`** (default) requests the issues with the label, in any
  state (`GET /repos/{owner}/{repo}/issues?labels=checkmate-…&state=all`).
  It is precise and sees newly created issues immediately. Pull requests with
  the same label are discarded.
- **`dedupe: marker`** uses the search API
  (`repo:owner/repo is:issue in:body "checkmate:fingerprint=…"`) and keeps
  only the issues whose body contains the exact marker. It is useful when
  labels cannot be used, but the search API has a tight limit (30 requests
  per minute) and indexes with some delay: an issue just created may not be
  found by the run that follows immediately after.

The decisions are those of [jira-ticket](jira-ticket.md#deduplicazione), plus
`on_closed: reopen`, which reopens the closed issue, rewrites its title and
body and leaves a comment.

If GitHub creates the issue but drops the labels (this happens without an
error when the token cannot assign them), the plugin notices it from the
response, reports the reason and **suspends the run's creations**: without a
label every run would open a duplicate.

As with Jira, the plugin does not close issues when the finding disappears: it
does not receive resolved findings.

## Configuring GitHub

1. Create a **fine-grained personal access token** (Settings → Developer
   settings → Personal access tokens → Fine-grained tokens), preferably with a
   service account:
   - *Repository access*: **Only select repositories**, just the repository
     for the issues;
   - *Permissions*: **Issues: Read and write**. *Metadata: Read-only* is added
     by GitHub. Nothing else;
   - an expiration.
2. In an organization with token approval enabled, have it approved.
3. Alternatively, a GitHub App installed only on that repository with the same
   permission; the plugin, however, wants a ready-made token, and installation
   tokens expire after one hour.

A classic token with the `repo` scope works but gives access to all of the
user's repositories: avoid it.

On the scanner host:

```sh
GITHUB_ISSUE_TOKEN=github_pat_...
GITHUB_ISSUE_ALLOWED_HOSTS=api.github.com   # or the Enterprise Server host
PLUGIN_ENV_ALLOW=GITHUB_ISSUE_*
```

In the node: `token_env: GITHUB_ISSUE_TOKEN`.

| Variable | Used for |
|---|---|
| `GITHUB_ISSUE_TOKEN` (or the name given in `token_env`) | The token. Goes in `PLUGIN_ENV_ALLOW` |
| `GITHUB_ISSUE_ALLOWED_HOSTS` | Hosts allowed in `base_url`. Empty = no limit. Goes in `PLUGIN_ENV_ALLOW`, otherwise the limit does not apply |

## Security

- **Secret-host binding**: the token goes only to the `base_url` host; `api.github.com`, the default, is always allowed. The variable must be bound to the host in `PLUGIN_SECRET_HOSTS` (`NAME@host`, see [SECURITY](../SECURITY.md#legame-segreto-host)): without a binding the secret is not sent and the node fails.
The notes from [jira-ticket](jira-ticket.md#sicurezza) apply: token only from
an environment variable and never in outputs or errors, `base_url` to be
limited with `GITHUB_ISSUE_ALLOWED_HOSTS`, netguard, no redirects, `https`
mandatory, responses read for at most 2 MiB (searches) and 256 KiB, and
creations retried only on 429/503.

The body is Markdown, and the finding fields are not trusted:

- every field on a line goes through an escape of CommonMark/GFM special
  characters: no emphasis, links, images (which would make whoever opens the
  issue load an external URL), HTML, tables or injected headings;
- `@` and `#` are followed by a zero-width space: an `@user` or a `#123` in a
  banner neither notifies people nor links issues;
- the evidence goes in a code block delimited by more backticks than it
  contains, so it cannot close it;
- references become links only if they are `http(s)` URLs with no spaces or
  special characters.

A 403 with `X-RateLimit-Remaining: 0` stops the node with an explicit message;
a 403 for a secondary limit is not retried.

## Workflow examples

A first try without writing anything, to check the threshold and the volumes:

```
nmap-scan ──result──▶ cve-lookup ──findings──▶ github-issue
  {"owner": "example-org", "repo": "security-findings", "token_env": "GITHUB_ISSUE_TOKEN", "dry_run": true}
```

The `issues` output reports `would_create`, `would_update`, `would_comment`:
when the numbers are what you expect, remove `dry_run`.

Only high and critical, after the exceptions, with a comment on the issues
already open:

```
tls-check ──findings──▶ finding-filter ──kept──▶ github-issue
  {"owner": "example-org", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN",
   "min_severity": "high", "labels": ["security", "vuln-scan"], "on_existing": "comment"}
```

GitHub Enterprise Server, many subdomains in a single run:

```
subdomain-enum ──subdomain──▶ http-headers ──findings──▶ collect ──out──▶ github-issue
  {"base_url": "https://github.example.com/api/v3", "owner": "sec", "repo": "findings",
   "token_env": "GHE_ISSUE_TOKEN", "on_closed": "reopen", "max_issues": 10}
```

## Limits

- One search request per finding examined: with thousands of findings it is
  better to raise `min_severity` or filter upstream.
- The body is rewritten on every update (`on_existing: update`).
- The behavior is tested against a fake server. In particular it is not
  verified against the real API whether GitHub creates the `checkmate-*`
  labels that do not exist on its own: the documentation implies it does for
  anyone with write access. If it does not, the plugin detects it and suspends
  the creations.

## See also

[jira-ticket](jira-ticket.md) for Jira, [finding-filter](finding-filter.md)
for the exceptions before the tickets, [collect](collect.md) for the findings
of one cycle, [siem-forward](siem-forward.md) for one event per finding,
[ticket-sync](ticket-sync.md) to close and reopen issues from the events of
[finding-events](finding-events.md).
