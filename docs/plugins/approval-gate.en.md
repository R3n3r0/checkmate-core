# approval-gate

Category `transform`, node built into the host: ID `approval-gate@builtin`
(`services/approvals`). It is not an installable plugin nor a binary: it appears
in the plugin list like the [agent](agent.md) node and runs in the host
process, because it opens a request in the database, stops the run and lets it
proceed when the decision arrives, even days later and even after a server
restart. An isolated plugin does not see the database and does not survive
the run.

## What it does

It puts the run **on hold** (state `WAITING`) until a person **approves or
rejects**, then lets it proceed from where it stopped:

1. on the first pass the node opens an approval request with a title,
   a message, a summary of the data that arrived on `in` and the deadline, and
   emits it on `pending`. Connected to [notify](notify.md), the request arrives
   on Slack, Teams or email with the link to the **Approvals** page of the
   console and, if the node asks for them, the two signed links that decide without
   login;
2. the run finishes `WAITING`. The other branches, the ones that do not depend on
   the gate, run to the end; the nodes downstream of `approved`, `rejected` and
   `decision` stay skipped; [finding-events](finding-events.md), which
   runs when the rest of the run is finished, waits. No goroutine stays
   stuck: neither the node timeout (`FLOW_NODE_TIMEOUT`) nor the run one
   count during the wait;
3. someone decides, from the console or with a signed link. The decision is valid
   only once: the request goes from `pending` to decided with a conditional
   UPDATE, and two decisions at the same instant (two people, one
   person and the deadline) cannot both win;
4. **the same run** goes from `WAITING` to `RUNNING` and restarts with the rules
   of resumption: what does not depend on the gate is reused (the scan is not
   re-run), the gate is re-run, finds the decision and emits on
   `approved` or `rejected` (plus `decision`), the downstream nodes run, then
   finding-events. The request no longer comes out on `pending`, so notify
   does not send it again.

A request not decided within `timeout_hours` **expires**: the host's periodic
check (every minute, and immediately at startup) closes it as
`expired` and the run proceeds as `on_timeout` says: `reject` comes out on
`rejected` like a rejection, `fail` makes the node and the run fail.

At a server restart a `WAITING` run stays `WAITING` (only `RUNNING` runs
become `FAILED`, see resumption); if the decision arrived while the
server was down or while the run was finishing stopping, the startup check
lets it proceed.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `title` | string | `Approvazione richiesta` | What is being approved, on one line, ≤ 200 characters |
| `message` | string | — | Explanation for the decider, ≤ 2000 characters |
| `approver_role` | string | `operator` | Who decides from the console: `operator` (admin too) or `admin`. The viewer never decides |
| `approvers` | list | — | Up to 50 allowed SSO emails, on top of the role. Empty = anyone with the role. With a list, the API tokens do not decide |
| `timeout_hours` | integer | 72 | 1–720. Beyond that, the request expires |
| `on_timeout` | string | `reject` | `reject` (comes out on `rejected`) or `fail` (the node fails) |
| `signed_links` | boolean | `false` | Two signed links (approve, reject) that decide without login. Requires `CHECKMATE_PUBLIC_URL`. Does not combine with `approvers` |

Out-of-range values and unknown fields are rejected; the config is
checked when the workflow is saved.

`CHECKMATE_PUBLIC_URL` is the address at which people reach the
console (`https://checkmate.example.com`): it is used to compose the links of the
notifications. Only `https://`, or `http://` on loopback. Without it, the link to the
console is relative (`/approvals?id=7`) and the signed links are not available.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| `in` (input) | any | What is being approved, for example the plan of a node in dry run. The summary (JSON, ≤ 4 KiB) goes in the request; the value passes through as is on `approved` or `rejected` |
| `pending` | `alert` | Only on the first pass: `title`, `severity` (`info`), `summary` (message, decider, deadline and links), `fingerprint` (`approval-<id>`), `actions` (title and URL of the links), `details` (`approval_id`, `run_id`, `expires_at`, `console_url`, …). It is the shape that notify delivers |
| `approved` | any | After an approval: the value that arrived on `in`, or the decision if `in` is not connected |
| `rejected` | any | After a rejection, or an expiry with `on_timeout: reject` |
| `decision` | `approval` | `approval_id`, `title`, `status` (`approved`, `rejected`, `expired`), `decided_by`, `decided_via` (`console`, `link`, `timeout`), `comment`, `decided_at` |

A plugin can declare that one of its inputs accepts **only** what
comes out of `approved` (`RequiresApproval` on the port, see
[02-contract](../plugin-dev/02-contract.md)): this is the case of the `plan` port
of [remediation-pr](remediation-pr.md) in apply. The host rejects the
workflow that connects that port to another node or to another output of the
gate, and on every run it rejects a value on that port that did not come
out of `approved` in the same run (even from `POST
/api/plugins/execute`).

The node cannot sit inside a cycle (downstream of an iterator and before
[collect](collect.md)): it would put a single round on hold, and a cycle does not
resume halfway. The run rejects it with a clear error.

## Findings

None: the node does not emit `findings`. During the wait the findings of the nodes
already run are recorded as seen, but none is resolved, because the run
has not succeeded; when the run proceeds and succeeds, the nodes run before the
pause count as run by the run and their findings are resolved as in a
normal run.

## Examples

The same examples as the manifest: in the console, the plugin detail
lets you apply its config to the node.

### Approval before opening the tickets

```json
{"title": "Apertura ticket per le CVE sfruttate", "message": "Controlla l'elenco prima di aprire i ticket", "timeout_hours": 24}
```

The high and critical from [kev-check](kev-check.md) go through an approval
before becoming [Jira](jira-ticket.md) issues. `pending` goes to
[notify](notify.md) (Slack) with the link to the Approvals page, where an
operator decides after logging in. Without a decision within 24 hours the request
expires and the tickets do not start.

```
nmap-scan ──▶ kev-check ──findings──▶ approval-gate ──approved──▶ jira-ticket
                                           └──pending──▶ notify
```

### Only a designated administrator decides

```json
{"title": "Invio del report al cliente", "approver_role": "admin", "approvers": ["ciso@example.com", "secops-lead@example.com"], "timeout_hours": 72}
```

Only whoever logged in with SSO with one of the listed emails and the admin
role decides; the API tokens are not enough. After approval the report passes
from the `in` input to the `approved` output, and from there to the `attachment`
port of the email to the customer. The rejection comes out on `rejected`, which a second notify
turns into a warning to the team.

```
findings-report ──attachment──▶ approval-gate ──approved──▶ notify.attachment (email al cliente)
                                     └──rejected──▶ notify (team)
```

### Signed links by email

```json
{"title": "Pubblicazione delle evidenze", "signed_links": true, "timeout_hours": 48, "on_timeout": "fail"}
```

Whoever receives the email decides with a click, without login. Without a decision within 48
hours the run fails, and it shows in the history.

```
sla-breaches ──findings──▶ approval-gate ──pending──▶ notify (email)
```

## Limits

- One request is decided at a time, with a single decision: no quorum
  ("two approvals out of three") and no delegations.
- The interactive buttons of Slack (Block Kit) and Teams (Action.Submit)
  require a registered app or bot: the node uses links instead, to the
  console or signed, that work on every channel (Teams with
  Action.OpenUrl, the O365 connectors are retired as of May 2026).
- A workflow modified while a run is waiting (a node, a config, a
  connection) can no longer let that run proceed: at the decision the run
  becomes `FAILED` with the reason and the other requests of the run are
  cancelled. Renaming and moving the nodes do not count.
- A `WAITING` run does not resume by hand (`POST /api/runs/:id/resume` gives
  409): it proceeds on its own with the decision. A `FAILED` run with a request
  still open does: the resumption finds the same request (it does not open
  another and does not notify it again) and becomes the run that the decision makes
  proceed.
- The cron trigger does not wait: if a run is still waiting, the next
  run opens a request of its own.

## Security

- **Who decides.** From the console (`POST /api/approvals/:id/decision`) at least
  the `approver_role` role is needed; the viewer is read-only (Guard). With
  `approvers` an SSO session with one of those emails is also needed: an API token
  is shared, it does not say who the person is. Who decided, from where, when
  and with what comment stays in the request; the HTTP request, even
  rejected, stays in the audit log.
- **Signed links.** The token is `<id>.<a|r>.<deadline>.<nonce>.<signature>`, with
  an HMAC-SHA256 signature over all the rest, with a key derived from the server's
  secrets key (`CHECKMATE_SECRET_KEY` or `secret.key`, never used
  directly). It is valid for one request and one decision only (a reject link
  does not become an approval one), until the deadline, and once: after
  the decision no token of the request is valid anymore. The database keeps only
  the sha256 of the nonce: whoever reads it, or a backup, does not reconstruct the links.
  Changing the secrets key invalidates the links still open.
- The token sits in the **fragment** of the URL (`/approve#t=…`): the browser does not
  send it with the GET of the page, so it does not end up in the access logs, in the
  proxies nor in the Referer header, and an automatic link preview (Slack,
  Teams, antispam filters) decides nothing. The page shows the request and
  decides only when the person confirms, with a POST.
- A signed link decides **for whoever has it**: whoever forwards the email
  forwards the decision. For this reason it does not combine with `approvers`, and for
  sensitive decisions the console page with SSO login is best.
- The signed links reach the downstream nodes (notify must deliver them) but do not
  stay in the database: in the saved outputs and errors of the run, of
  every node, the token is replaced by `[segreto mascherato]`, so whoever
  reads the run detail, even a viewer, does not reuse them.
- Every token that is not valid receives the same response (403 "invalid or
  expired link"), without saying whether it is malformed, expired or forged.
- Database errors stay in the host log: the run only gets that
  the operation failed.

## Related plugins

- [notify](notify.md): delivers the request (`pending`) on Slack, Teams,
  email or webhook, and the outcomes.
- [jira-ticket](jira-ticket.md), [github-issue](github-issue.md),
  [servicenow-ticket](servicenow-ticket.md): actions to start only
  after the approval.
- [remediation-pr](remediation-pr.md): the plan of the remediation PRs,
  computed in dry run, opens only after the approval.
- [findings-report](findings-report.md): a report to approve before
  sending.
- [finding-events](finding-events.md): runs after the decision, when the
  run proceeds.
