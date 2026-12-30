# finding-events

Category `diff`, a node built into the host: ID `finding-events@builtin`
(`services/findingevents`). It is neither an installable plugin nor a binary:
it appears in the plugin list like [agent](agent.md) and
[sla-breaches](sla-breaches.md), and runs inside the host process, because it
must know what the run has just recorded in the finding history, which an
isolated plugin cannot see.

## What it does

A node downstream of a scanner receives **all** the findings the scanner saw
in this run, including ones that have been open for months: a notify connected
there repeats the same alerts on every pass. finding-events instead emits
**what changed** in the history during this run:

| Port | Content |
|---|---|
| `new` | findings appearing for the first time in the workflow |
| `resolved` | findings resolved by this run |
| `reopened` | resolved findings that this run found again |
| `changed` | open findings with a different severity, title or evidence than the previous run |
| `events` | all of the above together, each with the `event` field |
| `result` | the summary |

Each finding also carries the `owner`, `tags` and `criticality` of its host
(the console's **Asset** page, `GET /api/assets`): a downstream node can route
by owner, for example [list-ops](list-ops.md) with `where owner equals
team-web` before the team's notify.

**Empty ports are not emitted.** A run that resolved nothing has no
`resolved`, and a notify connected to `resolved` does not fire (it shows as
`SKIPPED`, as downstream of a `filter` that does not pass). `result` is always
present.

## When it runs

Normally the host records the findings **at the end of the run**, when all
nodes have finished (`services/findings/ingest.go`, `RecordRunNodes`): during
the run no node can know what is new or resolved. For this reason the engine
treats finding-events as a **barrier** (`flow.Opzioni.Barriera`):

1. the node runs **last**: when, besides its upstream nodes, the rest of the
   run is idle, that is no node is in progress and no other is ready to start.
   Even the branches not connected to it have finished;
2. just before, once per run, the workflow service records the findings
   collected so far (`findings.RecordRunPartial`) with the usual rules, and
   passes the node the transitions it has just written;
3. at the end of the run the full recording receives all the outputs,
   including those already recorded: it finds the same findings already
   updated and **does not duplicate** the events in the history. It records in
   addition only what the nodes that ran after finding-events emitted.

The ownership rules do not change ([Findings](../plugin-dev/03-findings.md)):

- a finding resolves only if the outcomes so far are **all successful**. A
  failed node stops the run before the barrier, so finding-events does not run
  at all; an error inside a cycle iteration does not stop the run, but nothing
  resolves in that run (`result.resolution: false`);
- only the findings of a node **that ran successfully and emitted
  `findings`**, even empty, are resolved. A skipped branch, a scanner that did
  not look, or a node reused from a resume resolve nothing;
- findings with no node or orphaned findings (their node is no longer in the
  workflow) are not resolved here but, where appropriate, at the end of the
  run: they do not appear in `resolved`.

The node must stay **outside cycles**: inside a loop it fails ("cannot be
inside a cycle"). After `collect` it is fine. Multiple finding-events nodes in
the same workflow see the same transitions (the recording happens once, before
the first one); those in sequence run one after another.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `min_severity` | string | — | Only events of findings from this severity up (for `resolved`, the one the finding had) |
| `kind` | string | — | Only that kind, e.g. `cve` |
| `host` | string | — | Only that host, as in the Finding page |
| `ignore_evidence` | boolean | false | If set, `changed` reports only severity or title changes |
| `max_findings` | integer | 500 | 1–5000. Beyond that, the most severe are kept and `result.truncated` says so |
| `include_suppressed` | boolean | false | If set, also emits `new`, `reopened` and `changed` for findings suppressed by [triage](../plugin-dev/03-findings.md#il-triage) (false positives, accepted risks not yet expired). `resolved` always reports them, so an incident opened earlier closes; `result.suppressed` counts the ones removed |

Values above the maximum are rejected, not clamped; unknown fields too. The
config is checked when the workflow is saved.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| `findings` (input) | `findings` | Optional, to read the flow on the canvas. The node reports the events of **all** the run's nodes anyway. If it is connected and the branch does not fire, the node is skipped like any other |
| `new`, `resolved`, `reopened`, `changed` | `findings` | The events of that type, most severe first |
| `events` | `findings` | All events, most severe first; at equal severity, new, reopened, changed, resolved |
| `result` | `findingevents` | `total`, `by_event` (the four ports, always present), `by_owner` (`-` = no owner), `run_id`, `resolution`, `truncated`, `max_findings`, `warning`, `note` |

No port is named `findings`: the host ingests only that one, and a node that
re-emitted the resolved findings there would reopen them. finding-events is
never the owner of a finding.

Each element is a finding in the common shape (`asset`, `kind`, `key`,
`severity`, `title`, `detail`, `port`, `protocol`, `evidence`, `references`)
plus:

| Field | Content |
|---|---|
| `event` | `new`, `resolved`, `reopened` or `changed` |
| `fingerprint`, `finding_id`, `workflow_id` | The identity in the history |
| `first_seen`, `last_seen` | RFC 3339 |
| `resolved_at` | Only for `resolved` |
| `previous_severity`, `changes` | Only for `changed`: the previous severity and what changed (`severity`, `title`, `evidence`) |
| `owner`, `tags`, `criticality` | Host metadata; empty (but present) if the host has none |

`asset`, `kind` and `key` are the ones stored in the history, the same as the
scanner's: a downstream node that recomputes the fingerprint gets the one from
the history. This is what makes the `trigger` and the `resolve` of
[notify](notify.md) match on PagerDuty.

A change in **evidence only** (a different banner, an updated EPSS score)
appears in `changed` with `changes: ["evidence"]`, but does not enter the
finding's history, where "changed" means a different severity or title. With
evidence that changes on every run, `ignore_evidence` is preferable.

The node's table has one row per event: `event`, `asset`, `severity`, `title`,
`owner`.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Slack only for what's new

```json
{"min_severity": "medium"}
```

notify receives from the `new` port only the findings that appeared in this
run, from `medium` up: the channel does not fill with the same alerts every
pass. A run with nothing new does not emit `new` and notify does not fire.

```
nmap-scan ─services─▶ cve-lookup ─findings─▶ finding-events ─new─▶ notify (channel: slack)
```

### To the web team only its findings

```json
{"min_severity": "low"}
```

The web team's hosts have `owner: team-web` on the Asset page.
[list-ops](list-ops.md) keeps the team's events and notify sends them to its
channel; a second branch with another `owner` goes to another channel.

```
http-headers ─findings─▶ finding-events ─events─▶ list-ops (owner = team-web) ─out─▶ notify (team Slack)
                                         └─events─▶ list-ops (owner = team-infra) ─out─▶ notify (infra Slack)
```

### PagerDuty incidents opened and closed

```json
{"min_severity": "high"}
```

The `events` port goes to notify with `channel: pagerduty`: the new, reopened
and changed open or update an incident (`trigger`), the resolved close it
(`resolve`) with the same `dedup_key`, the finding's fingerprint.

```
nmap-scan ─services─▶ kev-check ─findings─▶ finding-events ─events─▶ notify (channel: pagerduty)
```

## Full example: routing by owner

A workflow with an hourly cron trigger checks the HTTP headers of the public
sites and alerts each team only about what's new on its hosts.

1. On the **Asset** page you assign `owner: team-web` to the site's hosts
   (e.g. `www.example.com`) and `owner: team-api` to the API ones.
2. The workflow:

   | Node | Plugin | Config |
   |---|---|---|
   | `headers` | `http-headers` | the targets |
   | `eventi` | `finding-events` | `{"min_severity": "medium", "ignore_evidence": true}` |
   | `web` | `list-ops` | `{"op": "where", "key": "owner", "cmp": "equals", "value": "team-web"}` |
   | `api` | `list-ops` | `{"op": "where", "key": "owner", "cmp": "equals", "value": "team-api"}` |
   | `slack-web` | `notify` | `{"channel": "slack", "url_env": "SLACK_TEAM_WEB_URL"}` |
   | `slack-api` | `notify` | `{"channel": "slack", "url_env": "SLACK_TEAM_API_URL"}` |
   | `pager` | `notify` | `{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "critical"}` |

   ```
   http-headers ─findings─▶ finding-events ─events─▶ list-ops (team-web) ─out─▶ notify (slack-web)
                                            ├─events─▶ list-ops (team-api) ─out─▶ notify (slack-api)
                                            └─events─▶ notify (pagerduty, critical)
   ```

3. On the first run all the problems are `new`: each team receives its own. On
   later runs, with no changes, finding-events emits no `events` and no notify
   fires. When the web team adds the HSTS header, the next run resolves it: the
   team's channel receives `checkmate: 1 finding risolti (…)` with the line
   `:white_check_mark: *risolto*`, and any PagerDuty incident closes.

`list-ops` with zero elements emits an empty list: notify, with `only_if_any`
(the default), sends nothing.

## Limits

- The node sees what was recorded **before** it: findings emitted by nodes
  downstream of finding-events are recorded at the end of the run and do not
  appear in its outputs.
- Orphaned findings or findings with no node resolve at the end of the run,
  outside the node.
- If a node that ran later emits the same fingerprint as a just-resolved
  finding, at the end of the run the finding shows as reopened in the same run.
- On a resume (`POST /api/runs/:runId/resume`) the reused node returns the
  events of the resumed run; if instead it is re-executed, the findings were
  already recorded by the resumed run and its ports will mostly be empty.
- `owner`, `tags` and `criticality` are the ones at the time of the run.

## Security

- It does not read the findings of other workflows: only what its workflow's
  run has just recorded, plus the host metadata of those findings.
- It writes nothing on its own: the early recording is the one the host would
  do anyway at the end of the run, with the same rules.
- Database errors stay in the host log: the run only learns that the recording
  failed.

## Related plugins

- [notify](notify.md): alerts only for what's new, "resolved" messages and
  `resolve` on PagerDuty.
- [list-ops](list-ops.md): routing by `owner`, `criticality` or `event`.
- [sla-breaches](sla-breaches.md): its breaches also carry `owner`, `tags` and
  `criticality`.
- [jira-ticket](jira-ticket.md), [github-issue](github-issue.md): one ticket
  only for new findings.
