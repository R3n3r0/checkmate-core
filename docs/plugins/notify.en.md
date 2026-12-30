# notify

Delivers a message outside the system: generic webhook, Slack, Microsoft
Teams, PagerDuty or email.
It is the only node that talks to the notification channel; credentials and
transport all live here.

It receives:

- a scanner's **findings**, on the `findings` port: this is the recommended
  way to notify about the results of a scan. The threshold is decided by
  `min_severity`, no `alert` node in front is needed;
- an **alert** on the `alert` port: the output of [alert](alert.md) (a drift,
  an `expect` outcome) or any text, for example from `template` or
  `markdown-report`.

The node does **not** emit a `findings` output: the host attributes findings
to the node that emits them, and a delivery node that repeated them would
become their owner.

## Input

| Port | Type | Content |
|---|---|---|
| `findings` | `findings` | Optional. A plugin's `findings` output, the list of lists from `collect` after an iteration, a single finding or a node's whole outcome (an object with a `findings` field). Invalid elements are discarded and counted; at equal fingerprint the most severe one remains. At most 10000 findings |
| `alert` | `any` | Optional. An object with `title`, `severity`, `summary`, `fingerprint`, `details` (the shape of `alert`), or any data: missing fields are inferred |
| `attachment` | `attachment` | Optional, only for `channel: email`. A file to attach: `base64`, `filename`, `content_type`, as [findings-report](findings-report.md) emits it. See [Attachments](#allegati) |

At least one of `findings` and `alert` is required, otherwise the node fails:
an attachment on its own is not a message. If both arrive, the message is
about the findings and the alert appears as a context line at the top (and as
an `alert` field in the webhook).

`min_severity`, `max_items` and `only_if_any` apply only to findings. The
alert from the `alert` port is always delivered, as before: its threshold is
that of the `alert` node.

## The findings message

Of the findings, those with severity at least `min_severity` are kept, in
order of decreasing severity, then by asset, kind and key; the first
`max_items` of them are listed.

- **Title**: `checkmate: 5 finding (2 critical, 3 high) su 2 asset`. The
  counts are those above the threshold.
- **List**: one line per finding with severity, asset, port and title.
- **Rest**: `… e altri K` if the findings above the threshold are more than
  `max_items` (or if the text would exceed 30000 characters).
- **Footer**: the threshold and how many findings stayed below it.

With `only_if_any` (the default), if no finding exceeds the threshold nothing
is sent: the outputs are `sent: false` and `reason: "nessun finding sopra la
soglia"`. A scanner that finds nothing does not send an empty message every
run.

### Resolved findings

Findings that arrive from [finding-events](finding-events.md) have the `event`
field (`new`, `resolved`, `reopened`, `changed`) and the host metadata
(`owner`, `tags`, `criticality`). Those with `event: resolved` are **closed**
findings, and the message presents them like this:

- **Title**, if they are all resolved: `checkmate: 2 finding risolti (1
  critical, 1 high) su 2 asset`; if only some are: `checkmate: 3 finding (…)
  su 3 asset, di cui 2 risolti`.
- **Line** of a resolved one: Slack `:white_check_mark: *risolto* _(high)_
  10.0.0.1 (23/tcp) — Telnet aperto`, email `[RISOLTO (high)] 10.0.0.1
  (23/tcp) — Telnet aperto`, Teams `RISOLTO (high)` in green (`Good`).
- **Email**: with only resolved ones the subject begins with `[RISOLTO]`
  instead of the severity; Slack and Teams use `:white_check_mark:` and green
  in the title.
- **Webhook**: each finding carries `event`, `owner`, `tags`, `criticality`
  when present, and the body has `resolved` (how many resolved).
- **PagerDuty**: a `resolve` instead of a `trigger` (see below).

An `event` value other than the four is ignored: the finding stays a normal
finding. A scanner connected directly never sends `event`, so the usual
messages do not change.

### Slack

A `text` field in mrkdwn:

```
:rotating_light: *checkmate: 5 finding (2 critical, 2 high, 1 medium) su 4 asset*
:rotating_light: *critical* 10.0.0.2 (22/tcp) — OpenSSH vulnerabile a CVE-2024-6387
:rotating_light: *critical* 10.0.0.3 (443/tcp) — Altra CVE
:red_circle: *high* 10.0.0.1 (23/tcp) — Telnet aperto
… e altri 2
_soglia: medium · 1 sotto soglia_
```

Assets and titles come from what was scanned (banners, headers, names in
certificates). Before ending up in the message, `&`, `<` and `>` become
entities, so `<!channel>`, `<@U123>` or `<http://attaccante|clicca qui>` stay
visible text instead of becoming mentions or disguised links; after every `@`
goes a zero-width space, and line breaks become spaces. Assets and titles are
truncated to 120 and 200 characters.

### Email

Plain text (`text/plain; charset=utf-8`). Subject: `subject`, or `[CRITICAL]
checkmate: 5 finding (…) su 2 asset` with the severity of the most severe
finding. The body has the same title, the list (`[HIGH] 10.0.0.1 (23/tcp) —
Telnet aperto`), the rest and the footer.

#### Attachments

With a value on the `attachment` port the message becomes `multipart/mixed`:
the text, then the file in base64. The attachment arrives from an upstream
node inside the flow's JSON and is treated as untrusted data:

- allowed types: `application/pdf` (the content must begin with `%PDF-`),
  `text/html`, `text/csv`, `application/json` (must be valid JSON: it is the
  SBOM from [sbom-generate](sbom-generate.md)), `application/zip` (the
  evidence-pack bundle, must begin with `PK\x03\x04`); the others make the node
  fail;
- at most 10 MiB decoded (the base64 length is checked before decoding it);
- the name is reduced to ASCII letters and digits, `.`, `-` and `_`, with no
  path or leading dots, at most 100 characters, with the type's extension (a
  name with a path keeps only the last element); empty becomes
  `allegato.<ext>`.

An invalid attachment makes the node fail instead of sending the email without
it: better to know at the first run. Webhook, Slack, Teams and PagerDuty do
not carry files: with these channels the attachment is ignored and the outcome
says so (`allegato ignorato: solo il canale email porta file`).

### Microsoft Teams

An [Adaptive Card](https://adaptivecards.io/) (version 1.4) inside a message
with an attachment: the shape accepted both by the **Workflows** webhooks
(Power Automate, the "Post to a channel when a webhook request is received"
template) and the old connector **incoming webhooks**.

```json
{"type": "message", "attachments": [{
  "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": null,
  "content": {"type": "AdaptiveCard", "version": "1.4", "body": [
    {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "checkmate: 5 finding (…) su 4 asset", "weight": "Bolder", "color": "Attention"}]},
    {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "CRITICAL", "weight": "Bolder", "color": "Attention"},
                                          {"type": "TextRun", "text": " 10.0.0.2 (22/tcp) — OpenSSH vulnerabile a CVE-2024-6387"}]}
  ]}}]}
```

The title and the severity of each line take the severity's color
(`Attention` for critical and high, `Warning` for medium, `Accent` for low).
Then come `… e altri K` and the footer, as in the other channels.

Assets and titles end up **only** in `TextRun` inside `RichTextBlock`: unlike
`TextBlock`, a `TextRun` does not interpret Markdown, so `**urgente**` or
`[clicca](http://attaccante)` in a banner stay text. Teams mentions require
explicit entities in the payload, which the node never adds. The card stops at
24 KiB (Teams rejects messages over about 28 KB): the lines that do not fit
end up among the "others".

The webhook URL **is** the secret: it goes in `url_env`. `https` is required,
except with `allow_insecure` (lab only). An old incoming webhook answers 200
even when it discards the message, with a text like `Webhook message delivery
failed…`: the node treats it as an error.

### PagerDuty

[Events API v2](https://developer.pagerduty.com/docs/events-api-v2/trigger-events/):
**one `trigger` event per finding**, for the first `max_items` findings above
the threshold (the most severe), towards `https://events.pagerduty.com/v2/enqueue`.
For the EU region you set `url: https://events.eu.pagerduty.com/v2/enqueue`.

`url` (or `url_env`) is accepted only if it is `https` on a `pagerduty.com`
host (`events.pagerduty.com`, `events.eu.pagerduty.com`), on port 443, with no
credentials or query: the routing key passes through the URL, and whoever
writes the workflow must not be able to send it to a server of their own. A
host like `events.pagerduty.com.example.com` or `evilpagerduty.com` is
rejected, and `allow_insecure` does not apply here: no `http`, not even in a
lab.

```json
{"routing_key": "…", "event_action": "trigger", "client": "checkmate",
 "dedup_key": "29dbb35bfff333b35e1aae7ec5eea84e",
 "payload": {"summary": "[CRITICAL] OpenSSH vulnerabile a CVE-2024-6387 — 10.0.0.2 (22/tcp)",
             "source": "10.0.0.2", "severity": "critical", "component": "CVE-2024-6387",
             "group": "10.0.0.2", "class": "cve",
             "custom_details": {"fingerprint": "…", "asset": "10.0.0.2", "kind": "cve", "key": "CVE-2024-6387", "…": "…"}},
 "links": [{"href": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"}]}
```

| checkmate severity | `severity` PagerDuty |
|---|---|
| `critical` | `critical` |
| `high` | `error` |
| `medium` | `warning` |
| `low`, `info` | `info` |

- **`dedup_key` = the finding's fingerprint.** PagerDuty groups into the same
  alert the events with the same key: a later run that finds the finding again
  does not open a second incident while the first is open. For the same reason
  the node retries on 429 and 5xx with no risk of duplicates, and re-running a
  half-failed run duplicates nothing.
- `summary` is truncated to 1024 characters; `custom_details` carries the
  finding without evidence, `detail` ≤ 1000 characters; `links` only the
  `http(s)` URLs, at most 5.
- The events are sent one at a time. If one fails the node stops with the
  error (those already delivered remain): it is best to keep `max_items` low,
  PagerDuty rate-limits events per integration key.
- The routing key (the service's integration key, of type "Events API v2") is
  given by variable **name** in `routing_key_env`. It never appears in the
  outputs or in the errors, not even if PagerDuty echoes it in the response.

#### Resolve from resolved findings

A finding with `event: resolved` (from the `resolved` or `events` ports of
[finding-events](finding-events.md)) becomes a `resolve` event with the
**same `dedup_key` as the trigger**, the finding's fingerprint, and closes the
incident:

```json
{"routing_key": "…", "event_action": "resolve", "client": "checkmate",
 "dedup_key": "29dbb35bfff333b35e1aae7ec5eea84e"}
```

The fingerprint is computed in the node from `asset`, `kind` and `key`, for
both the trigger and the resolve, and finding-events emits them as the history
saved them (the same as the scanner's): trigger and resolve match even if the
trigger started from a scanner connected directly. The only exception is
assets or keys over 255 characters, which the history saves truncated.

- Resolves are sent **even below `min_severity`**: the severity may have
  dropped before the fix, and a resolve on an incident that was never opened
  does nothing. They do count, however, towards `max_items`.
- Like the trigger, the resolve is idempotent: retrying or repeating it does
  no harm.

The node stays stateless: it never closes an incident just because a finding
**no longer arrives** as input. Its absence does not say it is resolved: it
may be below `min_severity`, over `max_items`, filtered upstream, or the check
may not have happened (host unreachable). Only the findings history says so,
through finding-events, which follows the host's ownership rules (it resolves
only if the node that produced the finding looked in a successful run).
Without finding-events, incidents are resolved in PagerDuty or with the
service's auto-resolve.

### Webhook

```json
{
  "source": "checkmate",
  "summary": "checkmate: 5 finding (2 critical, 2 high, 1 medium) su 4 asset",
  "min_severity": "medium",
  "total": 5,
  "assets": 4,
  "counts": {"critical": 2, "high": 2, "medium": 1, "low": 0, "info": 0},
  "below_threshold": 1,
  "omitted": 2,
  "findings": [
    {"fingerprint": "29dbb35bfff333b35e1aae7ec5eea84e", "asset": "10.0.0.2", "kind": "cve",
     "key": "CVE-2024-6387", "severity": "critical", "title": "OpenSSH vulnerabile a CVE-2024-6387",
     "port": 22, "protocol": "tcp"}
  ]
}
```

`counts` always has the five severities; `findings` has at most `max_items`
elements, with `port`, `protocol`, `detail` (≤ 1000 characters) and
`references` only if present. Evidence is not sent: to send the complete
findings to a SIEM there is [siem-forward](siem-forward.md), which also signs
the requests.

## The alert message

Unchanged from the previous versions:

- webhook: `{"title", "severity", "summary", "fingerprint", "details"}`;
- Slack: `{"text": ":rotating_light: *titolo* _(critical)_\nsommario\n`impronta`"}`;
- Teams: a card with `titolo (gravità)` colored, the summary and the
  fingerprint;
- PagerDuty: a `trigger` event with `summary` = `titolo: sommario`,
  `source: checkmate`, `class: alert`, the details in `custom_details` (over
  16 KiB, an excerpt) and `dedup_key` = the alert's fingerprint or, if missing,
  `checkmate-` plus a hash of title and summary. An alert with no fingerprint
  whose summary changes every run therefore opens a new incident each time:
  better to give it a fingerprint in the `alert` node;
- email: subject `[SEVERITÀ] titolo` (or `subject`), body with summary,
  details in JSON and fingerprint.

## Configuration

| Field | Type | Default | Notes |
|---|---|---|---|
| `channel` | `webhook` \| `slack` \| `teams` \| `pagerduty` \| `email` | `webhook` | Required |
| `url` | string | — | webhook/Slack/Teams. If it is a secret (Slack and Teams incoming webhooks are) use `url_env`. With `pagerduty` only to change endpoint (EU region), and only `https` on a `pagerduty.com` host |
| `url_env` | string | — | **Name** of the environment variable with the URL. Wins over `url`; if empty the node fails instead of falling back to `url` |
| `headers` | object | — | Extra headers for webhook/Slack/Teams |
| `routing_key_env` | string | — | `pagerduty`, required. **Name** of the variable with the integration key (Events API v2) |
| `smtp_host`, `smtp_port` | string, integer | —, 587 | Email |
| `smtp_user` | string | — | Email. Without a user it does not authenticate |
| `smtp_password_env` | string | — | **Name** of the variable with the SMTP password |
| `from`, `to` | string, list | — | Email: sender and recipients |
| `subject` | string | the message title | Email |
| `tls` | `starttls` \| `implicit` \| `none` | `starttls` | Email |
| `allow_insecure` | boolean | false | Needed for `tls: none`, or to proceed if the server does not offer STARTTLS. With `teams` it allows an `http` URL (lab only). With `pagerduty` it does not apply |
| `timeout_ms` | integer | 15000 | For the delivery |
| `min_severity` | severity | `info` | Findings only |
| `max_items` | integer | 20 | Findings only. From 1 to 200. With `pagerduty` it is the maximum of events per execution |
| `only_if_any` | boolean | true | Findings only. With no finding above the threshold it sends nothing |

## Outputs

| Port | Content |
|---|---|
| `sent` | `true` if the message was sent, `false` if `only_if_any` stopped it |
| `channel` | The channel used |
| `reason` | Only with `sent: false`: `nessun finding sopra la soglia` |

The node fails if the recipient answers with a status ≥ 300, if the connection
fails, if netguard blocks the destination or if the config is invalid: a
notification lost silently is worse than no notification.

## Secrets and security

- Secrets are not written in the config, which ends up in the database and the
  console: you give the **name** of a variable (`url_env`, `routing_key_env`,
  `smtp_password_env`), which the operator authorizes in `PLUGIN_ENV_ALLOW`,
  for example `PLUGIN_ENV_ALLOW=NOTIFY_*` with `NOTIFY_SLACK_URL=…`.
- **Secret-host binding**: the password in `smtp_password_env` only goes to an
  `smtp_host` to which the operator has bound it in `PLUGIN_SECRET_HOSTS`
  (`NOTIFY_SMTP_PW@smtp.example.com`, see
  [SECURITY](../SECURITY.md#legame-segreto-host)); without the binding the mail
  is not sent. `url_env` does not need binding: the variable contains the whole
  URL, host included. The PagerDuty routing key only goes to PagerDuty.
- Errors do not report the URL (Slack's contain the token); of the response
  body of a recipient that rejects, a 300-character excerpt on a single line is
  reported, with the URL redacted both in plain text and in base64.
- The PagerDuty routing key is removed from errors, both in plain text and in
  base64, and from response bodies too; requests to PagerDuty do not follow
  redirects.
- Webhook, Slack, Teams, PagerDuty and SMTP pass through netguard: link-local
  and cloud metadata are always blocked, loopback and private networks with
  `NETGUARD_BLOCK_PRIVATE=1`.
- Whoever modifies a workflow chooses the destination: they can send the
  findings (and the authorized SMTP password) to a server of their own. See
  [SECURITY.md](../SECURITY.md) (S6).

## Examples

### Slack notification for serious findings

```json
{"channel": "slack", "url_env": "SLACK_WEBHOOK_URL", "min_severity": "high", "max_items": 20}
```

A message on Slack only when there are `high` or `critical` findings, for
example the CVEs that [kev-check](kev-check.md) flags as exploited. If there is
nothing above the threshold, the node sends nothing (`only_if_any`).

```
nmap-scan ─services─▶ cve-lookup ─findings─▶ kev-check ─findings─▶ notify
```

### Email with the summary of the web checks

```json
{"channel": "email", "smtp_host": "smtp.example.com", "smtp_port": 587,
 "smtp_user": "scanner@example.com", "smtp_password_env": "SMTP_PASSWORD",
 "from": "scanner@example.com", "to": ["security@example.com"],
 "subject": "Riepilogo controlli web", "min_severity": "medium"}
```

Certificate and header problems from `medium` up, in a single email.
`SMTP_PASSWORD` must be listed in `PLUGIN_ENV_ALLOW`.

```
tls-check ────findings─┐
http-headers ─findings─┴▶ notify   (one findings port: use merge or two notify nodes)
```

### Weekly PDF report by email

```json
{"channel": "email", "smtp_host": "smtp.example.com", "smtp_port": 587,
 "smtp_user": "scanner@example.com", "smtp_password_env": "SMTP_PASSWORD",
 "from": "scanner@example.com", "to": ["security@example.com"],
 "subject": "Report settimanale dei finding"}
```

With a cron trigger on Monday morning, [findings-report](findings-report.md)
composes the report of the open findings: the summary (`alert` port) is the
body of the email, the PDF (`attachment` port) the attachment. The console's
Findings page creates this workflow from the **Scheduled reports** dialog.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

### Teams card for findings from medium up

```json
{"channel": "teams", "url_env": "TEAMS_WEBHOOK_URL", "min_severity": "medium", "max_items": 15}
```

An Adaptive Card in the Teams channel with certificate and header problems
from `medium` up. The webhook URL (Workflows or incoming webhook) is the
secret: it lives in `TEAMS_WEBHOOK_URL`, to be listed in `PLUGIN_ENV_ALLOW`.

```
tls-check ────findings─┐
http-headers ─findings─┴▶ notify (channel: teams)
```

### PagerDuty incident for each critical CVE

```json
{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "critical", "max_items": 10}
```

One `trigger` event for each `critical` finding (at most 10 per run), with the
fingerprint as `dedup_key`: while the incident is open, later runs that find
the same CVE again update it instead of opening another. To close it when the
CVE is fixed, see the finding-events example below.

```
nmap-scan ─services─▶ cve-lookup ─findings─▶ kev-check ─findings─▶ notify (channel: pagerduty)
```

### Webhook to an internal system

```json
{"channel": "webhook", "url_env": "NOTIFY_WEBHOOK_URL", "min_severity": "info", "only_if_any": true}
```

All the findings as JSON to an internal service. The address lives in the
environment variable: whoever reads the workflow does not see it.

```
port-scan ─findings─▶ banner-grab ─findings─▶ notify
```

### PagerDuty incidents opened and closed by finding-events

```json
{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "high", "max_items": 50}
```

Connected to the `events` port of [finding-events](finding-events.md): new,
reopened and changed findings from `high` up send a `trigger`, the resolved
ones a `resolve` with the same `dedup_key`, which closes the incident. A run
that changes nothing emits no `events` and the node does not run.

```
nmap-scan ─services─▶ kev-check ─findings─▶ finding-events ─events─▶ notify (channel: pagerduty)
```

### Web team Slack: new items and closures

```json
{"channel": "slack", "url_env": "SLACK_TEAM_WEB_URL", "min_severity": "low"}
```

[list-ops](list-ops.md) with `{"op": "where", "key": "owner", "cmp": "equals",
"value": "team-web"}` keeps the finding-events events of the web team's hosts
(the owner is assigned on the Asset page), and notify sends them to the team's
channel: the new ones with the severity, the resolved ones with "risolto". A
second branch with a different `value` and a different channel serves another
team.

```
http-headers ─findings─▶ finding-events ─events─▶ list-ops (owner = team-web) ─out─▶ notify.findings
```

## Workflow examples

Notify about the results of a scan (recommended):

```
nmap-scan ──findings──▶ notify (channel: slack, url_env: NOTIFY_SLACK_URL, min_severity: high)
```

With an iteration:

```
csv ──▶ port-scan ──findings──▶ collect ──out──▶ notify.findings (min_severity: medium, max_items: 50)
```

A drift, which has no severity:

```
baseline-diff ──drift──▶ alert (severity: high) ──alert──▶ notify
```

A complete report by email:

```
port-scan ──findings──▶ markdown-report ──report──▶ notify (channel: email)
```
