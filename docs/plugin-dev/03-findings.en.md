# 3. Findings

Reference: `plugincontract/finding.go`.

A finding is an observation about an asset worth remembering from one scan to
the next: an open port, an expiring certificate, a CVE, a missing security
header. The plugin puts them in the `findings` output; at the end of the run
the host compares them with those from the previous run of the same workflow
and records what appeared, what disappeared, and what changed.

Not all plugins produce them: transformation nodes don't.

The format is in `plugincontract/finding.go`; the storage, the comparison
with the previous run, the triage, and the events are in `services/findings`
and in the `finding-events@builtin` node. The rules on this page are the ones
the host applies.

## The port

```go
Outputs: []plugincontract.Port{
	{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding del controllo"},
},
```

`FindingsPort` is `findings`, `TypeFindings` is `findings`. The host looks for
findings only in that key of `Output.Data`, as a list.

```go
fs := []plugincontract.Finding{ /* ... */ }
data[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
```

`FindingsData` converts to `[]any` of `map[string]any`: it is the shape that
downstream nodes receive anyway in the subprocess runtime, and that the plugin
must use in the `.so` runtime too, because a `[]Finding` would reach a plugin
expecting `[]any` exactly as it is.

## The format

| Field | JSON | Required | Meaning |
|---|---|---|---|
| `Asset` | `asset` | yes | The observed object: IP, hostname, or URL |
| `Kind` | `kind` | yes | The finding's family, in kebab-case: `open-port`, `cve`, ... |
| `Key` | `key` | yes | Distinguishes findings of the same `Kind` on the same `Asset` |
| `Severity` | `severity` | no | `info`, `low`, `medium`, `high`, `critical`. Empty means `info` |
| `Title` | `title` | yes | A readable one-liner: "OpenSSH 8.2 vulnerable to CVE-2024-6387" |
| `Detail` | `detail` | no | The problem and, if any, how to fix it |
| `Port`, `Protocol` | `port`, `protocol` | no | If the finding concerns a service |
| `Evidence` | `evidence` | no | Raw supporting data: banners, headers, DNS records |
| `References` | `references` | no | URLs for further reading: advisories, NVD, documentation |

`Normalize()` strips the whitespace around `Asset`, sets `info` if the
severity is missing, and returns `false` if one of `Asset`, `Kind`, `Key`, or
`Title` is missing, or if the severity is not one of the five. A finding that
does not pass `Normalize` is not a finding: call it before emitting it.

```go
f := plugincontract.Finding{
	Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/23",
	Severity: plugincontract.SeverityHigh,
	Title:    "Telnet esposto su 23/tcp",
	Detail:   "Telnet trasmette credenziali in chiaro: disattivalo e usa SSH.",
	Port:     23, Protocol: "tcp",
	Evidence: map[string]any{"banner": banner},
}
if f.Normalize() {
	fs = append(fs, f)
}
```

## Identity

A finding's identity is the triple `(Asset, Kind, Key)`. Two runs that report
the same triple are talking about the same thing. `Fingerprint()` reduces it
to a fingerprint:

```go
sha256(strings.ToLower(Asset) + "\x00" + Kind + "\x00" + Key)  // first 16 bytes, in hex
```

Only `Asset` is compared case-insensitively. `Kind` and `Key` are not:
`tcp/22` and `TCP/22` are two different findings.

### Choosing a stable Key

The rule: **the Key changes only when the thing being talked about changes**.
Whatever varies from one run to the next goes in `Title`, `Detail`, or
`Evidence`.

| Good | Bad | Why |
|---|---|---|
| `tcp/22` | `tcp/22 OpenSSH 8.2` | A version upgrade would make the port disappear and reappear |
| `CVE-2024-6387` | `CVE-2024-6387 (CVSS 8.1)` | The score can be revised |
| `strict-transport-security` | `hsts missing for 3 days` | The count changes every run |
| `expiry` | `expires 2027-01-10` | On renewal the finding would be "new" instead of "changed" |

Other rules:

- Lowercase when the domain allows it (header names, algorithms, protocols).
  Identifiers with a canonical form keep it (`CVE-2024-6387`).
- No ambiguous separators: `/` between the parts (`kex/diffie-hellman-group1-sha1`).
- No sensitive data: the Key ends up in the fingerprint, in the logs, and in
  the notifications.
- One finding per problem, not one per run: three missing headers are three
  findings with three Keys, not one with the list in the title.

### Choosing the Asset

- The same value the user indicated as the target (the node's host, the CSV
  row), so that findings from different plugins on the same target end up under
  the same asset.
- For HTTP plugins, the origin `scheme://host[:port]`, without path, query, or
  credentials (which may contain tokens).
- For DNS plugins, the queried domain.
- The port goes in `Port`/`Protocol` and, if it distinguishes the finding, in
  the Key; not in the Asset.

### The host, derived from the asset

At ingest the host also computes a **host** from `Asset`, the machine the asset
belongs to (`findings.HostOf`): `127.0.0.1`, `http://127.0.0.1:18765`, and
`http://127.0.0.1:18765/` have three different assets but the same host
`127.0.0.1`. From a URL the hostname is taken (lowercase, without port,
credentials, or IPv6 brackets), from `host:port` the host, from an IP the
canonical form, from a name the lowercase name without a trailing dot. An
asset that is not a host (the `workflow` of `compliance-map`, a `CVE-…` of
`finding-correlate`) has an empty host and appears in the console under "—".

The host serves only for grouping (console, dashboard, reports, the `host=`
filter): **it is not part of the identity**, which stays `(Asset, Kind, Key)`.
The plugin does not set it and must not change its own Asset to get a different
one: changing the Asset changes the fingerprint, and the finding's whole
history would start over (the old one resolved, the new one appeared).

The user can give hosts an owner, tags, and criticality ("Asset" page of the
console, `/api/assets`). These are console data, joined to the findings when
they are read from the database. The findings a scanner emits and that arrive
on a `findings` port are the ones produced in the run, **without** `owner`,
`tags`, or `criticality`: risk-score, for example, does not take the host's
criticality into account. The findings emitted by the built-in nodes that read
history do have them: [finding-events](../plugins/finding-events.md) (on `new`,
`resolved`, `reopened`, `changed`, `events`) and
[sla-breaches](../plugins/sla-breaches.md). They are extra fields alongside the
format's own, empty but present if the host has none: a downstream node can
route by owner (list-ops with `where owner equals team-web`), and ingest
ignores them, they are not part of the finding or the fingerprint. The plugin
must not invent these fields in evidence to simulate them.

## Severity

| Severity | Rank | Use |
|---|---|---|
| `info` | 0 | Observation with no risk in itself: an expected open port, a subdomain |
| `low` | 1 | Improvable configuration, exploitable only under particular conditions |
| `medium` | 2 | Concrete weakness: deprecated protocol, security header missing on a site with login |
| `high` | 3 | Serious exposure: cleartext service with credentials, remotely exploitable CVE |
| `critical` | 4 | Likely or ongoing compromise: unauthenticated RCE, default credentials |

`Severity.Rank()` gives the position (-1 if invalid), `Severity.Valid()` says
whether it is one of the five. Severity is part of the content, not the
identity: changing it makes the finding "changed".

## The lifecycle

The host compares a run's findings with those of the last run of the same
workflow. The comparison is per workflow: the same asset in two different
workflows has two separate histories.

```mermaid
stateDiagram-v2
    [*] --> nuovo: impronta mai vista
    nuovo --> aperto: presente al run dopo
    aperto --> aperto: presente, stesso contenuto
    aperto --> cambiato: presente, contenuto diverso
    cambiato --> aperto: presente, stesso contenuto
    aperto --> risolto: assente in un run riuscito
    cambiato --> risolto: assente in un run riuscito
    nuovo --> risolto: assente in un run riuscito
    risolto --> riaperto: di nuovo presente
    riaperto --> aperto: presente al run dopo
```

- **new**: the fingerprint has never appeared in that workflow.
- **changed**: the fingerprint was there, but the severity or title are
  different. Detail and evidence are updated without an event in the history;
  the finding-events node also reports a change of evidence alone (`changes:
  ["evidence"]`), unless `ignore_evidence`.
- **resolved**: the fingerprint was there and in this run it is not.
- **reopened**: a resolved finding reappears.

**A finding resolves only when the host is sure the check was done.** The
rules, in `services/findings/ingest.go`:

- the run must be `SUCCESS`: if it is `FAILED` (a node in error, a timeout)
  nothing resolves;
- only the findings last produced by a node that in this run was **run
  successfully and emitted the `findings` output** are resolved, even if empty.
  A node on a skipped branch (filter, router) resolves nothing;
- with a node that iterates (downstream of `split`, `csv`, `subdomain-enum`),
  a single round without a `findings` output is enough for no finding of that
  node to be resolved in this run;
- on a resume (`POST /api/runs/:runId/resume`) a **reused** node has not been
  run: the findings of its output count as seen (they stay open, or are saved
  if the resumed run had been interrupted before doing so) but it resolves
  none, not even if the resume succeeds;
- a run that exceeds 10000 distinct findings resolves nothing.

From this follows the most important rule for the plugin author:

> An **empty** `findings` list means "I checked and there is nothing", and it
> closes the open findings of that node. If the check was **not** done (host
> down, handshake failed, DNS error), the plugin **does not emit** the
> `findings` output, or it returns an error if without that check the result
> makes no sense. The bundled plugins take the first path: the node succeeds,
> the other data reaches downstream, and the findings stay open.

## Triage

The `open`/`resolved` state is decided by the runs. **Triage** is a person's
decision on the same finding, saved alongside and independent
(`services/findings/triage.go`, `PATCH /api/findings/{id}/triage`, the console
on the "Finding" page):

| State | Console | Requires | Applies to |
|---|---|---|---|
| `none` | to evaluate | — | all |
| `acknowledged` | taken on | — | open only |
| `accepted_risk` | risk accepted | reason and deadline, at most one year out | all |
| `false_positive` | false positive | reason | all |
| `fixed_pending_verification` | fixed, to verify | — | open only |

Alongside the state there are an **assignee** (free text; the console suggests
the SSO user), the **comments** (author, time, at most 4000 characters, not
editable), and the **history** (`GET /api/findings/{id}/history`): every change
of state or assignee, with who did it, the reason and the deadline given at the
time. Automatic changes have `sistema` as author and a cause (`expired`,
`resolved`, `seen_again`, `escalated`). Writing is for operator and admin, like
every other change, and ends up in the audit log.

Triage **does not touch the identity or the run history**: a plugin does not
see it, does not receive it as input, and cannot set it. The rules by which it
intersects the lifecycle:

- **A resolved finding that reappears keeps `false_positive` and
  `accepted_risk`** (until the deadline). These are decisions about the thing,
  not about the run: if the scanner stops seeing it for a week and then finds
  it again, the false positive stays a false positive.
- **Taken on and fixed end with resolution.** When a run resolves an
  `acknowledged` or `fixed_pending_verification` finding, the triage goes back
  to `none` (cause `resolved`); the assignee stays, so that if the finding
  reappears you know who had handled it.
- **A disproven fix goes back to taken on.** A `fixed_pending_verification`
  finding that a run still sees goes back to `acknowledged` (cause
  `seen_again`): the fix did not work, or is not yet in production.
- **An accepted risk whose severity rises must be re-evaluated.** If a run (or
  an enricher like `kev-check`) raises the severity of an `accepted_risk`
  finding, the triage goes back to `none` (cause `escalated`): the accepted
  risk was a different one. A false positive stays a false positive.
- **An expired accepted risk goes back to `none`.** Reads treat it that way
  from the moment of expiry (filters, counts, `due_at`/`overdue`, reports); a
  periodic host check (every hour, and at startup) rewrites the row with its
  entry in the history (cause `expired`). A deadline given as a day
  (`2027-01-10`) holds until the end of that day (UTC), like the rules of
  `finding-filter`.

Accepted risks (not expired) and false positives are **suppressed**:

- they are never overdue (`overdue` is false, the `overdue=true` filter does
  not find them), even though they keep `due_at`;
- they do not reach `sla-breaches@builtin`, which therefore does not re-emit
  them as `sla-breach`;
- they do not count in the dashboard's open findings (`open_total`,
  `open_by_severity`, the most at-risk hosts) or in the
  `checkmate_findings_open` metric: the dashboard counts them separately
  (`accepted_total`, `false_positive_total`, and `accepted_expiring_30d` for
  the risks expiring in the next 30 days).

The findings list (`GET /api/findings`, the export, the reports) shows them all
until you filter: `triage=active` removes the suppressed ones (it is the
"Active" view, the console default), `triage=suppressed` keeps only those,
`triage=<state>` one state, `assignee=` an assignee (`-` for none),
`expires_within=N` the accepted risks expiring within N days. The CSV export
has the triage columns at the end (`triage_state`, `triage_reason`,
`triage_expires_at`, `assignee`, `triage_updated_by`, `triage_updated_at`), and
the reports a "Triage" row for every finding that has one.

### Triage or `finding-filter`?

Both suppress, but at different points:

- **Triage** is a decision on a specific finding, made by a person after
  looking at it, with a reason, deadline, and history. It changes the console,
  the dashboard, the SLA deadlines, and `sla-breaches`; it does **not** change
  what the downstream nodes see in the run (notifications, tickets,
  correlations also receive the false positives). The exception is
  `finding-events@builtin`, which by default does not emit new, reopened, and
  changed suppressed findings (`include_suppressed` to have them); it always
  emits the resolved ones.
- **`finding-filter`** is a rule in the workflow, written before seeing the
  findings (by kind, asset, key, severity): it removes the findings from the
  list that reaches the downstream nodes, and therefore from the notifications
  and the tickets, but not from the history, which stays the scanner's.

An isolated false positive is marked with triage. A class of findings that must
never trigger a notification or a ticket (the `info` of a certain kind, a test
asset) is removed with `finding-filter` before the notifying node. The two
combine: `finding-filter` for known noise, triage for case-by-case decisions.

### When it is recorded, and the finding-events node

Findings are recorded **at the end of the run**, once all nodes have finished.
A node that needs to know what the run changed in the history,
`finding-events@builtin`, is for the engine a **barrier**: it starts last, when
nothing else of the run is in progress or ready to start, and just before it
the host records the findings collected so far (`RecordRunPartial`) and passes
it the transitions it wrote. The rules above apply here too, with two extra
tightenings:

- it resolves only if the outcomes so far are all successful (an error inside a
  loop round is enough to resolve nothing);
- it resolves only the findings of a node that has looked: findings without a
  node or orphans, for which the per-workflow rule holds, are resolved only at
  the end of the run, because a node coming later could still report them.

At the end of the run the full recording receives all the outputs: the findings
already recorded are found identical and do not produce duplicate events. The
finding-events ports (`new`, `resolved`, ...) are not called `findings`: they
are not ingested, and the node does not become the owner of anything. See the
[reference](../plugins/finding-events.md).

## Plugins that enrich or analyze findings

Some plugins do not scan anything: they receive the findings produced upstream
and enrich them (KEV, EPSS), correlate them, map them onto a framework, filter
them, or summarize them. Before writing one you need to know how the host
attributes findings to nodes.

### Whoever emits a fingerprint becomes its owner

At the end of the run the host collects the `findings` output of **every** node,
in the order of the results (topological, with the loop rounds in element
order: it does not change when branches run in parallel), and deduplicates by
fingerprint (`services/findings/ingest.go`, `collectNodes`):

- on a fingerprint tie the **highest** severity wins; on a severity tie the
  first to arrive stays, which is usually the upstream node;
- with the winning finding the host also saves the **node** that emitted it
  (`node_id`). That node is its owner;
- in the next run an open finding that nobody reports resolves only if its
  owner "looked": it was run successfully and emitted the `findings` output
  (see [The lifecycle](#the-lifecycle)).

Re-emitting a finding upstream therefore means being able to take its
ownership, with three consequences:

1. **Higher severity: ownership passes to the downstream node.** From then on
   it is the one deciding resolution. If in a run the upstream scanner does not
   look (host down) but the downstream node runs anyway and emits `findings`
   (for example because it has a second input that arrived), the finding comes
   out as "not seen" by the one that was looking and is **resolved as if it
   were fixed**.
2. **Same severity: it stays with the scanner**, but only because of the
   execution order. The changes made by the downstream node (title, detail,
   evidence) are lost, and a change of order in the graph can move the
   ownership. It is not a behavior to count on.
3. **Lower severity: it never reaches the history.** The scanner's wins.
   Lowering a severity by re-emitting the finding does not work.

### The four models

| Model | Examples | `findings` output | Ownership |
|---|---|---|---|
| New derived kinds | `risk-score`, `finding-correlate`, `compliance-map`, `vuln-priority-intel`, `sla-breaches@builtin`, `exposure-graph@builtin`, `llm-root-cause`, `fair-quant`, `fp-likelihood`, `cti-ioc-match` | Only findings of their own kinds (`risk`, `correlation`, `compliance`, `ssvc`, `attack-path`…), with the fingerprints of the source findings in `evidence` | Only of the derived fingerprints. The upstream findings stay the scanner's |
| Re-emission with the same fingerprint and higher severity | enrichers like `kev-check`, `epss`, and `exploit-intel` | The enriched findings, same triple `(Asset, Kind, Key)` | Passes to the enricher for the findings whose severity rises |
| Pure view | `remediation-advisor`, `llm-triage`, `finding-events@builtin`, `findings-report@builtin`, `asset-meta-sync@builtin` (which writes the hosts' metadata, not the findings) | None (finding-events uses `new`, `resolved`, `reopened`, `changed`, `events`) | None |
| Transformation that passes findings through | `finding-filter` | None: the list goes on `kept` | None. A downstream node that re-emitted `kept` on `findings` would become its owner |

**The recommended model is the first.** A derived finding has its own identity
and its own history: the `kev-exposed/10.0.0.5/22` issue is born when the chain
forms and resolves when one of the members disappears, without touching the
members' history. Rules for writing one:

- a new kind, in kebab-case, with the Key documented in the reference; the
  score or counts that change every run go in `Detail` or `Evidence`, not in
  the title (a different title is a "changed" event);
- the fingerprints of the source findings in `evidence` (`members`), so that
  the console and the other nodes find them again;
- ignore the derived kinds on input, your own and others', so as not to count
  the same thing twice. The list of the bundled plugins' derived kinds is
  `findingkit.KindDerivati` (today `risk`, `correlation`, `compliance`,
  `sla-breach`, `root-cause`, `attack-path`, `ssvc`, `risk-quant`,
  `fp-candidate`, `ioc-match`), and `findingkit.Derivato` and
  `findingkit.SenzaDerivati` are the filters to use; a new derived kind goes
  added there;
- emit `findings` only if the input is complete. An upstream branch that did
  not look does not fire its edge, and the analysis node runs with only the
  branches that arrived: the derived findings that depend on the missing branch
  would be resolved. The bundled plugins have `expected_inputs` for this: with
  fewer inputs arrived they do not emit `findings` (the derived ones stay open)
  and say so in a warning. With a single input the problem does not arise: if
  the branch does not fire, the node comes out as `SKIPPED` and does not look.

**Enrichers that re-emit with higher severity** (the case of `kev-check` and
`epss`, which raise the severity of CVEs in KEV or with high EPSS):

- same triple `(Asset, Kind, Key)`: it is the same finding, which becomes
  "changed" when the severity rises;
- a single findings input, or a guard like `expected_inputs`: with more
  branches, a branch that does not arrive would resolve the findings the
  enricher owns;
- if the enrichment source does not respond (KEV feed unreachable), **do not
  emit `findings`**: the half-enriched list would resolve the findings the
  enricher already owns. Pass the findings downstream on another port;
- re-emit all the findings of the enriched kind that arrive, not just the
  changed ones: a finding that returns to the scanner's severity returns to the
  scanner too, and rightly so;
- a severity cannot be lowered: an accepted risk is marked with triage
  (`accepted_risk`, see [Triage](#triage)), or removed from the downstream
  nodes' view with `finding-filter`, which leaves the history intact.

**Transformations.** The `filter`, `list-ops`, `collect`, `merge` nodes have no
`findings` output: they pass the lists through on `out` and are never owners. A
transformation plugin that must let some findings go on does the same, with a
port of a different name (type `findings`, name `kept`, `out`, ...): the type
serves the connections, it is the **name** `findings` that the host ingests.

### Multiple input branches

The engine keeps one value per port: two edges on the same input port do not
sum, one remains. To analyze the findings of several scanners:

- different input ports: the bundled analysis plugins have `findings`,
  `findings_b`, and `findings_c`, and accept on each a list of findings, a list
  of lists (from `collect`), or an object containing them (from `merge`);
- or `merge` (up to six branches, ports `a`-`f`) or `collect` (the rounds of a
  loop) before the analysis node.

The bundled plugins deduplicate the input with the host's rule (on a
fingerprint tie the highest severity wins), so they see the same findings that
will end up in the history.

## Relations

A finding says what is wrong on an asset; it does not say how the assets are
connected. A workload running on a node, a service exposed by a load balancer,
an identity that can assume a role: these are **relations**, and they serve
those who reconstruct the attack paths (exposure-graph) starting from what the
inventories (k8s-audit, cspm-check) see.

Relations travel on a conventional port, like findings:

| | Value |
|---|---|
| Port name | `relations` (`findingkit.PortaRelazioni`) |
| Port type | `relations` (`findingkit.TipoRelazioni`) |
| Content | a list of relation objects |

A `relations` port connects to another `relations` or to an `any`. Besides
passing them to the downstream nodes, the host **materializes** them: at the
end of the run, for every node run successfully that emitted the port (in all
rounds, if it is in a loop), it saves its relations in the `relations` table in
place of the previous run's (`services/relazioni`). They do not have a
lifecycle like findings: they are the snapshot of the node's last successful
run. A node that was skipped, failed, or reused by a resume leaves its own as
they were; deleting the node or the workflow deletes them.
[exposure-graph](../plugins/exposure-graph.md) reads them back, thus joining
the inventories of different workflows.

```json
{
  "src": "5d0e6c7b0c2f4b1e9a8f7d6c5b4a3e2d",
  "dst": "9b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e",
  "type": "runs-on",
  "attributes": {"namespace": "prod"},
  "src_label": "prod/deployment/api",
  "src_kind": "workload",
  "dst_label": "worker-1",
  "dst_kind": "node"
}
```

| Field | Required | Meaning |
|---|---|---|
| `src`, `dst` | yes | Fingerprints of the ends: 32 lowercase hex digits. That of a finding (`Finding.Fingerprint()`, the same by which the host knows it) or that of an entity (`findingkit.ImprontaEntita(tipo, id)`) |
| `type` | yes | Relation type, kebab-case, at most 64 characters |
| `attributes` | no | Edge data (port, protocol, namespace, permissions): at most 32 keys and 4 KiB. No secrets: it is data that reaches the console |
| `src_label`, `dst_label` | no | Readable labels for the ends, at most 256 characters, without control characters |
| `src_kind`, `dst_kind` | no | Type of the ends in kebab-case (`asset`, `service`, `workload`, `image`, `node`, `identity`, `role`, `finding`) |

An entity's fingerprint is `sha256("entity\x00" + tipo + "\x00" + id in
lowercase)`, truncated to 16 bytes like the findings'. Two plugins that talk
about the same entity with the same type and the same identifier produce the
same fingerprint, and their edges join in the same graph without further
coordination. For the identifier the asset rule holds: for an asset it is the
asset of its findings (`web.example.com`, `10.0.0.5`), for an image the
reference as container-scan writes it.

The shared relation types, constants in `findingkit`:

| `type` | From → to | Example |
|---|---|---|
| `exposes` | asset → service | `web.example.com` → `web.example.com:443/https` |
| `routes-to` | load balancer, ingress, service → service or workload | ingress `shop` → `prod/deployment/api` |
| `runs` | workload → image | `prod/deployment/api` → `ghcr.io/example/api:1.2` |
| `runs-on` | workload → node or host | `prod/deployment/api` → `worker-1` |
| `can-assume` | identity → role | service account `ci` → role `admin` |
| `can-access` | identity or workload → resource | `prod/deployment/api` → bucket `backups` |
| `member-of` | asset or user → group | `10.0.0.5` → `dmz` |
| `has-finding` | entity → finding (finding fingerprint) | `ghcr.io/example/api:1.2` → `npm/lodash/CVE-2021-23337` |

The `internet` entity (type `internet`, `findingkit.ImprontaInternet`) is the
origin of the attack paths: an edge from internet (`findingkit.DaInternet`)
says that the destination end is reachable from the public network, for example
`routes-to` toward the service of a public load balancer or `can-access` toward
a bucket readable by anyone. exposure-graph treats every end of type `internet`
as internet.

For exposure-graph `exposes` and `routes-to` are reachability edges; `runs`
makes the workload inherit the image's weaknesses; `member-of` connects a
group's members; all the others, including those it does not know, are control
edges, traversed only by a compromised entity (see the
[reference](../plugins/exposure-graph.md#cosa-fa)).

A plugin can use other kebab-case types: whoever does not know them draws them
as generic edges. The ones already in use: `has-address` (node → IP, from
k8s-audit), `runs-as` (workload → service account, from k8s-audit),
`encrypted-by` (secret → KMS key, from cspm-check).

`findingkit` has the tools to produce and read them:

```go
rs := []findingkit.Relazione{
	findingkit.NuovaRelazione("workload", "prod/deployment/api", findingkit.RelEsegue, "image", ref),
	findingkit.VersoFinding("image", ref, f), // has-finding verso un finding emesso
}
dati[findingkit.PortaRelazioni] = findingkit.RelazioniData(rs)
render := findingkit.RenderGrafo(rs) // per un nodo con UI "graph"

// a valle: stesse forme di Raccogli (lista, collect, merge)
r := findingkit.RaccogliRelazioni(in.Data, findingkit.PortaRelazioni)
// r.Relazioni valide e senza doppioni (stessi src, dst e type),
// r.Scartate, r.Doppioni, r.Oltre (oltre 20000)
```

`RenderGrafo` produces the render of the `graph` UI
([02-contract.md](02-contract.md#ui-e-render)): the console draws nodes and
edges with their type, up to 500 nodes and 2000 edges.

## Kind catalog

Kinds are a convention shared between plugins: two plugins that find the same
thing use the same kind and the same Key shape, so that the finding stays one.
The table reports the expected shape; the exact Keys of each plugin are in its
reference in [../plugins/](../plugins/).

| Kind | Plugin | Asset | Key | Key example |
|---|---|---|---|---|
| `open-port` | `port-scan`, `nmap-scan` | IP or hostname | `<protocol>/<port>` | `tcp/22` |
| `cve` | `cve-lookup`, `shodan-host`, `nuclei-scan` | host of the nmap row; the target's host for `nuclei-scan` | CVE identifier | `CVE-2024-6387` |
| `tls-certificate` | `tls-check` | host | aspect of the certificate; on a port other than 443 with `:<port>` | `expiry`, `chain`, `hostname`, `weak-key:8443` |
| `tls-protocol` | `tls-check`, `tls-deep` | host | accepted protocol (`tls-check`); `<service>/<port>/<version>` for `tls-deep`, on STARTTLS and implicit-TLS services other than HTTPS and for SSLv3 | `tls1.0`, `smtp/25/tls1.0`, `tls/443/ssl3` |
| `tls-cipher` | `tls-deep` | host | `<port>/<version>/<IANA suite>`, only for weak suites | `443/tls1.2/TLS_RSA_WITH_3DES_EDE_CBC_SHA` |
| `tls-revocation` | `tls-deep` | host | `<port>/<check>` | `443/revoked`, `636/no-revocation-info`, `443/ocsp-stapling` |
| `http-header` | `http-headers` | `scheme://host/path`, without query or credentials | header in lowercase, `set-cookie:<name>`, `https-redirect` | `strict-transport-security` |
| `web-vuln` | `nuclei-scan` | `scheme://host[:port]` plus the URL's path, without trailing slash, query, or credentials; the host for a target without a scheme | `<template id>` or `<template id>/<matcher>` | `CVE-2021-41773/lfi`, `git-config` |
| `http-exposure` | `http-exposure` | `scheme://host[:port]` plus the base's path, without trailing slash or query | checked path | `/.git/HEAD`, `/.env`, `/actuator/heapdump` |
| `content-discovery` | `content-discovery` | `scheme://host[:port]` plus the base's path, without trailing slash or query | found path, relative to the base, with the trailing slash for directories | `/admin/`, `/.env`, `/admin/backup.zip` |
| `web-misconfig` | `web-misconfig` | `scheme://host[:port]` plus the URL's path, without trailing slash or query | check; `directory-listing:<path>` for the listing | `cors-reflected-origin`, `trace-enabled`, `security-txt`, `directory-listing:/uploads/` |
| `web-technology` | `web-fingerprint` | `scheme://host[:port]` of the final page | name of the technology in the signatures table | `nginx`, `wordpress`, `jquery`, `cloudflare` |
| `eol-software` | `web-fingerprint` | `scheme://host[:port]` of the final page | `<product>/<cycle>` from endoflife.date; never without a version | `nginx/1.18`, `php/7.4`, `jquery/1` |
| `js-secret` | `js-secrets` | `scheme://host[:port]` of the site | `<rule>/<fingerprint>` (`secretmask.Chiave`) | `github-pat/3f2a9c0d1e4b`, `aws-secret-access-key/9b8c7d6e5f4a` |
| `source-map` | `js-secrets` | `scheme://host[:port]` of the site | `sourcemap/<path>`; `sourcemap/<host><path>` for a map on a CDN | `sourcemap/static/js/main.3f2a.js.map` |
| `auth-surface` | `auth-surface` | `scheme://host[:port]` plus the base's path, without trailing slash or query | `login<path>/<check>` (path of the login page without the trailing slash, empty for the root), `admin/<product>/exposed` | `login/admin/login/http`, `login/no-csrf`, `admin/phpmyadmin/exposed` |
| `jwt` | `auth-surface` | like `auth-surface` | `<source>/<check>`; source `cookie:<name>`, `page:<path>`, or `token_env` | `cookie:session/alg-none`, `page:/login/no-exp`, `token_env/alg-hs256` |
| `oauth-config` | `oidc-audit` | expected issuer: `scheme://host[:port]/path`, without trailing slash | `<host of the issuer or SAML metadata>/<check>`; `/<kid>` or `/<sha256[:12]>` for keys and certificates | `sso.example.com/alg-none`, `sso.example.com/jwks-weak-key/rsa1`, `sso.example.com/saml-http-endpoint` |
| `api-exposure` | `api-surface` | `scheme://host[:port]` of the site | `spec<spec path>`, `op-unauth/<METHOD><template>`, `server-http/<host>`, `server-staging/<host>`, `server-internal/<host>`, `graphql/introspection`, `graphql/ide`, `docs-ui<path>` | `spec/openapi.json`, `op-unauth/DELETE/users/{id}`, `graphql/introspection` |
| `dast-alert` | `zap-baseline` | `scheme://host[:port]` of the site, without the default port | `<ZAP id>/<path pattern>`: alertRef of the passive rule (or pluginid) and path with the variable segments replaced (`{n}`, `{uuid}`, `{hex}`, `{token}`, `{date}`), without query; `<ZAP id>/*` with `group_by: alert` | `10038/`, `10020-1/account/{n}`, `10003/static/js/jquery.min.js`, `10202/*` |
| `dns-mail` | `dns-mail` | domain | check | `spf`, `spf-all`, `spf-lookups`, `dmarc`, `mx`, `caa`, `mta-sts` |
| `dns-audit` | `dns-audit` | domain (zone apex) | check; `<check>/<nameserver>` for the checks done on each nameserver | `axfr/ns1.example.net`, `open-resolver/ns2.example.net`, `lame/ns3.example.org`, `single-ns`, `ns-same-network`, `wildcard`, `dnssec`, `dnssec-ds`, `dnssec-signature` |
| `change-watch` | `change-watch` | host (`tls`), name (`dns`), `scheme://host[:port]` (`http`) | the object's `id`, or `<type>/<object>` | `tls/www.example.com:443`, `dns/example.com/A,MX`, `http/https://www.example.com/login` |
| `domain` | `rdap-domain` | registered domain (punycode, lowercase) | check | `expiry`, `dnssec`, `transfer-lock` |
| `ssh-algorithm` | `ssh-audit` | host | `<category>/<algorithm>` (`kex`, `hostkey`, `cipher`, `mac`), or `banner`, `kex/strict-kex-missing` | `kex/diffie-hellman-group1-sha1` |
| `db-exposure` | `db-exposure` | host | `<service>/<port>` | `redis/6379`, `kubelet/10250` |
| `cloudnative-exposure` | `cloudnative-exposure` | host | `<service>/<check>`; `<service>/detected` for the reachable service | `kube-apiserver/anonymous-access`, `ray/dashboard-exposed`, `grafana/detected` |
| `package-vuln` | `osv-lookup`, `container-scan`, `winrm-inventory` | inventory host, SBOM application, image reference | `<ecosystem>/<package>/<vulnerability id>`; for `winrm-inventory` `windows/<release>/<CVE>` from the MSRC FixedBuild | `Debian/openssl/CVE-2024-0727`, `npm/lodash/CVE-2021-23337`, `windows/server-2022/CVE-2024-38063` |
| `image-trust` | `image-trust` | image reference as given (or the config's `asset`) | check; `mutable-tag/<tag>` for the tag, `base-eol/<product>` with the endoflife.date slug | `unsigned`, `signature-identity-mismatch`, `no-provenance`, `mutable-tag/latest`, `base-eol/debian` |
| `license-policy` | `sbom-generate` | image reference (or the config's `asset`) | `<SPDX license>/<purl without version>`; `NOASSERTION/...` for a component without a license | `AGPL-3.0-only/pkg:npm/ghostscript-js`, `NOASSERTION/pkg:npm/@acme/mystery` |
| `subdomain` | `subdomain-enum` | queried domain | the subdomain's full name | `dev.example.com` |
| `subdomain-takeover` | `subdomain-takeover` | checked subdomain | catalog service id, `dangling-cname` off-catalog | `github-pages`, `azure-websites`, `dangling-cname` |
| `dangling-dns` | `dangling-dns` | checked name (for `ns/` the apex of the delegated zone) | `a/<ip>`, `ns/<nameserver>`, `mx/<mail server>` | `a/3.5.1.10`, `ns/ns1.dead-dns.net`, `mx/mail.expired-mail.com` |
| `edge-exposure` | `edge-shield` | examined name | `origin-bypass/<ip>`, `mixed-edge/<provider>`, `no-waf` | `origin-bypass/198.51.100.20`, `mixed-edge/cloudflare`, `no-waf` |
| `shadow-asset` | `surface-scope` | the off-inventory name or IP | `name/<fqdn>` or `ip/<address>` | `name/dev.example.com`, `ip/203.0.113.40` |
| `netblock-asset` | `netblock-recon` | the seed: `AS<number>`, CIDR, or IP | `ip/<address>` | `ip/203.0.113.10` |
| `ct-certificate` | `ct-monitor` | watched domain | `<issuer-ski>/<serial>`: Authority Key Identifier and serial number in lowercase hex | `a84a6a63047dddbae6d139b7a64565eff3a8eca1/3a1f09c2b4e5d6` |
| `lookalike-domain` | `lookalike-domains` | own domain (registrable) | the lookalike domain in punycode, lowercase | `exmple.com`, `xn--xample-2of.com` |
| `reputation` | `dnsbl-check` | IP or domain | `dnsbl/<list>` | `dnsbl/zen.spamhaus.org` |
| `exposure` | `asn-lookup` | IP | `geo/asn` | `geo/asn` |
| `threat-intel` | `threat-intel`, `greynoise`, `tls-deep` | IP or domain | `<source>/<type>`; `sslbl/certificate`, with `:<port>` outside 443, for `tls-deep` | `urlhaus/domain`, `threatfox/ip`, `abuseipdb/ip`, `virustotal/domain`, `greynoise/ip`, `sslbl/certificate` |
| `internet-exposure` | `shodan-host` | IP | `<transport>/<port>` | `tcp/443` |
| `breach-exposure` | `breach-check` | domain | breach name in HIBP | `Adobe`, `LinkedIn` |
| `stealer-exposure` | `leak-exposure-monitor` | domain | `stealer-logs/<scope>`, scope `email-domain` (domain accounts) or `website-domain` (credentials for the site); the counts only in evidence | `stealer-logs/email-domain`, `stealer-logs/website-domain` |
| `code-leak` | `leak-exposure-monitor` | the searched term (a lowercase domain) | `github/<owner>/<repository>` in lowercase; `github/total` with `granularity: term` | `github/terzo/esempio`, `github/total` |
| `cloud-exposure` | `cloud-inventory` | cloud resource: `s3://<bucket>` | `<service>/<check>` | `s3/public-access-block`, `s3/public-policy` |
| `smtp` | `smtp-check` | host | check | `banner`, `starttls-missing`, `auth-cleartext`, `vrfy-enabled`, `open-relay` |
| `ftp` | `ftp-check` | host | check | `banner`, `anonymous-login`, `cleartext-only` |
| `snmp` | `snmp-check` | host | `community/<name>`; `community/custom-<fingerprint>` for non-default communities | `community/public` |
| `service-banner` | `banner-grab` | host | `<protocol>/<port>`, like `open-port` | `tcp/22` |
| `ntp` | `ntp-check` | host | check | `mode6-readvar`, `mode7-monlist` |
| `smb` | `smb-audit` | host | `smb/<check>` | `smb/service`, `smb/v1`, `smb/signing-not-required`, `smb/encryption-unsupported`, `smb/null-session` |
| `os-eol` | `smb-audit`, `ad-ldap-audit`, `ssh-host-inventory`, `winrm-inventory` | host (for `ad-ldap-audit` the computer's DNS name) | `os-eol/windows/<build>`; `os-eol/<product>/<cycle>` from endoflife.date for Linux | `os-eol/windows/10.0.19045`, `os-eol/debian/10`, `os-eol/centos/7` |
| `host-config` | `ssh-host-inventory`, `winrm-inventory` | host | check; `sshd/<directive>` for the effective sshd configuration; `windows/<check>`, with `/<profile>` or `/<volume letter>` for firewall and BitLocker | `security-updates-pending`, `reboot-required`, `sshd/permit-root-login`, `sshd/password-authentication`, `windows/defender-realtime-off`, `windows/firewall-disabled/public`, `windows/bitlocker-off/c`, `windows/wdigest-cleartext` |
| `identity` | `ad-ldap-audit` | domain; the computer's DNS name for `ad/laps-missing` | `ldap/<check>`, `ad/<check>`, `ad/pso/<name>/<check>`, `ad/account/<sam>/<check>` (sAMAccountName in lowercase), `ad/accounts/<check>` with `aggregate_accounts` | `ldap/anonymous-search`, `ad/krbtgt-age`, `ad/password-policy/min-length`, `ad/account/svc-sql/user-spn`, `ad/laps-missing` |
| `endpoint-coverage` | `endpoint-coverage` | host as it arrives on input | `edr/<check>` or `mdm/<check>` | `edr/missing`, `edr/stale`, `edr/av-disabled`, `mdm/noncompliant` |
| `remote-access` | `remote-access-audit` | host | `<service>/<check>`; with `:<port>` outside the standard port | `rdp/nla-not-required`, `rdp/standard-security`, `vnc/no-auth`, `vnc/weak-auth:5901`, `telnet/cleartext`, `x11/open-access` |
| `lan-service` | `lan-discovery` | device IP (or the hostname given as target) | `<protocol>/<check>` | `nbns/enabled`, `mdns/unicast-response`, `ssdp/exposed`, `upnp/igd-exposed`, `wsd/exposed`, `llmnr/query-emitted`, `nbns/query-emitted` |
| `bmc` | `printer-bmc-audit` | host | `ipmi/<check>` or `redfish/<check>` | `ipmi/v1.5-enabled`, `ipmi/anonymous-login-enabled`, `ipmi/rakp-exposure`, `ipmi/cipher-zero-advertised`, `redfish/unauthenticated-access` |
| `printer` | `printer-bmc-audit` | host | `ipp/<check>`; `raw-<port>-open` for the raw port | `ipp/service`, `ipp/no-tls`, `ipp/no-authentication`, `raw-9100-open` |
| `ot-service` | `ot-identify` | host | `<protocol>/<port>`, protocol among `modbus`, `s7`, `enip`, `dnp3`, `iec104`, `opcua`, `fox`, `codesys`, `pcworx`, `fins`, `srtp`, `hart-ip`, `proconos`, `crimson`, `melsec` | `modbus/502`, `s7/102`, `enip/44818`, `dnp3/20000` |
| `iac-misconfig` | `iac-scan` | repository URL (without `.git`) or the config's `asset` | `<check>/<file>/<resource>` (line and commit only in evidence) | `AWS-0086/infra/s3.tf/aws_s3_bucket.logs`, `DS-0002/Dockerfile` |
| `code-secret` | `iac-scan`, `repo-scan` | like `iac-misconfig` | `<rule>/<file>/<fingerprint>` (`secretmask`); for `repo-scan` also the secrets left only in recent history (commit in evidence) | `aws-access-key-id/deploy/.env/3f2a9c0d1e4b`, `github-pat/.env/da6666163a06` |
| `sast` | `repo-scan` | repository URL (without `.git`) or the config's `asset` | `<rule>/<file>/<lines fingerprint>`: sha256[:12] of the lines found with whitespace normalized, the line in evidence | `checkmate-python-yaml-unsafe-load/src/app.py/118300808fa1` |
| `scanner-vuln` | `scanner-import` | host IP or name (Nessus, Greenbone, Qualys); `scheme://host[:port]` (Burp); the repository (SARIF) | `<source>/<check id>`; for SARIF `<tool>/<ruleId>/<file>`. Ports, paths, and lines in evidence, the CVEs in `evidence.cves` | `nessus/97833`, `greenbone/1.3.6.1.4.1.25623.1.0.117777`, `qualys/38173`, `burp/5244416`, `semgrep-oss/js.xss/app/views.js` |
| `cloud-misconfig` | `scanner-import` (Prowler) | the cloud resource (ARN, ID); the config's `asset` if given | `<product>/<check>`; with a fixed `asset` `<product>/<check>/<resource>` | `prowler/s3_bucket_level_public_access_block` |
| `k8s-misconfig` | `scanner-import` (kubescape, trivy k8s) | the cluster | `kubescape/<check>/<resource>`, `trivy/<ID>/<namespace>/<kind>/<name>` | `kubescape/C-0057/apps/v1/shop/Deployment/api`, `trivy/KSV001/default/Deployment/nginx` |
| `k8s-misconfig` | `k8s-audit` | `k8s://<cluster>` | `<check>/<namespace>/<kind>/<name>[/<container>]`, kind in lowercase, `_` as the namespace of cluster resources | `privileged/shop/deployment/api/api`, `no-network-policy/shop/namespace/shop`, `cluster-admin-binding/_/clusterrolebinding/ci-admin` |
| `cloud-misconfig` | `cspm-check` | `aws://<account>`, `azure://<subscription>` | `<check>/<region>/<resource>`; region `global` for IAM and account checks, resource `<resource group>/<name>` on Azure | `sg-admin-port-open/eu-west-1/sg-0abc`, `iam-user-mfa/global/alice`, `storage-min-tls/westeurope/rg-prod/sa1` |
| `secrets-posture` | `cspm-check` (secrets module) | like `cloud-misconfig` | `<check without secrets.>/<region>/<resource>` (secret name, KMS key id, `<resource group>/<vault>`) | `rotation-disabled/eu-west-1/prod/db`, `kms-rotation/eu-west-1/1234abcd-12ab-34cd-56ef-1234567890ab`, `keyvault-purge-protection/westeurope/rg-prod/kv1` |
| `node-benchmark` | `scanner-import` (kube-bench) | the node (the config's `asset`) | `cis-<check number>` | `cis-4.2.1` |
| `stale-ci` | `cmdb-import` | the CI's host | `cmdb/stale/<CI id>`, only after `stale_after` consecutive absences from discovery | `cmdb/stale/0123456789abcdef0123456789abcdef`, `cmdb/stale/web01.example.com` |
| `registry-misconfig` | `registry-audit` | registry host (`docker.io` for Docker Hub, `<account>.dkr.ecr.<region>.amazonaws.com`, `ghcr.io`, ...) | `<check>/<repository>`; `<check>/*` for checks on the whole registry | `public/acme/api`, `mutable-tags/prod-api`, `scan-on-push-disabled/progetto/app`, `anonymous-catalog/*`, `admin-user-enabled/*` |
| `risk` | `risk-score` | host | `asset-score` (one per asset) | `asset-score` |
| `correlation` | `finding-correlate` | host; the CVE for `cve-spread`; `secret/<fingerprint>` for `secret-in-production` | `<rule>/<host>`, `<rule>/<host>/<port>`, `<rule>/<CVE>`, `<rule>/secret/<fingerprint>` | `kev-exposed/10.0.0.5/22`, `cve-spread/CVE-2024-6387`, `secret-in-production/secret/3f2a9c0d1e4b` |
| `root-cause` | `llm-root-cause` | `workflow` (config `asset`): a cluster spans several assets | `<anchor>/<value>`; anchor `package` (`<ecosystem>/<package>`), `cve`, `config` (`<kind>/<key>`), `owner` | `package/Debian:12/openssl`, `cve/CVE-2024-6387`, `config/http-header/strict-transport-security`, `owner/team-web` |
| `fp-candidate` | `fp-likelihood` | that of the source finding | `<kind>/<key>` of the source finding (`<kind>/<fingerprint>` if longer than 400 characters); the source fingerprint in `evidence.origin_fingerprint` | `cve/CVE-2024-6387`, `package-vuln/Debian:12/openssh/CVE-2024-6387` |
| `risk-quant` | `fair-quant` | host | `annualized-loss` (one per quantified asset); the P10-P90 amounts only in detail and evidence | `annualized-loss` |
| `sla-breach` | `sla-breaches@builtin` | that of the overdue finding | fingerprint of the overdue finding | `3f2a9c0d1e4b5a6978c1d2e3f4a5b6c7` |
| `attack-path` | `exposure-graph@builtin` | target's host; the label for an entity without a host | `<entry point fingerprint>/<target fingerprint>` (`findingkit.ImprontaEntita`) | `5d0e6c7b0c2f4b1e9a8f7d6c5b4a3e2d/9b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e` |
| `compliance` | `compliance-map` | `workflow` (config `scope`); the host with `granularity: asset` | `<framework>/<control>` | `cis/7.7`, `iso27001/A.8.8`, `nis2/21(2)(h)` |
| `ssvc` | `vuln-priority-intel` | that of the source findings | CVE identifier; the decision is in the title and evidence | `CVE-2024-6387` |
| `vendor-advisory` | `csaf-advisory` | asset of the inventory item (service host, package or manual-entry asset) | `<publisher>/<tracking_id>`, publisher is the host of the CSAF namespace without `www.`; the CVEs in `evidence.cves` | `siemens.com/SSA-123456`, `redhat.com/RHSA-2024:1234` |
| `ioc-match` | `cti-ioc-match` | asset on which the observable was seen | `<platform>/<type>/<value>`, type among `ip`, `domain`, `x509-sha256`, `x509-sha1`, `jarm`, `ja4`, `ja4s`, `ja3s`, `ja3` | `misp/ip/203.0.113.7`, `taxii/domain/evil.example`, `opencti/x509-sha256/ab12…` |
| `ransomware-victim` | `ransomware-watch` | observed domain; the company name for a target without a domain | `<source>/<group>/<announcement>` (group and announcement as slugs; the announcement is the source id or the victim's name) | `ransomware.live/lockbit3/abc123`, `ransomlook/medusa/shop-example-org` |

The exact Keys, with severity and meaning, are in each plugin's reference in
[../plugins/](../plugins/).

A new kind is added when none of these describes the finding: in kebab-case,
singular, with the Key shape documented in the plugin's reference.

### A finding's CVEs

The `kev-check`, `epss-score`, and `exploit-intel` enrichers read a finding's
CVEs with `enrich.CVEsDi` (`plugins/enrich`), and enrich only the findings from
which they derive at least one:

| Kind | Where the CVEs are read from |
|---|---|
| `cve` | the Key |
| `package-vuln` | the last segment of the Key (`Debian/openssl/CVE-2024-0727`) |
| `scanner-vuln`, `vendor-advisory`, `ssvc` | the Key if it is a CVE, then the `evidence.cves` list, in order, at most 50 |

Only the canonical form `CVE-AAAA-NNNN` counts; duplicates and values of
another type are ignored. A plugin that emits one of these kinds and knows the
CVEs therefore puts them in `evidence.cves` as a list of strings, and the
enrichers apply themselves: a scanner rule with several CVEs (Nessus, a CSAF
advisory) enters KEV if any one of them does, takes the highest EPSS, and sums
the exploits of all of them. When there is more than one CVE, the enricher's
evidence says which one decided (`kev.cveID`, `epss.cve`). `evidence.cves` in
the other kinds is not read: an `open-port` stays an `open-port`.

### Secret Keys

The plugins that find secrets build the Key with `secretmask.Chiave`
(`plugins/secretmask`): `<rule>/.../<fingerprint>`, where the fingerprint is
the first 12 hex digits of SHA-256 with domain separation of the normalized
secret. It is the same across all plugins, so the same secret found in the JS
bundle and in the repository correlates by fingerprint. The secret must never
go in the Key, title, evidence, result, logs, or errors: in evidence go
`secretmask.Evidenza` (masked value, fingerprint, ruleset, and version), in the
texts `secretmask.Redigi`, and the tests verify it with `secretmask.Trapela`.
