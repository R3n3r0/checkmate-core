# exposure-graph

Category `transform`, node built into the host: ID `exposure-graph@builtin`
(`services/exposuregraph`). It is neither an installable plugin nor a binary:
it runs in the host process, like [sla-breaches](sla-breaches.md), because it
reads from the database the open findings of all workflows, their triage, the
host metadata (Asset page) and the materialized relations of the runs, which an
isolated plugin does not see. It absorbs `cloud-attack-path`: the same search
applies both to the scanners' hosts and to the entities of the cloud and
Kubernetes inventories.

## What it does

It assembles an **exposure graph** and searches it for the **attack paths from
the internet to the crown jewels**:

- the **nodes** are the hosts of the findings, the entities of the
  [relations](../plugin-dev/03-findings.md#relazioni) (services, workloads,
  images, identities, roles, buckets...), the network zones of the config and
  the origin, `internet`;
- the **findings** are not nodes: they are the **weaknesses** of the entity
  they belong to. An open finding, not suppressed by triage, from
  `pivot_severity` upward (default `high`) makes the host of its asset (port
  included) compromisable, or the entity that references it with a
  `has-finding` edge. A workload inherits the weaknesses of the image it runs
  (`runs` edge). The derived kinds (`risk`, `correlation`, `compliance`,
  `sla-breach`, `root-cause`, `ssvc`, `risk-quant`, `fp-candidate`,
  `ioc-match` and `attack-path` itself) do not count;
- the **edges** are of two classes. **Reachability** edges (`exposes`,
  `routes-to`, and from a zone to its hosts): whoever is on one end reaches the
  other. **Control** edges (`runs-on`, `can-assume`, `can-access`, `member-of`
  toward the group, and every type the node does not know): they are traversed
  only from an already compromised entity;
- an entity is **compromised** if it has a weakness or if it has been reached
  through a control edge: whoever controls a workload has its identity, whoever
  has the identity assumes the roles it can assume.

A **path** goes from an entry point to a target, in at most `max_depth` edges,
and ends up compromising the target. For each entry point → target pair the
node keeps the shortest path (on a tie, the one with the lowest fingerprints:
the same at every run) and emits an `attack-path` finding.

**Entry points** are the entities reachable from the internet:

- the hosts with an open finding of `entry_kinds` (default `internet-exposure`
  from shodan-host, `shadow-asset` from surface-scope, `edge-exposure` from
  edge-shield, `cloud-exposure` from cloud-inventory);
- the hosts with a tag in `entry_tags` (default `internet-facing`);
- the hosts that are a **public IP** (`public_ips_are_entries`, default true:
  not private, loopback, link-local or CGNAT; a name does not count, the node
  does not resolve DNS);
- the entities with an edge **from internet** (`findingkit.DaInternet`, or an
  end of type `internet`): a public load balancer, a security group open to
  `0.0.0.0/0`, a public bucket;
- the hosts and entities in `entry_hosts`.

**Targets** (crown jewels) are:

- the hosts with criticality from `target_criticality` upward (default
  `critical`, Asset page), or with a tag in `target_tags` (default
  `crown-jewel`);
- the entities of the types in `target_kinds` (`bucket`, `secret`, `role`,
  `workload`, `operation`...);
- the hosts and entities in `target_hosts`.

Without relations the graph has only the hosts, and the paths are the crown
jewels **directly exposed** with a weakness; the **zones** of the config add
lateral movement inside a flat segment (from a compromised host to the other
hosts of the same zone). The edges between hosts, workloads and identities come
from the relations: those of the run (`relations` input) and the
**materialized** ones, which the host saves at the end of a run for each node
that emits the `relations` port (table `relations`, one snapshot per node: a
successful run of the node replaces its own, a skipped or failed one leaves
them). This way a workflow with the Kubernetes inventory and one with the
scanners merge into the same graph.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `source` | string | `both` | `history`: open findings and materialized relations from the database; `run`: only the `findings` and `relations` inputs; `both`: both |
| `workflow_ids` | list of integers | all | History scope (findings and relations). Only with `history` or `both`; at most 100 |
| `max_depth` | integer | 4 | 1–6 edges between entry point and target |
| `max_paths` | integer | 100 | 1–1000. Beyond that, the node does not emit `findings` |
| `max_findings` | integer | 20000 | 1–50000 open findings read from history. Beyond that, the node does not emit `findings` |
| `pivot_severity` | string | `high` | `low`, `medium`, `high`, `critical`: from which severity a finding is a weakness |
| `entry_kinds` | list | see above | Kinds in kebab-case that make a host an entry point. `[]` = none |
| `entry_tags` | list | `internet-facing` | Tags of the exposed hosts. `[]` = none |
| `entry_hosts` | list | — | Hosts (or assets with a scheme, reduced to the host) or entity labels |
| `public_ips_are_entries` | boolean | true | Public IPs are entry points |
| `target_criticality` | string | `critical` | Minimum criticality of the crown jewels; `none` = none by criticality |
| `target_tags` | list | `crown-jewel` | Tags of the crown jewels. `[]` = none |
| `target_hosts` | list | — | Hosts or entity labels always a target |
| `target_kinds` | list | — | Entity types always a target (not `internet`) |
| `zones` | JSON (textarea) | — | List of `{name, cidrs}`: at most 50 zones of 1–50 CIDRs, distinct names |
| `expected_inputs` | integer | 0 | 0–2, with `run` or `both`: below this number of arrived inputs the node does not emit `findings` |
| `timeout_seconds` | integer | 30 | 1–120. Beyond that, the search stops and the node does not emit `findings` |

The lists have at most 200 values. Out-of-range values are rejected, not
clamped; unknown fields too, including inside `zones`. The config is checked
when the workflow is saved.

## Inputs and outputs

Without inputs the node is a source, to be started with a cron trigger
(`source: history`). The inputs are optional:

| Port | Type | Contents |
|---|---|---|
| `findings` (input) | `findings` | The findings of the current run (in the collect and merge forms). With `source: run` a false positive or an accepted risk in history stays excluded |
| `relations` (input) | `relations` | The relations of the current run: api-surface, the cloud and Kubernetes inventories |
| `findings` | `findings` | One `attack-path` finding per path, from the most severe. Empty list if there are none. **Absent** if a cap is exceeded, an expected input is missing or the search runs out of time |
| `graph` | `graph` | The subgraph of the paths (`nodes`, `edges`, `truncated`); without paths, the internet and its neighbors |
| `paths` | `issues` | One element per path: `fingerprint`, `asset`, `key`, `severity`, `title`, `entry`, `target`, `hops`, `length`, `members` |
| `result` | `exposuresummary` | `nodes`, `edges`, `nodes_by_kind`, `entry_points`, `targets`, `paths`, `by_severity`, `truncated`, `timed_out`, `findings_emitted`, `sources` (counts by source), `warnings` |

The console draws the graph (UI `graph`, at most 500 nodes and 2000 edges).

## Findings

- `kind`: `attack-path`
- `asset`: the host of the target; for an entity without a host, its label
  (`backups`, `prod/deployment/api`)
- `key`: `<entry point fingerprint>/<target fingerprint>`, the fingerprints of
  the entities (`findingkit.ImprontaEntita`); equal if the crown jewel is
  itself exposed
- `severity`: the highest of the weaknesses used by the path (`high` if the
  target is reached with a control edge from the internet without weaknesses),
  one level more if the target has `critical` criticality
- `title`: `Percorso d'attacco dall'internet a <target> via <entry point>`, or
  `Crown jewel <target> esposto all'internet con debolezze`
- `detail`: the chain of steps, the weaknesses used, why the entry point is one
  and why the target is one
- `evidence`: `entry` and `target` (fingerprint, label, type, host, reason; the
  target's criticality), `hops` (the list of steps, from the internet: `from`,
  `from_label`, `to`, `to_label`, `type`), `length` (the edges after the
  internet), `members` (the fingerprints of the weaknesses used, at most 20),
  `weaknesses` (the same ones with asset, kind, key, severity and title)
- `owner`, `tags`, `criticality`: the metadata of the target's host, to route
  downstream as with [sla-breaches](sla-breaches.md); ingest ignores them

The title depends only on the two ends: an intermediate path that differs from
one run to another changes detail and evidence, not the finding. A path that
crosses another entry point (reaching it no stronger than one reaches it from
the internet) yields to the one that starts from there.

It is a derived kind ([03-findings](../plugin-dev/03-findings.md#i-quattro-modelli)):
the node does not re-emit the findings it starts from, which stay the
scanner's. The path is born at the first run that finds it and resolves at the
first successful run in which it is gone: the weakness is fixed or marked in
triage, the host is no longer exposed, the relation has disappeared. When it
has not seen everything (a cap, a missing expected input, the time) the node
does not emit `findings`, so the paths already open stay open, and it says so
in `result.warnings`.

## Examples

The same examples as in the manifest: in the console, the plugin detail lets
you apply their config to the node.

### A ticket for each path toward the crown jewels

```json
{"source": "history", "target_criticality": "high", "max_paths": 200}
```

With a cron trigger every night the node rebuilds the graph from the history of
all workflows and from the materialized relations. The targets are the hosts
with high or critical criticality. [finding-filter](finding-filter.md) keeps
the critical paths and [jira-ticket](jira-ticket.md) opens one issue per path,
without duplicates: the key stays the same as long as the path exists.

```
exposure-graph ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### API operations without authentication reachable from the internet

```json
{"source": "both", "pivot_severity": "medium", "target_kinds": ["operation"], "expected_inputs": 2, "max_depth": 3}
```

[api-surface](api-surface.md) emits the `api-exposure` findings and the
relations site → API → operations; connect its `findings` and `relations` ports
to the node's two inputs. The paths go from an exposed site to the operations
without authentication; [notify](notify.md) sends them to Slack.

```
api-surface ──findings, relations──▶ exposure-graph ──findings──▶ notify
```

### Lateral movement in the DMZ, explained by an LLM

```json
{"source": "history", "pivot_severity": "high", "zones": "[{\"name\":\"dmz\",\"cidrs\":[\"10.10.0.0/24\"]}]", "target_tags": ["crown-jewel"]}
```

The public DMZ hosts with high weaknesses reach the other hosts of the same
zone: the paths toward the hosts with tag `crown-jewel` go to
[llm-triage](llm-triage.md), which explains them, and [notify](notify.md) sends
them by email.

```
exposure-graph ──findings──▶ llm-triage ──▶ notify (channel: email)
```

### From the cluster to the exploited CVE (R5)

With the Kubernetes inventory (k8s-audit, which exports `relations`), the image
CVEs ([container-scan](container-scan.md), [kev-check](kev-check.md)) and
`target_kinds: ["workload", "secret"]`, the node answers the question "are
images with KEV CVEs running in production behind a public LoadBalancer?": the
path is internet → service → workload, and the workload inherits the CVEs of
the image it runs.

## Limits

- The model is deliberately simple and fixed: a weakness from `pivot_severity`
  upward counts as a compromise, without assessing whether the exploit really
  gives control, nor the direction of the network flows beyond that of the
  edges. It is a priority indicator, not a proof of exploitability.
- Without relations or zones there is no lateral movement between hosts: the
  paths are only the directly exposed crown jewels.
- The entry points depend on the available signals: a host behind NAT with a
  DNS name and without the `internet-facing` tag is not an entry point. Public
  IPs scanned from the inside count as exposed anyway
  (`public_ips_are_entries: false` to avoid it).
- `max_depth` is at most 6: longer paths are not found.
- The materialized relations are the snapshot of each node's last successful
  run: an inventory that has not run for months brings old edges. They are
  removed by deleting the node or the workflow.
- The drawn graph is the subgraph of the paths, cut to 500 nodes and 2000
  edges; the complete data is in the `paths` and `findings` ports.

## Security

- It only reads: it does not modify findings, triage, metadata or workflows,
  and it makes no network traffic.
- It sees the findings and relations of all workflows (or of `workflow_ids`):
  whoever can create a workflow with this node can push out, with notify,
  assets, titles and relations of the entire console. It is the same access
  that role already has from the Finding page: the host has no per-workflow
  permissions. To limit what goes out, restrict `workflow_ids`.
- The relations come from plugins, third-party ones included: fingerprints,
  types and labels are validated (`findingkit.Relazione.Valida`) on input and
  again when read from the database; the labels are cleaned of control
  characters and shortened. The attributes do not enter the findings.
- The combinatorial explosion is bounded: a breadth-first visit per entry point
  with `max_depth` ≤ 6, at most one path per pair, `max_paths`, `max_findings`,
  20000 materialized relations plus 20000 from the run, and `timeout_seconds`.
- Database errors stay in the host log: the run only gets that the read failed.

## Related plugins

- [shodan-host](shodan-host.md), [surface-scope](surface-scope.md),
  [edge-shield](edge-shield.md), [cloud-inventory](cloud-inventory.md): the
  findings that make a host an entry point.
- [api-surface](api-surface.md): relations site → API → operations. The
  Kubernetes and cloud inventories on the roadmap (k8s-audit, cspm-check) emit
  the relations between workloads, nodes, identities and resources.
- [asset-meta-sync](asset-meta-sync.md), [cmdb-import](cmdb-import.md):
  criticality and tags of the hosts, that is, the crown jewels.
- [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md),
  [notify](notify.md), [llm-triage](llm-triage.md): delivery and explanation of
  the paths.
- [finding-correlate](finding-correlate.md), [risk-score](risk-score.md):
  correlations and priority per host of the current run, complementary to the
  paths between different hosts.
