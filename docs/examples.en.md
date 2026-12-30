# Usage examples

checkmate is driven by **workflows**: a typed DAG of plugins where data crosses
edges by named ports. You compose a workflow once — in the console or via the
API — and then run it on demand or on a schedule. These examples walk through
the most common flows, end to end.

All API calls below assume the server is running (see
[Install from source](install-manual.md) or [Docker](DOCKER.md)) and, if a token
is configured, an `Authorization: Bearer $API_TOKEN` header.

![A workflow running in checkmate: fetch, detect, collect](images/run-demo.gif)

## 1. Scan a web app's exposure

The classic chain: **fetch** a URL, **detect** issues in the response, and
**collect** the findings. `http-headers` fetches the page and emits its
`responses`; `detect` reads them and emits `findings`; `collect` gathers them
into one list.

```json
POST /api/workflows
{
  "name": "web exposure",
  "nodes": [
    {"key": "fetch",  "name": "Headers", "plugin_id": "http-headers@subprocess",
     "config": {"url": "https://example.com"}},
    {"key": "scan",   "name": "Detect",  "plugin_id": "detect@subprocess",
     "config": {"min_severity": "low"}},
    {"key": "gather", "name": "Collect", "plugin_id": "collect@subprocess"}
  ],
  "edges": [
    {"from_key": "fetch", "from_port": "responses", "to_key": "scan",   "to_port": "responses"},
    {"from_key": "scan",  "from_port": "findings",  "to_key": "gather", "to_port": "in"}
  ]
}
```

Run it and read the result status:

```sh
curl -s -X POST -H "Authorization: Bearer $API_TOKEN" \
  http://127.0.0.1:8080/api/workflows/$WF_ID/run | jq .status
# "SUCCESS"
```

The findings land on the dashboard, grouped by host and ranked by severity, each
with a risk-based SLA:

![Findings grouped by host](images/findings.jpg)

Open any finding for the full detail — description, affected host, first and last
seen, the SLA deadline, the workflow and run that produced it, its stable
fingerprint, and a triage panel to set status, owner and notes:

![A finding's detail and triage panel](images/finding-detail.png)

## 2. Compose a workflow visually

In the console, the workflow editor shows the DAG with each plugin's **typed
input/output ports**. Edges are validated before a run starts: a port's type
must match the port it feeds, so you catch a broken chain at design time rather
than mid-scan.

The same `http-headers → detect → collect` chain in the editor — data flows
along the edges by named, typed ports (`responses`, `findings`):

![The example workflow in the editor, with typed ports](images/workflow-editor.png)

Every plugin declares its ports and its **effects** (does it touch the network,
the disk, nothing at all). The engine uses the effects to decide what may run
in-process and what must be sandboxed.

## 3. Browse and pick plugins

The catalog lists every bundled plugin with its category, runtime and declared
ports. Pick the ones you need and drop them into a workflow — fetchers, the
native detection engine, recon, correlation, scoring and reporting.

![Plugin catalog](images/plugins.jpg)

See the full [plugin reference](PLUGINS.md) for one page per plugin, and the
[use cases](CASI-D-USO.md) for which plugins cover which part of your attack
surface.

## 4. Continuous scanning

A one-off run is a snapshot; the point of checkmate is the **process**. Put a
workflow on a schedule and every run is correlated against the previous one, so
each finding is tagged *new*, *changed*, *reopened* or *resolved*. The dashboard
shows the current exposure at a glance, with history per host.

![Dashboard](images/dashboard.jpg)

## Where to go next

- **[Install from source](install-manual.md)** or **[with Docker](DOCKER.md)**.
- **[Use cases and coverage](CASI-D-USO.md)** — map plugins to your surface.
- **[Architecture overview](OVERVIEW.md)** — the full API and engine.
- **[Developer guide](plugin-dev/README.md)** — write your own plugin.
