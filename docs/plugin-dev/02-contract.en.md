# 2. The contract

Reference: `plugincontract/contract.go`. The package depends only on the
standard library, because it is part of the ABI shared with `.so` plugins.

```go
type Plugin interface {
    Manifest() plugincontract.Manifest
    Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error)
}
```

- `Manifest()` must be deterministic and free of side effects. The host
  reads it once at load time and at every process restart, and caches it.
- `Execute()` receives the node config and the data that arrived on the input
  ports, and returns the data for the output ports plus the payload for the UI.
  In the subprocess runtime calls reach the same process, one at a
  time; a `.so` plugin, on the other hand, may receive several calls **at
  once** (see [Parallel execution](#parallel-execution)).

## Manifest

| Go field | JSON | Type | Meaning | Who enforces it |
|---|---|---|---|---|
| `Name` | `name` | string | Plugin name. The loaded plugin takes the ID `name@runtime` (e.g. `port-scan@subprocess`) | Registry: non-empty and unique ID. It must stay the same across process restarts |
| `Version` | `version` | string | Plugin version, free-form (semver is used: `0.1.0`) | It must stay the same across restarts, otherwise the restart fails |
| `APIVersion` | `api_version` | int | Contract version. Set it to `plugincontract.APIVersion` | Host: different from the host's → plugin rejected (in the handshake too) |
| `Category` | `category` | string | One of the `Category*` constants | Nobody: it is a label for the console |
| `Description` | `description` | string | A single line for the console | — |
| `ConfigSchema` | `config_schema` | JSON | JSON Schema of the node config: the console generates the form from it | Nobody: the host does **not** validate the config against the schema |
| `Inputs` | `inputs` | `[]Port` | Input ports | Flow, at workflow creation: edges to existing ports, compatible types, `required` ports connected |
| `Outputs` | `outputs` | `[]Port` | Output ports | Flow: edges from existing ports |
| `UI` | `ui` | `ResultUI` | How the console shows the result | — |
| `Requires` | `requires` | `[]string` | System commands the plugin needs (e.g. `nmap`) | Host, after the handshake: they must exist and be executable in the plugin's rootfs, otherwise the plugin is not loaded |
| `Capabilities` | `capabilities` | `[]string` | Linux capabilities the plugin needs: only `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW` | Host, at install time: a capability outside this list rejects the plugin. The plugin receives the others only if an administrator grants them ([05-sandbox.md](05-sandbox.md#capability-per-plugin)) |
| `Collects` | `collects` | bool | The node closes an iteration: it runs once at the end and receives lists | Flow engine |
| `State` | `state` | bool | The plugin uses the node's [persistent state](#persistent-state): it receives `Input.State` and may return `Output.State` | Workflows service: without the declaration an `Output.State` makes the node fail |
| `Context` | `context` | `[]string` | Read-only contexts requested from the host beyond the port data; today only `asset_meta` ([asset_meta context](#asset_meta-context)) | Registry: unknown values are stripped |
| `NetguardProxy` | `netguard_proxy` | bool | The plugin launches tools that do networking on their own and requests a netguard proxy for every execution: the URL arrives in `Input.Proxy` ([05-sandbox.md](05-sandbox.md#proxy-netguard-per-gli-strumenti-esterni)) | Host: starts and shuts down the proxy around each Execute |
| `RawNetwork` | `raw_network` | bool | The plugin does networking outside netguard too: raw sockets, hand-crafted packets, external tools launched without the netguard proxy (nmap). The [authorized scopes](#authorized-scopes-and-netguard) do not apply to those connections | Policy: with the team in `enforce` the node starts only if the pre-flight target check is clean, otherwise the `targets:outside-netguard` rule applies |
| `Effects` | `effects` | `[]Effect` | What the plugin does outside its process: networks, disturbing the target, everyone's data, external writes, secrets ([Effects](#effects)) | Registry: unknown values and duplicates stripped, `none` together with others discarded. Without effects the plugin is treated as `net:public` + `net:private` + `intrusive`. It is used by team access (`reads:all-data`) and by the policy; a plugin that does more than it declares is stopped by netguard and the sandbox |

### Name

The name is kebab-case by convention (`port-scan`, `nmap-scan`,
`baseline-diff`); `cmd/plugin-new` enforces it. It is the plugin's identity: two
plugins with the same name and the same runtime cannot be loaded
together, and installing a plugin that is already loaded does nothing (it returns
the existing record). Changing the name means creating a new plugin: existing
workflows reference `name@runtime` in `plugin_id`.

### Category

| Constant | Value | Use |
|---|---|---|
| `CategoryScan` | `scan` | Network or service scans |
| `CategoryHealthcheck` | `healthcheck` | Reachability, service status |
| `CategoryExploit` | `exploit` | Active verification of a vulnerability |
| `CategoryWebAppScan` | `webappscan` | Web application scanning |
| `CategoryInventory` | `inventory` | Asset and baseline import |
| `CategoryDiff` | `diff` | Comparison against a baseline or against expected values |
| `CategoryAlert` | `alert` | Alerts and notifications |
| `CategoryLLM` | `llm` | LLM nodes that route |
| `CategoryTransform` | `transform` | Adapting data from one plugin to another |

### ConfigSchema

A JSON Schema of type `object`. The console (`web/app.js`, `SchemaForm`) uses
only `properties` and `required`, and for each property:

| Key | Effect in the form |
|---|---|
| `type: string` | Text field |
| `type: integer` / `number` | Numeric field |
| `type: boolean` | Checkbox |
| `type: array` | Comma-separated text; `items.type` decides whether the elements are numbers (`integer`, `number`, the default) or strings |
| `enum` | Select with those values |
| `format: textarea` | Multi-line text area with "load from file" |
| `title`, `description` | Label and hint |
| `default` | Initial value **only** for selects; in other fields it is documentation |
| `required` | Asterisk next to the label |

Nested objects, `minimum`/`maximum`, `pattern` and the like have no effect
in the form and are not checked by anyone: they remain useful as
documentation, and the limits must be checked in `Execute`. A config also
arrives from `POST /api/plugins/execute` and from `POST /api/workflows` without going
through the console: the plugin must treat it as untrusted input. Defaults are
applied in code: a missing field arrives missing.

Example (`plugins/portscan`):

```json
{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP or hostname. Empty = taken from the upstream node"},
    "ports":{"type":"string","title":"Ports","default":"top20","description":"Numbers, ranges and sets: 22,80,443 · 8000-8100 · top20 · top100 · web · db"},
    "concurrency":{"type":"integer","title":"Concurrency","default":64,"maximum":1024},
    "retries":{"type":"integer","title":"Retries","default":0,"minimum":0,"maximum":5}
  }
}
```

#### x-target: the fields that indicate a target

`x-target` on a property (or on its `items`, nested too) says that the
field indicates where the plugin connects. It is read by the policy (the per-team
target check, [DESIGN-POLICY.md](../DESIGN-POLICY.md) §6 step 6) and by
the agent (the `targets` scope): a value outside the team's scopes, or
one that does not reduce unambiguously to a host, stops the node.

```json
"host":    {"type":"string", "x-target":"host"},
"origins": {"type":"array", "items":{"type":"string"}, "x-target":"host"},
"image":   {"type":"string", "x-target":"image"},
"notify":  {"type":"string", "x-target":"email"}
```

| Type | Values | What the policy checks |
|---|---|---|
| `host` (default) | hostname with at least one dot or `localhost`, IP, `[v6]`, `host:port`, `[v6]:port`, CIDR network, URL | the host or the network |
| `url` | URL with a known scheme (`http`, `https`, `ldap(s)`, `ssh`, `smtp`, `ftp`, `tcp`…), or host with a path | the host |
| `cidr` | CIDR network with an address (`10.0.0.0/24`), or an address | the network |
| `hostport` | `host:port`, `[v6]:port` | the host |
| `domain` | a domain name | the name |
| `registry` | host or URL of a container registry | the host |
| `image` | `[registry/]repository[:tag][@digest]` | the registry: the first segment if it contains `.` or `:` or is `localhost`, otherwise `docker.io` |
| `email` | an email address: a recipient, not a network target | nothing (the agent checks its domain) |

All types except `image` and `email` are read with the same parser
(`policy.BersaglioDi`): the type documents what the plugin expects, but an
ambiguous value is ambiguous in any field. An unknown type counts as `host`.
These are ambiguous, and stop the node in `enforce`: credentials in a URL or `@`
outside `mailto:` (`ok.example.com:1@evil.com`), `name/N`, non-numeric
ports, IPv6 zones (`%eth0`), `*`, `|`, `\`, spaces and control
characters inside the value, single-label names (`intranet`), IPs in
non-canonical forms (`2130706433`, `0x7f.1`), unknown schemes. A
string may list several entries separated by commas, semicolons or spaces.

**When to declare it.** Every `net:private` plugin declares it on every field
of the config from which it picks a host, an address, a network, a URL or a
registry to connect to, even if the name already seems to say so. Without
`x-target` the policy recognizes the field only by its name (`host`, `url`,
`target`, `cidr`, `*_host`, `base_url`, `image`, `registry`… in
`services/policy/bersagli.go`), and a name that is not in the vocabulary
(`origins`, `peer`, `dest`) is not checked: the plugin leaves the scope
without anyone seeing it. It does not go on fields that are not destinations:
labels, filters, names to look up in a fixed-host third-party service (a
`net:public`-only plugin is not checked anyway). `email` serves to say
that a field with a target-like name is a recipient. The value of an
`x-target` field must be read in the plugin the way the policy reads it: a URL with
`url.Parse` (rejecting credentials), a host without adding masks or
resolving single-label names.

From the inputs the policy reads the fields `asset`, `host`, `ip`, `target`,
`hostname`, `url`, `urls`, `address`, `addr`, `repo_url`, `subdomains` and
those indicated by the config's `*_path` fields (the last segment of the path),
case-insensitively, and the port strings with a target-like name. A
plugin that reads a host from another input field makes it chosen with a
`*_path`. For a `writes:external` plugin the inputs are not read (they are
findings to forward): it connects to what its config says.

Before passing the config to the plugin the host maps its keys back to the names
of the schema properties (`properties` and `items`, at every level),
when they match with `strings.EqualFold` as `encoding/json` does:
`HOST` or `hoſt` arrive as `host`. A key that in this way duplicates
another makes the node fail. Keys that are not in the schema arrive
as they are: a field that the plugin reads must be declared in the schema.

### Ports

```go
type Port struct {
    Name        string `json:"name"`
    Type        string `json:"type"`
    Description string `json:"description,omitempty"`
    Required    bool   `json:"required,omitempty"`
    RequiresApproval bool `json:"requires_approval,omitempty"`
    Discovery   bool   `json:"discovery,omitempty"`
}
```

- `Name` is the key in `Input.Data` (for inputs) and in `Output.Data`
  (for outputs). Unique among the ports on the same side.
- `Type` is a logical label. An edge is allowed if the two types are equal
  or if one of the two is `any` (`plugincontract.TypeAny`). The only exception is
  `unscoped` (`plugincontract.TypeUnscoped`), which connects only to another
  `unscoped` port and never to an `any`. There is nothing else: no subtypes, no
  automatic conversions. The check happens at workflow creation and
  update, not at runtime
  (`plugincontract.PortTypesCompatible`).
- `Required` on an input: the workflow is rejected if the port is not
  connected. It does not guarantee that a value arrives at runtime (the upstream node
  may not produce one, and then the node does not start). On outputs it has no effect.
- `RequiresApproval` on an input: the data can arrive only from the `approved`
  output of [approval-gate@builtin](../plugins/approval-gate.md). It serves
  the actions with effects that must start after a
  person's decision (the pull requests of [remediation-pr](../plugins/remediation-pr.md)).
  The host guarantees it at two points: a workflow that connects the port to
  another node, or to another output of the gate, is rejected at creation;
  at every execution the engine marks the ports that arrived from the `approved`
  output, and the registry refuses to execute the plugin with a value on a
  port that is not marked, even from `POST /api/plugins/execute` or from an agent. A
  port without a value does not count: the plugin runs (for example in dry run).
- `Discovery` on an output: the port carries hosts found by the plugin, not
  those it received (subdomains, hosts in scope, CIs from a CMDB). At
  the end of the run the host adds them to the Asset page as `discovered`, to
  be confirmed, like the hosts from findings. It applies to a string or a list of
  strings or objects; from an object the first of `host`,
  `hostname`, `fqdn`, `ip`, `address`, `name` and `value` that is a host is taken. It must
  go only on the port with the full list, not on the one for a single element
  per round, and never on a port with hosts outside the scope (external links of
  a crawl, CDN). On inputs it has no effect.

Types already in use:

| Type | Content | Produced by |
|---|---|---|
| `any` | Anything | transformations, `split`, `collect`, `http` |
| `host` | String: IP or hostname | `hello-scan` (input) |
| `portlist` | List of port numbers | `port-scan`, `nmap-scan`, `hello-scan` |
| `scanresult` | Object: host, open ports, details | `port-scan`, `nmap-scan` |
| `reachresult` | Outcome of `reach` | `reach` |
| `inventory` | Baselines and inventories | `import-inventory`, `package-inventory`; read by `baseline-diff` |
| `alert` | Alert or drift to report | `baseline-diff`, `expect`, `alert` |
| `status` | Summary outcome | `baseline-diff`, `expect`, `notify` |
| `report` | Summary text | `port-report`, `template` |
| `number`, `string` | Simple values | various |
| `findings` | List of `Finding` (see [03-findings.md](03-findings.md)) | `plugincontract.TypeFindings` |
| `unscoped` | Targets not yet filtered by the scope: names and IPs that a Shodan or Censys search attributes to a query, which may belong to third parties | `internet-search-discovery`; read only by `surface-scope` (`search` input) |

A specific type protects against meaningless connections but ties the plugin to
whoever produces that type. For an input that accepts several forms (a string or an
object from which to extract a field) use `any` and validate in `Execute`, as
`port-scan` and `nmap-scan` do with `host_path`.

### UI and Render

```go
type ResultUI struct {
    Type    string   `json:"type"`              // table | graph | gallery | severity | text | json
    Columns []string `json:"columns,omitempty"` // only for table
}
```

`Output.Render` is the payload that the console shows according to `UI.Type`. The
plugin does not send code to the browser: only data.

| `UI.Type` | Shape of `Render` | Notes |
|---|---|---|
| `table` | `{"rows": [{"col": value, ...}, ...]}` | Columns from `Columns`, or from the keys of the first row. Booleans are shown as `open`/`closed` |
| `severity` | `{"severity": "high", "title": "...", "text": "..."}` | `severity` required, the others optional |
| `text` | `{"text": "..."}` | |
| `json` | ignored | The console shows `Output.Data` formatted |
| `graph` | `{"nodes": [{"id", "label", "kind"}], "edges": [{"source", "target", "type"}]}` or `{"relations": [...]}` | The console draws the graph (nodes and edges, with the type on the edge). With `relations` (the schema of [03-findings.md](03-findings.md#relazioni)) the nodes are derived from the fingerprints. At most 500 nodes and 2000 edges: beyond that, or without nodes, the console falls back to JSON. `findingkit.RenderGrafo` produces the first shape from a list of relations |
| `gallery` | `{"rows": [{"url", "error", ...}], "images": [{"url", "final_url", "title", "status", "content_type", "base64"}]}` | Images (web-screenshot). The console shows only `image/png` and `image/jpeg` with the right signature in the first bytes, as `data:` URIs, at most 50 images of 3 MiB; the rows with `error` below the images. Without images or errors it falls back to JSON |

If `Render` does not have the expected shape (for example a table without rows), the
console falls back to the JSON of `Output.Data`. The render stays saved
in the node's outcome regardless.

## Input

```go
type Input struct {
    Config    json.RawMessage      `json:"config,omitempty"`
    Data      map[string]any       `json:"data,omitempty"`
    State     json.RawMessage      `json:"state,omitempty"`      // see Persistent state
    AssetMeta map[string]AssetMeta `json:"asset_meta,omitempty"` // see asset_meta context
    Proxy     string               `json:"proxy,omitempty"`
    NetScope  *NetScope            `json:"net_scope,omitempty"` // see Authorized scopes and netguard
}
```

- `Config` is the node config as saved in the workflow, or the
  `config` field of `/api/plugins/execute`. It may be empty.
- `Data` contains a value for each input port whose edge "fired" (the
  upstream node was executed and put a non-null value
  on that output port). Ports without a value are absent from the map.
  If several edges arrive on the same port, only one remains.
- `Proxy` is the URL of this execution's netguard proxy, only for
  plugins with `NetguardProxy`; empty for the others. The host writes it, it contains
  a credential and must not be repeated in logs, results or errors.
- `NetScope` are the authorized scopes of the execution: only the
  host writes them, and the SDK enforces them ([Authorized scopes and
  netguard](#authorized-scopes-and-netguard)). The plugin must do nothing with them.

**The types of the values depend on the path.** In the subprocess runtime every
value has made a round trip through JSON: numbers are `float64`, lists `[]any`,
objects `map[string]any`. In the `.so` runtime, if the upstream node is
also a `.so`, the original Go value arrives (a `[]int` stays `[]int`). A robust
plugin accepts both forms, or normalizes with a round trip through JSON:

```go
func normalize(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(b, &out)
}
```

## Output

```go
type Output struct {
    Data      map[string]any  `json:"data,omitempty"`
    Render    json.RawMessage `json:"render,omitempty"`
    Items     []any           `json:"items,omitempty"`
    ItemsPort string          `json:"items_port,omitempty"`
    State     json.RawMessage `json:"state,omitempty"` // see Persistent state
}
```

- `Data`: one value per output port. A port that is absent or has value `nil`
  does **not** activate the connected nodes: this is how `filter` blocks a branch and
  `baseline-diff` emits `drift` only when there is one. Keys not declared among
  the outputs are not connectable, but still end up in the saved outcome.
  The values must be JSON-serializable.
- `Render`: see above.
- `Items`, `ItemsPort`: ask the engine to iterate, see below.
- `State`: the node's new persistent state, see
  [Persistent state](#persistent-state).

A node activates if it has no input edges (source) or if at least one of
its input edges fired. Otherwise it comes out as `SKIPPED`.

## Iterations: Items, ItemsPort and Collects

A plugin that returns `Items` asks the engine to execute the downstream subgraph
**once per element**. This is what `csv` (one row at a
time) and `split` (one element of a list at a time) do. A node with
`Manifest.Collects` closes the loop: it does not run on each element but only
once at the end, and on each port it receives the list of values that arrived in the rounds.

```mermaid
flowchart LR
    csv["csv<br/>Items: 3 righe"] -- out --> scan["port-scan<br/>gira 3 volte"]
    scan -- result --> coll["collect<br/>Collects: gira 1 volta"]
    coll -- out --> rep["report<br/>gira 1 volta"]
    att["constant<br/>attesi"] -- out --> rep
```

Order of results for three rows (the rounds may run in parallel, see
[Parallel execution](#parallel-execution), but results and collector lists
stay in this order):

```
csv            ── Items = [r0, r1, r2], ItemsPort = "out"
  giro 0       port-scan(in = r0)        iteration "0"
  giro 1       port-scan(in = r1)        iteration "1"
  giro 2       port-scan(in = r2)        iteration "2"
collect        in = [result0, result1, result2]   (una volta, a giri finiti)
report         quando collect e constant hanno finito
```

Rules, from `services/flow/engine.go`:

- The iterated subgraph is the nodes reachable from the iterator, up to the
  `Collects` nodes excluded. What lies beyond a collector is not part of the
  loop and runs only once, in the normal order: it can therefore receive
  data from outside the loop too (the typical case is a comparison between the
  collected results and a table of expected values).
- Each element arrives on the `ItemsPort` port. If it is empty the engine uses the
  `out` port. (The comment in `contract.go` says "the first declared output
  port": the code does otherwise, so always specify `ItemsPort`.)
- During the loop, for the downstream nodes the iterator exposes **only**
  `ItemsPort` with the current element: the other keys of `Data` (for
  example the `conteggio` of `split`) do not reach the loop's nodes. They stay
  visible to the nodes beyond the collector and in the saved outcome.
- Each round starts from the state accumulated up to the iterator, with its own
  copy: what happens in round 1 is not seen in round 2.
- If a loop node also receives data from a branch that does not pass
  through the iterator (the example's `constant`, were it connected to
  `port-scan`), the loop starts only when that branch has finished: every round sees it.
- At most 1000 elements. Beyond that, the run is `FAILED` but the first 1000 are
  processed.
- An error in a round interrupts that round, not the others. The run comes out as
  `FAILED` regardless.
- The collector receives, for each input port, the list of the values of the
  rounds in which the edge fired, **in the order of the elements** even when
  the rounds finished in a different order. A port that received nothing arrives
  as an empty list, and the collector runs anyway: zero results is an
  outcome.
- Outside a loop a `Collects` node receives a single value, not a
  list. A collector must accept both, as `collect` does:

  ```go
  lista, ok := grezzo.([]any)
  if !ok {
      lista = []any{grezzo}
  }
  ```

- Loops nest: the `iteration` label becomes `1.2` (second
  element of the inner loop in round 1 of the outer one).

**Empty list.** `Items` has `omitempty`: in the subprocess runtime an empty list
does not reach the host, which sees a node without iteration. The nodes downstream
of `ItemsPort` do not activate and the collector comes out as `SKIPPED` instead of
running with empty lists. In the `.so` runtime, on the other hand, `[]any{}` is an iteration
with zero elements and the collector runs. If it matters that the collector runs even
with zero elements, provide a branch that reaches it from outside the loop.

Complete example, from `plugins/split`:

```go
return plugincontract.Output{
	Items: elementi, ItemsPort: "out",
	Data:   map[string]any{"conteggio": len(elementi)},
	Render: render,
}, nil
```

## Errors

- `Execute` returns an error when it could not do its job: invalid
  config, missing input, unreachable target if that is what makes the
  check impossible, cancelled `ctx`. The node comes out as
  `FAILED` with that message, prefixed by the host with
  `errore nel plugin "<name>": `.
- A negative outcome is **not** an error: a closed port, an expired
  certificate, a missing header are data (and often findings).
- Outside a loop an error stops the run: no other node starts. With
  parallel execution the nodes already in progress on other branches run to
  completion and their outcome is recorded, but loops in progress do not start more
  rounds. Inside a loop an error stops only that round; in a collector,
  only the collectors of that loop.
- A panic is recovered and becomes an error (`panic nel plugin: ...`) in
  both runtimes; the subprocess process stays alive.
- The error message ends up in the run history and in the API
  response: no secrets, no full URLs (see
  [08-best-practices.md](08-best-practices.md)).

## Parallel execution

The engine executes independent nodes together: a node starts as soon as all the
upstream nodes have finished, at most `FLOW_MAX_PARALLEL` calls per run
(default 4; `1` = one node at a time, in topological order). The rounds
of a loop also run in parallel, with the same limit. Nothing changes about
what a node receives: the inputs are the same as in a sequential
execution, and results, collector lists and the run error are
always in the same order, whichever node finishes first.

For whoever writes a plugin:

- **subprocess**: one process per plugin, one call at a time. Two nodes
  (or two rounds) with the same plugin queue up: the engine queues them
  *before* starting the node's timeout, so the wait does not consume
  `FLOW_NODE_TIMEOUT`. There is nothing to do, but a slow plugin slows down
  all the nodes that use it. Two installed instances (different names) run
  together instead;
- **`.so`**: `Execute` may be called by several goroutines **at the same
  time**, even by the same node in different rounds. It must be safe for
  concurrent use: no global state mutated without a lock, no shared caches
  unprotected. `go test -race` on the plugin is the minimum;
- a plugin with effects outside the flow (a notification, a written file) must
  not assume the order relative to the nodes of other branches: it is guaranteed
  only relative to the upstream nodes.

## Resuming a run

`POST /api/runs/:runId/resume` resumes a failed run (even one interrupted by
a server restart): the successful nodes are **not re-executed**, their
output is re-read from the saved outcome and passed downstream; only the
failed nodes, those that never arrived and what lies downstream restart. A loop is reused
only if it was complete, otherwise all its rounds restart. For a plugin:

- the reused output has made a round trip through JSON (as always in the subprocess
  runtime): a downstream `.so` receives `float64`, `[]any` and `map[string]any`
  even if the upstream node was a `.so`. It is one more reason to accept
  both forms (see [Input](#input));
- an output that does not serialize to JSON cannot be reused: on resume
  the node is re-executed;
- a reused node does not run: an already-started `notify` does not restart. Its
  findings count as seen but resolve none of them (see
  [03-findings.md](03-findings.md)).

## Persistent state

A plugin that declares `State: true` in the manifest has a **node state**
that survives from one run to the next: a cursor (the last certificate seen
by a monitor), a cache with an expiry, a count of absences. Without it, a
plugin has nowhere to keep it: `/tmp` is shared among the plugins and untrusted,
and the process can be restarted at any moment.

```go
func (p monitor) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var st struct {
		Ultimo int64 `json:"ultimo"`
	}
	if len(in.State) > 0 {
		if err := json.Unmarshal(in.State, &st); err != nil {
			st.Ultimo = 0 // state from an old version: start over
		}
	}
	nuovi, ultimo, err := leggiDopo(ctx, st.Ultimo)
	if err != nil {
		return plugincontract.Output{}, err // the state stays as it was
	}
	st.Ultimo = ultimo
	b, _ := json.Marshal(st)
	return plugincontract.Output{Data: map[string]any{"new": nuovi}, State: b}, nil
}
```

The rules:

- **One state per node of a workflow.** Only the host writes it, in the
  `plugin_state` table. A plugin does not see the state of other nodes, not even
  of another node with the same plugin in the same workflow. A node that
  changes plugin becomes a new node and restarts without state; deleting the
  node or the workflow deletes the state too.
- **On input** `Input.State` is the JSON that the plugin returned
  the last time the node **succeeded**. It is empty on the first execution,
  after a reset, outside a workflow (`POST /api/plugins/execute`) and
  for plugins that do not declare `State`.
- **On output** an empty `Output.State` leaves the state as it was; any JSON
  value (usually an object) replaces it; the literal `null`
  deletes it. The host saves it only if the node succeeds: an error leaves the previous
  state. It also removes it from the run outcome: it does not appear in the history nor
  reach the downstream nodes.
- **At most `plugincontract.MaxStateBytes` (256 KiB)** serialized, and valid
  JSON. Beyond that, the node **fails** and the state is not saved: a state
  silently truncated would be worse than no state.
- **Inside a loop it is read-only**: each round receives the same
  `Input.State`, but returning `Output.State` makes the round fail, because the
  rounds run in parallel and there is no "last" to keep. A cursor is
  updated in a node outside the loop, after `collect`.
- **Resuming a run**: a reused node does not run and does not rewrite the state.
- **Two runs of the same workflow together** read the same state and the
  last one that writes wins. A plugin that does not tolerate repetition (a cursor
  that must advance only once) must cope with seeing something twice:
  the state is an optimization, the findings stay idempotent by
  fingerprint.
- **No secrets**: the state ends up in the database and in the backups in
  clear text. For keys there are environment variables.
- **Version it**: an updated plugin receives the state written by the previous
  version. A `v` field or a tolerant decode avoid a node that
  fails forever.

With `GET /api/workflows/{id}/state` you see the nodes with a state (size, last run that wrote it, but not the contents, which
belong to the plugin); `DELETE /api/workflows/{id}/state/{nodeId}` resets it and on the
next execution the plugin starts over as the first time.

The field is optional and backward-compatible: an old plugin does not declare it
and sees nothing different, a new plugin on an old host always receives
an empty `Input.State` (and its `Output.State` is ignored). The protocol is
the same in all runtimes, because `State` travels inside `Input` and
`Output` like the other fields.

## asset_meta context

A plugin that puts `plugincontract.ContextAssetMeta` (`"asset_meta"`) in
`Manifest.Context` receives in `Input.AssetMeta` the metadata that the operator has
given to the hosts on the **Asset** page (or that
[asset-meta-sync](../plugins/asset-meta-sync.md) has written from a CMDB):

```go
type AssetMeta struct {
    Owner       string   `json:"owner,omitempty"`
    Tags        []string `json:"tags,omitempty"`
    Criticality string   `json:"criticality,omitempty"` // low, medium, high, critical o vuota
}
```

- The key is the host as `plugincontract.HostOf` computes it, the same
  function the host groups findings with: `https://web.example.com:8443/x`,
  `web.example.com:8443` and `WEB.example.com.` are all `web.example.com`.
  To look up an asset use `in.MetaOf(asset)`, which applies `HostOf`.
- There are **only the hosts that appear in the node's inputs** (the fields
  `asset`, `host`, `ip`, `target` and `hostname` of the objects and the strings
  in the lists, up to six levels) and that have metadata, at most
  `plugincontract.MaxAssetMetaHosts` (5000). A plugin cannot list
  the whole Asset page.
- It is **read-only** and only inside a workflow: outside
  (`POST /api/plugins/execute`) the map is empty. To write the metadata
  there is the built-in node `asset-meta-sync@builtin`.
- A host that has no metadata is simply not there: the plugin must
  work even with an empty map, using the config as a fallback.

[risk-score](../plugins/risk-score.md) uses it for the criticality of the hosts
that the config does not cover:

```go
if m, ok := in.MetaOf(f.Asset); ok && m.Criticality != "" {
	peso = pesi[m.Criticality]
}
```

A `Context` value that the host does not know is stripped at load time:
a plugin written for a newer host runs anyway, without that context.

## Effects

`Manifest.Effects` declares what the plugin does outside its process.
The host uses it to decide who can launch the node and, with the policy
([DESIGN-POLICY.md](../DESIGN-POLICY.md)), with which targets. It is a
**declaration**, not a permission: a plugin that does more than it declares
is stopped by netguard and the sandbox, not by this field. It is written with
the constants of `plugincontract`:

```go
Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
```

| Constant | Value | When to declare it |
|---|---|---|
| `EffectNetPublic` | `net:public` | Connects to public services (APIs like NVD, GitHub, Shodan, feeds) or to hosts chosen by the config that may be public |
| `EffectNetPrivate` | `net:private` | May connect to hosts on private or internal networks. It is declared by **every** plugin that connects to hosts, URLs or IPs chosen by the config or by the inputs (even if today it is used on public hosts), and by anything that talks to internal systems: on-prem Jira, LDAP, WinRM, Kubernetes APIs, registries, SIEM, DefectDojo with a configurable `base_url`. A plugin that talks only to public APIs at a fixed host does not declare it |
| `EffectIntrusive` | `intrusive` | May disturb the target or leave traces beyond a normal request: port scanning, path brute-forcing, active nuclei or ZAP, login attempts, aggressive enumeration, many requests. Reading a certificate, a page, the headers, a DNS record, a banner with a connection is not, nor is a login with operator-supplied credentials followed by reads only (authenticated inventories, LDAP binds). What counts is what the plugin *can* do: an option turned off by default that disturbs the target is enough to declare it |
| `EffectReadsAllData` | `reads:all-data` | Reads the data of other workflows from the host database (findings, runs, inventory, assets, relations). Only the built-in nodes can really do it |
| `EffectWritesExternal` | `writes:external` | Creates or modifies something outside checkmate: tickets, issues, pull requests, notifications (email, Slack, webhook), submissions to SIEM, DefectDojo, CTI platforms |
| `EffectSecrets` | `secrets` | Reads secrets, from the config's `*_env` fields or from fixed environment variables (provider API keys, tokens) |
| `EffectNone` | `none` | No external effect: pure transformations, local nodes. It does not combine with the others |

Rules:

- **Without `Effects`** the plugin is treated cautiously, as
  `net:public` + `net:private` + `intrusive`
  (`Manifest.HasEffect`): a third-party plugin does not get fewer checks just
  because it declares nothing. The default never gives `reads:all-data`,
  `writes:external` or `secrets`.
- At load time the registry strips the values it does not know and the duplicates,
  keeping the order; `none` together with other effects is discarded and the
  others remain. A list of only unknown values becomes empty, i.e. cautious.
- The plugins that declare `reads:all-data` are the nodes that read the data of
  all teams (`accesso.NodiDiTutti`): those working for a team do not launch them and
  do not see the runs of the common workflows that contain them.
- The included plugins must declare their effects: `go test ./plugins/manifestcheck
  -run TestEffettiDeiPluginInclusi` checks it.
  `cmd/plugin-new` generates a manifest with `net:public` and `net:private`, to be
  adapted.

## Authorized scopes and netguard

With a team's target check in `register` or `enforce`
([DESIGN-POLICY.md](../DESIGN-POLICY.md) §6, steps 6 and 6b), the host passes to
every execution of a `net:private` plugin the team's scopes in
`Input.NetScope`:

```go
type NetScope struct {
    Mode    string   `json:"mode"`    // "applica" o "registra"; un altro valore vale "applica"
    Targets []string `json:"targets"` // nomi, *.dominio, IP, reti CIDR, già normalizzati
}
```

`serve.Serve` gives them to `plugins/netguard` for the duration of `Execute`
(`netguard.UsaAmbito`) and tells the host in the handshake
(`Handshake.NetScope`). From that moment every connection opened with
`netguard.Dialer`, `Transport` or `Client`, redirects included, and every
connection that goes through the execution's netguard proxy, toward a host
outside the scopes:

- in `enforce` is refused, with an error wrapping `netguard.ErrBloccato`:
  `connessione a X rifiutata: fuori dagli ambiti autorizzati`, also written
  to stderr (in the host log) once per host;
- in `register` it starts, and on stderr `solo registra: connessione a X
  fuori dagli ambiti autorizzati, lasciata passare` remains.

The comparison is the policy's: a name is compared as a name before
resolution (exact, or `*.dominio`, which does not include the domain
itself), a literal IP against the addresses and networks of the scope (an
IPv4-mapped one as IPv4). An authorized name that resolves to a forbidden
address stays forbidden (metadata, link-local, `NETGUARD_BLOCK_PRIVATE`); one
that resolves to a non-public address (private, loopback, CGNAT, ULA)
passes only if the IP is also in an IP or network entry of the scope
(`… risolve verso un indirizzo privato fuori dagli ambiti: aggiungi l'IP o
la rete`).
No host is always allowed, except the resolvers in `/etc/resolv.conf` on
port 53: the plugin's fixed APIs (NVD, GitHub, a vendor feed, a
resolver chosen in the config, a zone's authoritative nameservers) go
into the team's scopes. The `register` mode serves to discover them before
moving to `enforce`.

What whoever writes a plugin must do:

- **always** use netguard for connections: `netguard.Client`,
  `netguard.Transport`, `netguard.Dialer(...).DialContext` or
  `DialTLSContext`. `Dialer(...).Net()` gives the `net.Dialer` for the libraries
  that want it (the DNS client): there the name is not compared, and with a
  scope only the resolved IP is compared;
- if it resolves a name itself and connects to the IP (to pin the controlled
  address, or to send the name's Host and SNI to a specific IP), open the
  connection with `netguard.PerNome(ctx, nome, ips...)`, passing the resolved
  IPs: one of those IPs counts as the name (if not public, with the IP
  or network entry), every other IP is compared for what it is;
- if it does networking outside netguard too (raw sockets, a binary that does not go
  through the proxy), declare `RawNetwork`;
- run as a subprocess with `serve.Serve`: a `.so` runs in the host's
  process and does not receive the scopes (`ApplicaAmbiti` is false), like a
  subprocess that does not use the SDK. With a team in `enforce` the policy denies
  them (the `bersagli:fuori-da-netguard` rule) and the registry does not execute them.

## Contract version

`plugincontract.APIVersion` is `1` today. The host rejects a plugin with
another version, both in the handshake and in the manifest. It changes only with
incompatible changes to the contract or the protocol: adding an optional field
to the manifest does not change it, because old plugins omit it and
JSON ignores it. See [07-packaging.md](07-packaging.md#versioni-e-compatibilità).
