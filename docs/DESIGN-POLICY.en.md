# Design: a single policy layer, plugin capabilities, runners, and AI

Status: **in progress**: steps 1-4 done, plus the backend of steps 5 and 6 (§6). The
document starts from what was already in the code and describes how to get there in
small steps, each with its own tests.

## 1. The problem

Today the question "can this node run, with these secrets, against these
targets, right now?" has answers scattered across different places, each with its own
rules:

| Mechanism | Where | What it decides |
|---|---|---|
| `PLUGIN_SECRET_HOSTS` | `plugins/segreti`, called **by the plugins** | which hosts a secret may go to |
| `PLUGIN_SECRET_TEAMS` | `prima` hook in `services/flow/stato.go` | which team may use a secret |
| `NETGUARD_BLOCK_PRIVATE`, netguard | `plugins/netguard`, host proxy | networks forbidden to connections |
| Team scope | `services/accesso`, `controller/perimetro.go` | what a person sees and launches |
| `accesso.NodiDiTutti` | hand-written list | which nodes read everyone's data |
| agent node `targets` | `services/agent/targets.go` | where the AI may point |
| `nlbuilder` checks | `services/nlbuilder/controlli.go` | targets and secrets of an AI draft |
| `approval-gate` | a workflow node | whether a person's approval is required |

On top of that, **three different lists** decide which fields are a target:
`campiHost` (flow), `chiaviBersaglio` (agent), and `paroleBersaglio`
(nlbuilder).

The calls the agent makes to the tools go straight to the registry
(`services/agent/executor.go`) and **do not pass through the `prima` hook**. The AI
therefore has its own checks, parallel to those of normal nodes. Today the two
sets almost completely coincide, because the agent rejects `*_env` fields.
But every new rule has to be written twice, and sooner or later one of the two copies
falls behind.

Every missing use case (authorized targets, maintenance windows, remote
runners) would add another row to this table.

## 2. Goals and non-goals

**Goals**

- A single function decides whether an execution may start. Everyone who starts
  a plugin calls it: engine, agent, trigger, remote runner.
- Plugins declare what they do. The rules reason about capabilities, not
  about plugin names.
- The rules live in the DB, are edited from the console, and end up
  in the audit log. Today's environment variables stay valid as
  starting configuration.
- The decision is deterministic and explainable: every denial says which
  rule caused it.

**Non-goals**

- A generic policy language (Rego, Cedar). The rules are few and
  have a single form: if one day they aren't enough, an external engine can be evaluated.
- Moving the data-read scope into policy (lists, IDs). It stays in
  `services/accesso`: it is a query matter, not an execution one.

## 3. The model

```
Decidi(Richiesta) → Decisione

Richiesta {
  Soggetto   { tipo: persona | token | trigger | agente | runner,
               nome, ruolo, team, perTeam }
  Workflow   { id, team }            // team "" = shared
  Nodo       { pluginID, capacità }   // from the manifest
  Bersagli   []Bersaglio              // host, IP, URL, CIDR, asset
  Segreti    []string                 // variable names
  Quando     time.Time
  Origine    manuale | cron | asset-trigger | agente | api
}

Decisione {
  Esito   consenti | nega | approvazione
  Regola  string    // the ID of the rule that decided
  Motivo  string    // human-readable, without secret values
}
```

The `agente` subject carries with it the subject that launched the run: the AI
never has more permissions than whoever started it (see §8).

### 3.1 Capabilities in the manifest

New field of `plugincontract.Manifest`:

```go
// Effects dichiara cosa fa il plugin fuori dal suo processo. L'host lo
// usa per le regole di policy; un plugin che fa di più di quanto dichiara
// viene fermato da netguard e dal sandbox, non da questo campo.
Effects []Effect `json:"effects,omitempty"`
```

| Effect | Meaning | Today |
|---|---|---|
| `net:public` | connects to public hosts | almost all scans |
| `net:private` | connects to private networks | `nmap-scan`, `ssh-host-inventory`… |
| `intrusive` | may disturb the target (load, login, exploit) | `nuclei-scan`, `content-discovery`, `nmap-scan` with scripts |
| `reads:all-data` | reads the data of other workflows | `accesso.NodiDiTutti` |
| `writes:external` | writes to external systems (tickets, PRs, notifications) | `jira-ticket`, `remediation-pr`, `notify` |
| `secrets` | reads secrets indicated in `*_env` | `NomiNellaConfig` |

`accesso.NodiDiTutti` becomes "the plugins with `reads:all-data`". The
consistency test that exists today in `test/teams_api_test.go` stays, but it compares
the manifest instead of a list.

A plugin without `effects` is treated as `net:public` + `net:private` +
`intrusive`, that is, cautiously. This way a third-party plugin does not get fewer
checks just because it declares nothing.

### 3.2 Targets are declared in the schema

The three lists of names are replaced by an annotation in the `ConfigSchema`:

```json
"host": {"type": "string", "x-target": "host"},
"cidrs": {"type": "array", "items": {"type": "string"}, "x-target": "cidr"}
```

A single vocabulary (`services/policy/bersagli.go`) replaces the three
lists. For plugins that do not yet use `x-target`, a field is recognized from the
name, in two ways:

- **strict**, for the agent: the whole name or its last word;
- **broad**, for nlbuilder: any word of the name.

Some words (`asset`, `resolver`, `sni`, `addr`, `uris`) count only in the
strict mode. In nlbuilder they would raise false alarms on fields that are
labels or have defaults the request does not name.

The host fields of inputs are `policy.CampiDato`, with exact matching.
Done in step 1. The target check of step 6 reads more of them
(`CampiIngresso`, the fields of `*_path`, case-insensitive) and the `x-target`
types are those of `policy.TipiBersaglio` (§6, step 6).

### 3.3 The rules

The rules have a single form: whom they apply to, what they allow or
forbid, and with what outcome.

```json
{
  "id": "web-solo-suoi-domini",
  "team": "web",
  "match":  { "effects": ["net:public", "net:private"] },
  "targets": { "allow": ["*.web.example.com", "203.0.113.0/24"] },
  "effect": "consenti"
}
{
  "id": "niente-invasivi-in-orario",
  "team": "*",
  "match":  { "effects": ["intrusive"] },
  "when":   { "deny": ["lun-ven 08:00-19:00 Europe/Rome"] },
  "effect": "nega"
}
{
  "id": "rete-interna-con-approvazione",
  "team": "*",
  "match":  { "effects": ["net:private"], "origin": ["agente", "api"] },
  "effect": "approvazione"
}
```

**Evaluation**

1. The rules of the workflow's team are gathered together with the `*` ones.
2. A single matching `nega` rule is enough to deny (it always wins).
3. A matching `approvazione` rule suspends the node: a request is created
   like those of `approval-gate`, with the same flow and the
   same signed links.
4. For network effects, every target must be in the `allow` of
   at least one `consenti` rule. Without `consenti` rules for a team, the
   compatibility mode applies (§6).

To compare a target against a model the functions that already exist are used:
`segreti.Corrisponde` and the agent's `Perimetro`, which rejects networks
wider than /16. They are moved into `services/policy` and the old packages
call them from there.

The rules on secrets (`PLUGIN_SECRET_HOSTS`, `PLUGIN_SECRET_TEAMS`) have
the same form, with `secrets` in place of `effects`.

In step 6 the target evaluation (point 4) applies only to the effect
`net:private`, turns on per team with a mode (`off`, `registra`,
`applica`) instead of depending on the existence of `consenti` rules, and a
`consenti` rule is just `team` + `targets` (§6, step 6). From step 6b the
same scopes reach netguard, which applies them to the plugin's real connections
(§6, step 6b).

The windows of the second example, in step 7, are a flat field like
`effects` and `origins`: `"windows": ["lun-ven 08:00-19:00 Europe/Rome"]`, one
more condition in AND, with `"outside_windows": true` for the opposite
(the rule applies outside all windows). Only in `nega` and
`approvazione` rules (§6, step 7).

The third example (point 3) is done in step 7: an `approvazione` rule has
the form of a `nega` (`"outcome": "approvazione"`). Between point 2 and point 3
there is the target check when it denies (in `applica`): it stays a
denial, because an approval does not bring a target inside the scopes.
The requests have no signed links (§6, step 7).

## 4. Where it applies

| Point | Today | After |
|---|---|---|
| Engine node | `prima` hook (only per-team secrets) | `policy.Decidi` in the `prima` hook |
| Tool called by the agent | `targets` + blocked keys | `policy.Decidi` **plus** `targets`, which stays an extra narrowing |
| `nlbuilder` draft | `controlli.go` | same extractor; `Decidi` in "explain" mode, which does not block but warns |
| Launch from asset trigger | no check on the target | `Decidi` before creating the run, so as not to create runs bound to fail |
| Remote runner | does not exist | `Decidi` on the server before handing out the job, and again on the runner (§7) |

The plugin keeps calling `segreti.Legato` on its own: it is an extra defense,
not a replacement. The host passes it the list, derived from the
rules.

## 5. Data and API

- Table `policy_rules` with id, team, rule JSON, enabled,
  version, author, and dates. Every change goes into the audit log like the others.
- The APIs live under `/api/admin/policy` (admin-only CRUD) and
  `/api/policy/explain`. The second answers, for a workflow and a node,
  what the policy would decide and why. People working per team use it on their
  workflows.
- The console has a Settings → Policy page and an indicator on the node
  in the editor: "this node would be denied by rule X".
- The run records the decision of each node (rule and outcome) alongside
  the node's outcome, for the evidence pack.

## 6. Migration

Each step can be released on its own and leaves the suite green.

1. **`services/policy` with the target extractor and the matchers.**
   Pure move: agent, nlbuilder, and flow use the new package, the
   behavior does not change. Today's tests already cover the cases.
2. **`Effects` in the manifest** of the bundled plugins. `NodiDiTutti` is derived
   from the manifest. A test is added that fails if a bundled plugin does not
   declare the effects. **Done**, with these choices:
   - `plugincontract.Effect` with the `Effect*` constants (plus `none`, for the
     pure transforms, which does not combine with others), `EffettiNoti`,
     `Effect.Known`, `Manifest.EffectsDeclared`, and `Manifest.HasEffect`. The
     cautious default of `HasEffect` is `net:public` + `net:private` +
     `intrusive`; it never grants `reads:all-data`, `writes:external`, or
     `secrets`, which go through checks that do not trust the manifest.
   - `pluginhost.SanitizeManifest` strips unknown effects and
     duplicates, keeps the order, and discards `none` together with others. A list
     of only unknown values becomes empty, that is, cautious.
   - Built-in nodes: `reads:all-data` for findings-report, sla-breaches,
     evidence-pack, exposure-graph, and asset-meta-sync; `none` for
     finding-events and approval-gate (they send nothing on their own, notify
     does it); `net:public` + `net:private` + `intrusive` + `secrets` for
     agent (model endpoint chosen by the administrator, tools
     toward destinations that may be private, active scans, model
     key). The host's derived keys (signed links, evidence
     signing) do not count as `secrets`.
   - `accesso.NodiDiTutti()` is a function: it starts from the earlier hand-written
     list (fail-closed) and startup replaces it with
     `accesso.ImpostaNodiDiTutti`, from the plugins of the full list
     (built-in nodes included) that declare `reads:all-data`. The registry
     calls startup on every `Register` and `Unregister`
     (`Registry.AlCambio`), so installs and removals update it.
     A third-party plugin that declares `reads:all-data` ends up in the list:
     it gets more restrictions, not more data.
   - The test `TestEffettiDeiPluginInclusi` in `plugins/manifestcheck`
     reads with `go/parser` the `plugincontract.Manifest{...}` literals of
     each `plugins/<nome>` and requires a non-empty `Effects` of only
     known constants. `cmd/plugin-new` generates `net:public` + `net:private`
     with a pointer to the documentation.
3. **`policy.Decidi` in the `prima` hook**, with only the rules derived from the
   environment variables (`PLUGIN_SECRET_TEAMS` first). It is a compatibility
   mode: without `consenti` rules on targets, everything is allowed
   as today, but the decision is already recorded in the run. **Done**, with
   these choices:
   - `services/policy`: `Richiesta`, `Decisione`, `Regola`, `Insieme`,
     `DaAmbiente`, and `Decidi`. A `nega` rule for each name of
     `PLUGIN_SECRET_TEAMS` (ID `env:PLUGIN_SECRET_TEAMS:<NOME>`, origin
     `env`), which excludes the teams that are granted it; the reason is the text
     of the error from `segreti.AmmessoAlTeam`, and a test compares the two across
     many lists. Without denials, it allows with the `compatibilita` rule.
     No rule yet grants `approvazione` (from step 7 it does); the hook stops
     an outcome it does not know instead of starting the node.
   - The `prima` hook (`services/flow/stato.go`, `policy.go`) re-reads
     the environment for every node, as before, and builds the request without
     extra queries: team and workflow from the context's run; plugin and node from the
     node; effects from `Manifest.HasEffect` for each known constant, from the
     registry (cautious default if the plugin does not declare them or is no
     longer there); secrets from `segreti.NomiNellaConfig`; targets from the
     config fields recognized by `CampoBersaglio` or declared with
     `x-target` (except `email`), nested too and with multiple entries in one
     string, and from the hosts of inputs (`HostDegliIngressi`, the same
     limited visit of the asset metadata, done only once for the two
     uses). Every host goes through `HostOf` and `NormalizzaHost`; at most 1000
     are gathered and the request keeps `policy.MaxBersagli` (256) of them: how many
     stay out is stated by the recorded reason. The denied node fails with the same
     error as before. Target extraction is done only if a rule looks at them
     (`Insieme.GuardaBersagli`, today always false): on 100,000 incoming findings it
     cost 30–70 ms and tens of MB per node, for a field that no
     rule today reads. The visit of the inputs therefore stays
     only for whoever asks for the asset metadata, as before.
   - **Subject and Origin** arrive in the context (`runctx.Lancio`,
     copied into `runctx.Run.Lancio`) and from step 6b are also saved in the
     run (`WorkflowRun.Lancio`, JSON, below).
     `POST /api/workflows/:id/run`, `POST /api/runs/:id/resume`, and
     `POST /api/workflows/:id/run-assets` derive them from the Principal: an
     SSO session is `persona` with origin `manuale`, a console token
     is `apikey`, and `API_TOKEN`/`ADMIN_TOKEN` are `token`, both
     with origin `api`; role, team, and `perTeam` are those of the
     credential. A cron trigger is `trigger` ("trigger N") with origin
     `cron`, an asset trigger the same with `asset-trigger`.
   - **What is missing**: without credentials (loopback without authentication)
     subject and origin stay empty; a resume has the subject of whoever
     resumes (that of the resumed run only if the context does not have one).
     A run that continues after an approval finds it again from step 6b
     (`WorkflowRun.Lancio`). The `API_TOKEN`/`ADMIN_TOKEN` token has no name. No
     launch has origin `agente` yet: it arrives with step 4 (done: it is
     the origin of the agent's calls, not of a launch).
   - **Record**: the decision goes into `NodeRun.Policy` (JSON `{esito,
     regola, motivo}`, a typeless column like `Output`), per node and loop
     iteration, even when it denies. The hook puts it into a run map
     protected by a mutex keyed by node + iteration, and the service
     retrieves it when it saves the progress and the final outcome. A node reused
     by a resume does not have one; a run that continues after a pause keeps
     those of the nodes run earlier. The cleanup of old runs leaves them.
     The run response exposes it as `policy` (absent if empty) and the console
     shows it in the node detail.
4. **The agent's calls go through `Decidi`.** This closes the
   double path described in §1. **Done**, with these choices:
   - The request construction lives in `services/policy/nodo`
     (`Chiamata`, `Richiesta`, `Effetti`, `Bersagli`, `MotivoConTetto`),
     which imports both `services/flow` and `services/agent`: the agent
     cannot import flow (flow imports the built-in nodes), and
     `services/policy` stays standard-library-only. The package has the
     caps `MaxBersagli` (1000), `MaxVisite`, and `MaxProfondita`, which flow
     reuses for `HostDegliIngressi`, left in flow with the input visit.
     `decidiNodo` and `esitoDelNodo` stay in flow, and the
     flow's behavior does not change.
   - In the agent (`services/agent/policy.go`, called from `stato.chiama`)
     the decision comes **after** `verificaArgomenti`: `targets` stays an
     extra narrowing (§4), and the policy decides only on calls already
     inside the scope. The request has the launch's subject
     (`runctx.Run.Lancio.Soggetto`), never a wider one; origin `agente` in
     place of the launch's; team and workflow from the run; the agent node from
     `runctx.NodoDi` (the engine puts it in the context of each node); plugin
     and effects of the tool; secrets from `segreti.NomiNellaConfig` on the
     arguments (usually none, because `*_env` are blocked); targets
     from the destinations already read by `verificaArgomenti`, only if a rule
     looks at them. Without a run in the context (tests, `POST /api/plugins/execute`)
     subject and team stay empty, as for flow. The rules are
     `policy.DaAmbiente(helper.GetEnv)`, re-read on every call.
   - A denied call, or one with an outcome the agent does not handle
     (approval), does not start: the model receives an error with the reason
     between the untrusted-data delimiters, as for an argument out of
     scope, and the step is `rifiutato` and counts among the rejections. The
     decision (`{esito, regola, motivo}`, the shape of `NodeRun.Policy`) goes
     into the `policy` field of the trace step for every call that reaches
     the policy, even an allowed one; the steps rejected earlier (invalid JSON,
     call limit, scope) do not have one. The console
     shows it in the step and marks "rejected by policy" the denied one.
   - **Test**: with `PLUGIN_SECRET_TEAMS` the whole path cannot be
     traversed (the model cannot indicate secrets), so it is covered by
     a test of the agent's decision function with a `*_env` in the
     arguments and a test of the whole execution with a rule made on
     purpose (`policy.Nuovo`), passed through an unexported field
     of the `Executor` that only the package's tests can set.
   - **What is missing**: the agent's calls have no record of their own
     outside the trace (no row in the run beyond the `NodeRun` of the agent
     node, which has the decision on the node itself). No rule yet looks
     at origin `agente`: it arrives with the rules in the DB (step 5).
5. **Rules in the DB and the console page.** The environment variables
   become read-only rules marked `origine: env`. **Backend done**, with
   these choices (the console page is the next step):
   - `policy.Regola` has in addition `Effetti` (applies if the plugin has
     at least one of them, with the cautious default of `Richiesta.Effetti`),
     `Origini` (if the launch's origin is one of these; an empty origin
     satisfies none), `AncheComuni` (with `Team` `*`, also the shared
     workflows, which no rule touched), `Nome`, and `Descrizione`.
     A rule applies when all the non-empty conditions hold.
     The order among several denying rules stays: exact team before `*`,
     then env before db, then the ID. The rules of
     `PLUGIN_SECRET_TEAMS` do not change (same ID, reason, and outcome; the
     equivalence tests pass unchanged, even with db rules that do not
     apply joined to the env ones).
   - The reason of a DB rule is composed by the host: `la regola "<nome>"
     nega l'effetto intrusive: <descrizione>` (or `la variabile X`,
     `l'origine agente`: the rule's first effect that the plugin has,
     otherwise the secret, otherwise the origin). Name and description are
     quoted data, on one line: the agent receives them between the untrusted-data
     delimiters like every reason.
   - Table `policy_rules` (`model.PolicyRule`): `id`, `name` (100),
     `description` (500), `team`, `except_teams`, `secrets`, `effects`,
     `origins` (comma-separated lists like `APIKey.Teams`),
     `include_shared`, `outcome`, `enabled`, `created_by`, `updated_by`,
     `created_at`, `updated_at`. It is in the backup, after `api_keys` and before
     `settings`. The rules version is the `policy_rules_version` row
     of `settings` (below).
   - Validation (`services/policystore`): name 1-100 and description up to
     500 characters without control characters; team `*` or a valid team
     name; `except_teams` team names; effects known except `none`;
     known origins; secrets with the shape of variable names
     (`segreti.NomeValido`, at most 25); at least one condition among
     secrets, effects, and origins (denying everything to a team is written with the
     effects, not by omission); `include_shared` only with team `*`; outcome
     only `nega` (`approvazione` arrived with step 7, `consenti` with the
     target rules of step 6); at most 200 rules. The lists are
     saved without duplicates, effects and origins in the order of the
     vocabulary.
   - **Cache.** The store keeps the enabled rules in memory (a
     `policy.Insieme` behind an `atomic.Pointer`): the node hook and
     the agent call `Insieme(getenv)`, which re-reads the variables as
     before and merges the DB rules into them without a query (`policy.Unisci`).
     Every write writes, in the same transaction, a new version
     (12 random bytes in hex) into the `policy_rules_version` row,
     and reloads the rules immediately on the writing instance. A background
     check every 30 s reads only that row and reloads the rules if it has
     changed. A version row was chosen instead of `count` and
     `max(updated_at)`: it does not depend on the instances' clocks nor on the
     resolution of the timestamps, and a deletion changes the version like
     a change. The version is read before the rules, so a
     write that arrives in between leaves in memory rules newer than the
     version (they reload on the next round), never older. A row
     changed by hand in the DB, without the version, is seen only at the next
     startup or the next write.
   - **Use.** `flow.Service.UsaPolicy` and `agent.Executor.Policy` receive
     the store from startup (`policy.Fonte`); without it (the tests),
     `policy.RegoleDa` gives only the variables as before.
   - **API.** `GET/POST /api/admin/policy/rules`, `PUT/DELETE
     /api/admin/policy/rules/:id` (`:id` is the row number or `db:N`;
     an `env:…` ID responds 409), admin-only and all in the audit log with
     the actor (`OpsAdmin`, like the API tokens); `created_by`/`updated_by`
     are the actor. The list gives first the env rules (`source: env`,
     `read_only`), then the DB ones, disabled ones too. In place of
     `/api/policy/explain` (§5) the prediction is `GET
     /api/workflows/:id/policy?origine=manuale`, under the workflow so that
     the team scope is that of its read (`PerimetroTeam`):
     for each node `node_id`, `node_name`, `plugin_id`, `esito`, `regola`,
     `motivo`, with the subject of the requester and the saved config with the
     parameters at their defaults, without inputs; the reason starts with
     "previsione, …". For the agent node it is the decision on the node, not on the
     calls it will make (those have origin `agente`: asking for the
     prediction with `?origine=agente` says what would happen to a
     tool with that plugin).
   - **What is missing**: the console page and the editor indicator; a
     rule cannot yet grant `approvazione`; the env rules cannot be
     disabled from the console (they are changed in the environment).
6. **Authorized targets per team** (case 28): they turn on per team,
   leaving compatibility via a per-team switch. In "record only" mode
   you see what would be denied before applying it.
   **Backend done**, with these choices (the console page is the
   next step). The preventive check alone was a **warning**: two
   reviews bypassed it (see **Limits** below), and `applica` stayed
   off until the scopes reached netguard (step 6b, below):
   - **Apply switch.** `policystore.ApplicaDisponibile`
     (constant) says whether the store accepts `applica`: `false` in step 6,
     `true` from step 6b. When `false`, `PUT /api/admin/policy/modes/:team`
     with `applica` responds 400 with `applica non è disponibile in questa
     versione: …` (`policystore.ErrApplicaNonDisponibile`), and an
     `applica` row read from the DB counts as `registra`, with a warning in the
     log. `GET /api/admin/policy/modes` gives `applica_disponibile`, and the console
     does not offer `applica` if it is false.
   - **Authorized scopes.** They are DB rules with `outcome: "consenti"`
     and a new column `targets` (comma-separated list, typeless
     like `NodeRun.Output`: 256 entries do not fit in a varchar).
     They have only `team` (`*` for the whole company, or a team) and `targets`,
     from 1 to 256 entries read with `policy.OpzioniPerimetro` (the same as the
     agent's perimeter: no `*`, networks at most /16 and /112, valid
     names, no link-local, multicast, or unspecified) and saved
     normalized, without duplicates and in order; `secrets`, `effects`,
     `origins`, `except_teams`, and `include_shared` empty. A `nega` rule
     cannot have `targets`. In `policy.Regola` they are `Bersagli
     []Modello`, already parsed; an entry that cannot be read (a row
     changed by hand) is skipped and logged, because a missing scope
     narrows.
   - **Per-team mode.** Table `policy_target_modes`
     (`model.PolicyTargetMode`: `id`, `team` unique, `mode` among `off`,
     `registra`, and `applica`, `updated_by`, `updated_at`). The team `*` is the
     mode of the teams without a row of their own; no row is `off`
     everywhere, that is, the earlier behavior. The modes are in the
     backup (after `policy_rules`, before `settings`) and in the same cache
     as the rules, with the same version: every write of a mode
     writes a new version. An unknown mode written by hand
     counts as `registra` (it used to count as `applica`), with a warning in the log: whoever
     wrote it wanted to turn on the check, but `applica` is not granted
     without having chosen it. In the `Insieme` they are a map team → mode
     (`ConModalita`), which `Unisci` carries into the union.
   - **API.** `GET /api/admin/policy/modes` → `{items: [{team, mode,
     updated_by, updated_at}]}` in team order; `PUT
     /api/admin/policy/modes/:team` with `{mode}` (`*` or a valid team
     name, normalized; `applica` is 400 until it is available),
     `DELETE /api/admin/policy/modes/:team` (404 if absent). `GET` gives
     also `applica_disponibile`. Admin-only and in the audit log like the other
     routes under `/api/admin/`. The rule list gives also `targets`.
   - **Decision** (`services/policy/ambiti.go`), in this order:
     1. the `nega` rules (env and DB) as before: if one applies, it denies;
     2. the target check applies only if the request has the effect
        `net:private` (for step 2 this means "connects to hosts chosen
        by the config or the inputs": the `net:public`-only plugins talk
        to APIs at a fixed host and their `host` fields are labels),
        the workflow belongs to a team, or it is a shared workflow launched by
        someone who works per team (see **Shared workflows** below), and the mode
        of the team, or of `*`, is not `off`;
     3. the authorized targets are the union of the `Bersagli` of the
        enabled `consenti` rules of the team and of `*`; every target of the
        request must be in at least one model: `Modello.Corrisponde`
        for a host or an address (IPv4-mapped too),
        `Modello.CorrispondeRete` for a network written in a field (an
        IPv4-mapped network is mapped back to IPv4). The comparison is on the text,
        without DNS, like the agent's perimeter;
     4. `Richiesta.BersagliIncompleti` says that whoever built it could not
        gather all the targets; `policy.MaxBersagli` rises to
        1000, the same cap as the gathering of `services/policy/nodo`,
        so a node with a few hundred hosts is checked in full.
        `Richiesta.BersagliAmbigui` are the ambiguous values (see **Ambiguous
        values** below), at most `policy.MaxAmbigui` (20), described
        for the reason (`"10.0.0.*" (host)`, `un numero (ip)`); beyond that,
        the request is also incomplete;
     5. with targets out, ambiguous, or incomplete: in `applica` it denies with rule
        `bersagli:<team>` and reason `il bersaglio X non è negli ambiti
        autorizzati del team "T"` (`i bersagli X, Y… (e altri N)` for more
        than one, at most 5 listed in order; `, che non ne ha` if the
        team has no scopes), `valori che non indicano in modo univoco un
        host, un indirizzo o una rete (…): "10.0.0.*" (host), …` or
        `troppi bersagli per verificarli tutti (oltre 1000): dividi
        l'ingresso`, joined with `; `; in `registra` it allows with
        `Decisione.SoloRegistra` and reason `solo registra: avrebbe negato:
        <motivo>`. Otherwise it allows with rule `bersagli:<team>` and
        reason `N bersagli negli ambiti autorizzati`, or, without targets,
        `nessun bersaglio dichiarato nella config o negli ingressi`.
     `Insieme.GuardaBersagli` is true if there is at least one mode other than
     `off`: flow and agent extract the targets only then.
   - **Ambiguous values** (fail-closed). A text check is valid only if
     the policy and the plugin read the same host. With
     `plugincontract.HostOf` that was not the case: `ok.example.com:1@evil.com` was
     `ok.example.com` for the policy (`net.SplitHostPort` does not look at the
     port) and `evil.com` for a web plugin (`url.Parse("https://"+v)`), and
     the values that `HostOf` did not read (`10.0.0.*`, `a.com|b.com`,
     `10.1.0.5%eth0`, `workflow`) disappeared without making the request
     incomplete. Now there is a single parser, `policy.BersaglioDi(v, tipo)
     (host string, rete bool, ok bool)` (`services/policy/bersaglio.go`),
     without DNS, used by flow, by `nodo.Bersagli`, and by the agent's
     perimeter (`HostOf` stays for the asset metadata, which is not
     a check). In `registra` and `applica` every value of a target
     field (config, `x-target`, fields read from the inputs) that
     `BersaglioDi` does not reduce to **one** host, address, or network is ambiguous and
     makes the request unverifiable: never silently discarded. Empty
     strings are ignored. After trimming the outer whitespace
     `BersaglioDi` accepts:
     - a hostname of at least two labels (letters, digits, `-`, `_`; at
       most 63 bytes each and 253 in all; the last one not all digits nor
       `0x…`), or `localhost`;
     - an IPv4 in four decimal octets, an IPv6 (`[v6]` too);
       an IPv4-mapped counts as IPv4;
     - `host:porta` and `[v6]:porta` with a port of only digits between 1 and 65535;
     - a CIDR network with an address (`10.1.0.0/24`, reduced to the network);
     - a URL with a known scheme (`http`, `https`, `ws(s)`, `ldap(s)`,
       `ssh`, `sftp`, `smtp(s)`, `imap(s)`, `pop3(s)`, `ftp(s)`, `tcp`,
       `udp`, `tls`, `rdp`, `vnc`, `smb`, `snmp`, `ntp`, `dns`, the databases,
       `amqp(s)`, `mqtt(s)`, `kafka`, `git`, `rtsp`, `sip`, `docker`,
       `oci`), without credentials, with a host as above and the numeric
       port; `mailto:utente@dominio` counts as the domain;
     - without a scheme, `host[:porta]` followed by a path, only if
       `url.Parse("https://"+v)` reads the same host and no
       credentials.

     It rejects: control characters, inner spaces, and non-ASCII bytes (an
     internationalized name is written in punycode: `。` is a dot for
     IDNA, not for the policy); `\`, `|`, `*` (the models with `*` live
     in the scopes, which do not pass through here), `"`, `<`, `>`, `^`, `` ` ``,
     `{`, `}`; `@` outside `mailto:` (and the `email` fields, which are not
     read); `%` in the host or the port (the IPv6 zones); `nome/N` (nmap
     scans the /N network around the name's IP) and networks that cannot be
     read (`/33`); an unknown scheme (`file`, `gopher`); a port
     not numeric, empty, 0, or over 65535; a single-label name
     (`workflow`, `intranet`: the resolver appends the search
     domain, which the policy does not know; `localhost` not, because it always resolves
     to loopback); the IPs in non-canonical forms (`2130706433`,
     `0x7f.1`, `10.1.5`, `010.1.0.5`: for `inet_aton` they are addresses, for
     the policy they would be names). The tests `TestStessoHostDellaPolicy`
     (`plugins/httpheaders`) and `TestStessoBersaglioDellaPolicy`
     (`plugins/nmapscan`) verify that, for the values both
     accept, the plugin connects to what the policy checked.
   - **`x-target` types** (`policy.TipiBersaglio`): `host` (the default),
     `url`, `cidr`, `hostport`, `domain`, and `registry` are all read as
     above (the type says what the plugin expects, but one and the same value
     is not read in two ways in two fields); `email` is a recipient,
     not a network target, and the policy ignores it as before
     (the agent compares its domain against the perimeter); `image` is a
     reference to an image `[registry/]repository[:tag][@digest]`, and
     the target is the registry: the first segment if it contains `.` or `:` or
     is `localhost` (read as `host[:porta]`), otherwise `docker.io`
     (`policy.RegistryPredefinito`). An unknown type is read as
     `host`. Without `x-target` the type comes from the name
     (`policy.TipoDelCampo`): `image`, `images`, and `*_image` are `image`,
     `registry`, `registries`, and `*_registry` are `registry` (new
     vocabulary words, only in the strict reading), the rest `host`.
     `origins` of edge-shield does not enter the vocabulary (it would give a
     target also to `max_origins`, a number, and the agent would reject
     the call): the plugin declares it with `x-target`.
   - **Inputs** (`nodo.ValoriDegliIngressi`). They are read as target
     fields, at any depth and case-insensitively, the
     keys of `policy.CampiDato` (`asset`, `host`, `ip`, `target`,
     `hostname`), of `policy.CampiIngresso` (`url`, `urls`, `address`,
     `addr`, `repo_url`, `subdomains`: `url` is what js-secrets reads,
     `repo_url` what repo-scan reads in `source`) and, for the node,
     the last segment that is not an index of each value of the `*_path`
     fields of its config (syntax of `xform.Lookup`: `host_path`
     `risultato.addr` makes `addr` be read; the segment is kept with the
     spaces, as `xform.Lookup` looks for it, and without: `r. h` reads the
     key ` h`); then the strings directly on
     a port whose name is a target (`host`, `url`, `target`,
     `image`…, with `policy.CampoBersaglio`), or in lists on that port.
     In those fields a string is split into entries as in the config and each
     entry goes through `BersaglioDi` with the field's type; a number (also
     `167772161`, which `xform.ToString` passes to nmap), a boolean, or an
     object is ambiguous. The strings in the lists outside those fields are
     looked at as before: a host is checked, the rest (labels, text)
     is ignored. `HostDegliIngressi` stays only for the asset metadata.
     In the config an object inside a target key
     (`"targets":[{"host":…}]`) is ambiguous; a number or a boolean is not
     (`max_origins: 5`).
     The field-name comparison is `strings.EqualFold`, like that of
     `encoding/json` between the keys and the fields of a struct: `hoſt` (U+017F)
     reaches the plugin's `host` field and the policy reads it as `host`
     (before, with `strings.ToLower`, it did not see it).
     The inputs are read only for the plugins that do **not** declare
     `writes:external`: tickets, SIEM, notifications, and `http-call` connect
     to their `base_url` (or `url`) from the config, which stays checked, and
     their inputs are findings to forward, not targets. Reading them gave
     "out of scope" to every scan → ticket chain. `name` and `domain` are not
     in `CampiIngresso` even though subtakeover and adldapaudit read them
     from the input: `name` is the name of packages, products, and rules in
     dozens of outputs, `domain` that of the IOCs and victims in the threat-intel
     sources and of the single-label AD domains (ambiguous). netguard
     will cover them, at the connection.
   - **Canonical keys** (`nodo.ChiaviCanoniche`,
     `services/policy/nodo/chiavi.go`). `encoding/json` matches a key
     to the field of a struct with `strings.EqualFold` if there is no
     identical one: `HOST`, `hoſt` (U+017F), or `K` Kelvin (U+212A) reached the
     plugin's `host` field, while the policy, which reads the config as a
     map, did not see them. Before the policy and the plugin, the host maps
     every key that matches with `EqualFold` a property of the manifest's
     schema (`ConfigSchema`, following `properties` and `items`,
     at every level) to the property name; if in the same object there is
     already the canonical key (or two variants of the same), the node fails
     with `la chiave "hoſt" è un altro modo di scrivere "host", che c'è già:
     tienine una sola`. The keys without a match stay as they are;
     with an absent schema or one that cannot be read, the config does not change. A
     config with other data after the first JSON value
     (`{"target":"http://evil.org"} {}`) is an error, with or without a schema:
     nuclei-scan and `consegna.LeggiConfig` read it with a `json.Decoder`,
     which stops at the first value, while the policy with `json.Unmarshal`
     found it unreadable and treated it as a config without targets
     (`consenti`). Now `ChiaviCanoniche` rejects it (`ci sono altri dati
     dopo il primo valore JSON`), and if an unreadable config reaches
     `nodo.Bersagli` anyway the gathering is incomplete
     (`BersagliIncompleti`), which in `applica` denies. It is
     called in the flow's `prima` hook (before the policy and the
     inputs), in the prediction (a duplicate key is `nega` with rule
     `config`), on the arguments of the agent's calls (before the
     perimeter and the policy), and in `POST /api/plugins/execute` (400).
   - **Shared workflows.** A shared workflow (team `""`) launched by someone who
     works per team (`Soggetto.PerTeam`, an SSO person or an apikey with
     a team) is checked: with the scopes of the union of the teams of whoever
     launches (`Soggetto.Team`, comma-separated) plus those of `*`, and with the
     strictest mode among those of their teams (`applica` > `registra`
     > `off`; a team without a mode of its own has that of `*`, and without
     a team the one of `*` applies). The decision rule is
     `bersagli:lancio:<team1,team2>` (teams lowercased and in order) and the
     reason says `non è negli ambiti autorizzati dei team di chi lancia il
     workflow comune (blu,rosso)`. Without this, someone who works per team left
     their scopes by launching a shared workflow with whatever parameters they
     wanted. A shared one launched by an administrator, by a token without a team
     (`API_TOKEN`, `ADMIN_TOKEN`), or by a trigger stays outside the
     check as before: an administrator writes and schedules it. The
     subject comes from the launch (`runctx.Lancio`), so it holds for the
     launch from the console and the API, the prediction, and the agent's
     calls in the run.
   - **The check is preventive.** It looks at the targets
     declared in the config and the inputs, not the connections: a
     plugin that follows a redirect, a link, or a host discovered during the
     scan goes wherever it wants, and only netguard stops it, which from step 6b
     receives the list of the scopes. A node without declared targets is
     allowed: the reason says so, and netguard judges its connections.
   - **Limits** found by the two reviews, which is why `applica` waited for
     netguard. Closed here: the same value read in two ways by policy and
     plugin (`ok.example.com:1@evil.com`, `nome/N`, zones, single-label
     names: `BersaglioDi`), the values that disappeared without making the
     request incomplete, the fields read from `*_path`, the shared workflows
     launched by a team, the config keys written with different cases
     or equivalent letters (canonical keys). Open: a plugin
     reads from the input fields the policy does not know (`name` and `key`
     of the findings of edge-shield and subtakeover, `domain` of adldapaudit,
     any key of an object if the plugin tries them all), or a
     value in a format of its own (`git@host:repo`, a number passed to nmap):
     listing them plugin by plugin never ends, and every extra field gives
     false positives elsewhere. There remain also the connections decided at runtime and
     the DNS (§9). netguard sees the real connection, whatever field it
     traces back to.
   - **Gathering.** `nodo.Bersagli(config, schema, altri []nodo.Valore,
     altriIncompleti)` returns a `nodo.Raccolta` (`Bersagli`, `Ambigui`,
     `Fuori`, `ForseAltri`), which `Raccolta.Nella` puts into the request:
     `BersagliIncompleti` is `Fuori > 0 || ForseAltri` (`nodo.Incompleti`).
     `ForseAltri` is true also when the config visit stops at
     `MaxVisite`, `MaxProfondita`, or its entry cap, when whoever
     read the inputs stopped (`ValoriDegliIngressi`: the visit
     cap, a non-scalar value beyond the depth, more than 4000
     distinct values, a Go value too large to map back to JSON) and
     with more than 20 ambiguous values. In the agent the targets are the
     destinations of `verificaArgomenti`, already read with `BersaglioDi` and
     compared against the perimeter (the domain for an `email` field, the
     registry for an image), passed with `nodo.Host`; beyond 1000 they are
     incomplete.
   - **Agent perimeter.** `estraiDestinazione(valore, tipo)` uses
     `BersaglioDi` with the field's type (`x-target`, or `TipoDelCampo`):
     `targets` rejects the same ambiguous values (`nome/N`, credentials,
     non-numeric ports, zones, single-label names, non-canonical IPs).
     An `@` counts as an email address only in an `email` field; an
     image or a registry are targets and must be in the perimeter
     (`docker.io` for the Docker Hub images).
   - **Record.** `SoloRegistra` goes into the decision JSON as
     `solo_registra` (absent if false): `NodeRun.Policy`,
     `dto.PolicyDecision`, and the agent's trace step. The console
     shows it alongside the decision in the run and in the trace.
   - **Prediction.** `GET /api/workflows/:id/policy` checks only the
     targets of the config, and for the rule `bersagli:<team>` the reason
     ends with `(gli ingressi si controllano al lancio)`.
   - **What is missing**: the console page for scopes and modes; the
     `x-target` in the manifests of the bundled plugins (edge-shield `origins`, the
     `*_path` fields read as URLs…); a way to discard only the out-of-scope targets
     instead of denying the node (§9). `applica` and the scope list to
     netguard are step 6b, below.

   **Step 6b: the scopes to netguard. Done**, with these choices:
   - **How plugins do networking.** 89 packages of `plugins/` (plugins and
     common libraries) use netguard: `Client` and `Transport` (HTTP; the redirects
     redial from the Dialer), `Dialer(...).DialContext` (TCP and UDP: banners,
     SSH, SMB, SNMP, NTP…), the `net.Dialer` in the DNS and TLS clients,
     `Verifica` on the IPs they resolve themselves before launching a
     tool or sending a packet. trivy, nuclei, ZAP, and Chromium
     go through the execution's netguard proxy (`netguard_proxy`); nmap and
     the raw sockets do not. A subprocess is **persistent**: one process per
     plugin, one call at a time (`SubprocessRunner.turno`), restarted
     only if it dies. A `.so` runs in the host's process, with calls in
     parallel. The environment (`PLUGIN_ENV_ALLOW`, `PLUGIN_SECRET_HOSTS`)
     arrives at process startup: it is not per execution.
   - **The channel.** For this reason the scopes travel in the request, not
     in the environment: `plugincontract.Input.NetScope` (`{mode, targets}`),
     which writes only the host. The SDK (`plugincontract/serve`) gives them to
     netguard for the duration of `Execute` (`netguard.UsaAmbito`: a
     process variable, which at the end of the call goes back to what it was) and says so
     in the handshake (`Handshake.NetScope`). An environment variable
     would have required one process per execution, and would have reached also
     the tools launched by the plugin (with hundreds of entries, over the
     128 KiB limit of a variable in `execve`).
     - A `.so` does not receive the scopes (`SoRunner.ApplicaAmbiti` is false):
       a host process variable would apply to all
       executions at once. The same for a subprocess that does not use the SDK,
       or uses it in a version that does not know them (the handshake does not say
       so). `pluginhost.Entry.SenzaAmbiti` carries it to the policy
       (`Richiesta.SenzaAmbiti`): in `applica` the node is denied with the
       rule `bersagli:fuori-da-netguard`, in `registra` it starts with
       `solo_registra`. `Registry.Execute` rejects it anyway, for whoever
       calls without going through the policy.
     - The same for a plugin that requests the netguard proxy
       (`Manifest.NetguardProxy`: container-scan, sbom-generate, iac-scan,
       image-trust, zap-baseline, web-screenshot) when the operator has
       turned it off with `PLUGIN_NETGUARD_PROXY=0`: trivy, cosign, ZAP, and Chromium
       would go out without scopes. `Entry.SenzaAmbiti` is true also in this
       case (`senzaProxyNetguard`, read at registration), so the
       prediction and the decision show it with the same rule;
       `Registry.Execute` in `applica` rejects it (`chiede il proxy
       netguard per gli strumenti che lancia, ma è spento`), in `registra`
       it runs it and writes it in the log. A plugin that also declares
       `raw_network` (nuclei-scan) stays out: the policy already starts it
       only with a clean preventive check.
     - The entries are `Decisione.Netguard` (`Modalita`, `Voci`): the
       `Bersagli` of the `consenti` rules of the check's teams and of `*`,
       as `Modello.String`, without duplicates and in order, that is, the same
       scopes as the preventive check. netguard reads them with
       `policy.ParseModello(…, OpzioniPerimetro)`: `services/policy` is
       standard-library-only and does not import netguard, so netguard
       imports it without cycles (the plugins already imported it, through
       `plugins/segreti`), and an entry has a single meaning. An entry that
       cannot be read is skipped (it narrows).
     - The flow puts them into `Input.NetScope` after the decision of the `prima`
       hook (`nodo.NetScope`), the agent in the tool call;
       `NodeRun.Policy` and the trace say `netguard: applica|registra`.
       `POST /api/plugins/execute` does not go through the policy and does not send any.
   - **What netguard does with a scope.** `netguard.Dialer` returns a
     `DialerControllato` (a `net.Dialer` with its own `DialContext`, `Dial`, and
     `DialTLSContext`):
     - `DialContext` compares the address's host **before
       resolution**: a name with `Modello.Corrisponde` (exact, or
       `*.dominio`, which does not include the domain), a literal IP with
       addresses and networks (IPv4-mapped too). Out, in `applica`, the
       connection fails with an error that wraps `ErrBloccato`
       (`connessione a X rifiutata: fuori dagli ambiti autorizzati`), and the
       same text goes to stderr, that is, into the host's log, once per
       host and per execution (at most 100 hosts);
     - then the usual check on the resolved address remains
       (`Verifica`): an authorized name that resolves to a forbidden
       address (metadata, link-local, `NETGUARD_BLOCK_PRIVATE`) stays
       forbidden;
     - and, on the resolved address, an authorized name may go to
       any public IP, but to a **non-public** IP (private
       RFC 1918, loopback, link-local, CGNAT `100.64.0.0/10`, ULA
       `fc00::/7`, `0.0.0.0/8`, multicast, behind NAT64 too) only if
       the IP is also in an IP or network entry of the scope. Otherwise, in
       `applica`, `connessione a IP rifiutata: NOME risolve verso un
       indirizzo privato fuori dagli ambiti: aggiungi l'IP o la rete`; in
       `registra` it passes and the log says `NOME -> IP (indirizzo privato)`.
       Without this rule whoever controls the DNS of an authorized name
       (`x.example.com → 10.99.0.10`), or a resolver chosen in the config,
       would carry the scanner into the internal network: lateral movement. It applies
       also to the execution proxy (CONNECT and forward by name) and
       to `PerNome`;
     - a connection that does not go through `DialContext` (the internal
       `net.Dialer`, `Net()`, handed to a library) compares the resolved IP
       against the scope: an authorized name is rejected if its IP is not in the
       scopes. Better an error than an unchecked connection; the
       plugins that passed the `net.Dialer` to `tls.Dialer`, to
       `tls.DialWithDialer`, or to go-ldap (tls-check, change-watch, notify,
       cmdb-import) now open the connection with `DialContext` or
       `DialTLSContext`;
     - `PerNome(ctx, nome, ips...)`: a plugin that resolves a name itself and
       connects to the IP (subdomain-takeover, tls-deep, dangling-dns) says
       for which name and which IPs it resolved; one of those IPs is allowed if
       the name is, under the same conditions as a name resolved by netguard
       (a non-public IP also wants the IP or network entry). An IP that is not
       among those indicated (a redirect to a literal IP) is compared for
       what it is; without IPs `PerNome` allows nothing;
     - `Transport`, `Client`, and the redirects go through the Dialer;
       `LimitaRedirect` rejects beforehand a redirect toward a host out
       (`redirect verso X rifiutato: …`);
     - the execution proxy (`OpzioniProxy.Ambito`, from the host with
       `Input.NetScope`) applies the same scope to CONNECT and forward (403
       with the same reason); it never uses the process scope, because it
       lives in the host.
   - **Always-allowed hosts: only the system resolvers.** The rule is the
     simplest one that does not open holes: the scopes apply to **every**
     connection of the node, toward the targets and toward the fixed APIs. The only
     exception are the resolvers of `/etc/resolv.conf` on port 53: the
     operator chooses them, and they are the same ones the system resolver
     asks every name without going through netguard. They apply even if private
     (`127.0.0.53`, the LAN resolver). Limit: the exception applies to
     any connection on port 53 toward those IPs, not only to the
     DNS client: the plugins that query the system resolver do so
     both with `Net()` and with `DialContext` (subdomain-takeover, dns-mail
     with a resolver), and netguard does not distinguish a DNS query from another
     protocol on 53. Narrowing it means an explicit Dialer option for the
     DNS client. The discarded alternatives:
     - the scope only to the plugins without `net:public`: all the bundled
       plugins that connect to chosen hosts also declare `net:public`, and
       none would receive it;
     - adding the hosts of the config's `base_url` verified by the
       policy: they are already in the scopes, or the preventive check would have
       denied the node;
     - a list of fixed hosts declared in the manifest: the
       plugin writes it, not the administrator, and a host in there (a feed, a
       public registry) would be reachable by every team.

     The fixed APIs (NVD, GitHub, the feeds, an external LLM), a resolver
     chosen in the config, and the authoritative nameservers that the DNS plugins
     query therefore go into the team's scopes (or those of `*`). To
     find them there is `registra`.
   - **Registra.** In `registra` the plugin receives the scopes in `registra`
     mode: netguard does not block and writes in the log `solo registra:
     connessione a X fuori dagli ambiti autorizzati, lasciata passare`; the
     proxy counts them and writes them at the end of the execution. It is the way to see,
     before `applica`, which hosts the team's plugins actually
     connect to.
   - **`raw_network`.** `plugincontract.Manifest.RawNetwork` declares that the
     plugin does networking also outside netguard (raw sockets, nmap, tools
     without the proxy). With the team in `applica` the node starts only if the
     preventive check is clean (no target out, no
     ambiguous, gathering complete); otherwise it is denied with the rule
     `bersagli:fuori-da-netguard` and the reason `il plugin fa rete anche
     fuori da netguard (raw_network), che non può fermarne le connessioni:
     …; <motivo del controllo>`. In `registra` it starts with `solo_registra`
     and the same reason. Among the bundled plugins it is declared by nmap-scan,
     nuclei-scan, lan-discovery, and hello-scan. A `raw_network` plugin without declared targets
     starts also in `applica` (the check is clean): no one watches its
     connections outside netguard.
     - nuclei-scan is `raw_network` and with the clean check it starts, but a
       host in scope that responds with a redirect would carry nuclei out.
       With `Input.NetScope` in `applica` (any mode that is not
       `registra`, as in netguard) the plugin ignores `follow_redirects` and
       always passes `-disable-redirects`; the result says so
       (`follow_redirects: false`, `follow_redirects_note`) and the note goes to
       stderr, that is, into the host's log. It applies also with `netguard_proxy`.
       nmap-scan has no analogous options: it does not launch NSE scripts (no
       `-sC` nor `--script`), and `-sV` does not follow redirects.
   - **Applica available again** (`policystore.ApplicaDisponibile =
     true`): the API accepts `applica`, the console offers it. In `applica`
     there remain the preventive check (which denies the out-of-scope targets and the
     ambiguous ones as before) and in addition the scopes to netguard.
   - **Test.** netguard (names, `*.dominio`, IPs, networks, IPv4-mapped,
     redirect and TLS out, `Net()`, `PerNome` only for the indicated IPs,
     names on non-public IPs with and without the IP or network entry,
     system resolver, proxy
     CONNECT and forward, registra, no scope); pluginhost (two processes
     in parallel each see their own scopes, the next call none;
     the rejection of whoever does not apply them; the rejection in `applica` of whoever
     requests the netguard proxy turned off; the proxy with the scopes); nuclei-scan
     (`-disable-redirects` forced in `applica`, not in `registra`); flow and
     policy (`Netguard` in the decision, `raw_network`, `.so`); in `test/`
     a real plugin, compiled in the test, that follows a URL the policy
     does not read: in `applica` the connection fails, in `off` and
     `registra` it passes, and the next execution does not inherit the scope.
   - **The launch is saved in the run.** Before, the continuation after
     an approval (`approvals` calls `Prosegui` with
     `context.Background()`, the server startup likewise) no longer knew
     who had launched the run: `lancioDelRun` fell back on the trigger, the
     check of a shared workflow launched by someone who works per team no longer
     applied (`teamDelControllo` false) and the nodes after the gate started
     without a target check and without `NetScope`. Now the launch is
     saved when the run is born, in `WorkflowRun.Lancio` (JSON `{tipo,
     nome, ruolo, team, per_team, origine}`, `{}` if whoever launches is not
     known; column created by the automigration and carried by the backup with the
     other run columns), and `lancioDelRun` looks in this order: the saved
     launch of the run that continues, the mark in the context, the launch
     saved of the run that a resume resumes, the trigger. The
     continuation therefore keeps also the origin of the launch. **The subject's teams
     are those of the launch** and are not re-read: whoever is removed
     from a team while their run awaits an approval stays
     checked with that team's scopes until the end of the run, as
     if the run had not stopped (re-reading them would mean tracing back from
     `Nome` to a user or a token that may no longer exist, and the token
     `API_TOKEN`/`ADMIN_TOKEN` has no name). A run saved before the
     column continues as before, with the trigger alone. Test:
     `TestLancioDopoLApprovazione` (flow: a shared one launched by a person
     of the red team in `applica`, gate, continuation with an empty context:
     the out-of-scope node is denied, the one in scope receives `NetScope`).
   - **Limits.** netguard is cooperative: it applies to the connections the
     plugin opens with netguard, and the plugin does not have a network namespace
     of its own. A plugin that uses `net.Dial` or an `http.Client` of its own, a
     tool that ignores the proxy, a raw socket (declared or not with
     `raw_network`) leave the scopes. `Verifica` does not look at the scope
     (it is used on the IPs resolved from a name, which the scope would give
     out): the plugins that send packets themselves after `Verifica`
     (lan-discovery, net-block-recon) stay covered only by the preventive
     check. The goroutines of a plugin that survive `Execute` use the scope
     of the next call, and an HTTP client kept between one call and
     the next may reuse a connection opened earlier (no bundled plugin
     does it: the clients are created per execution). With
     `PLUGIN_NETGUARD_PROXY=0` the plugins that request the proxy do not start
     in `applica` (above): whoever has a mandatory corporate proxy must
     choose between the two. `senzaProxyNetguard` reads the variable at
     registration for the policy and at every `Execute` for the rejection: changing it
     without restarting the host is not supported. The nuclei `network`, `ssl`, and
     `dns` templates go through neither the proxy nor the scopes: with
     the redirects off they stay on the declared target, checked only
     by the preventive check (a DNS rebinding between check and scan
     is seen by no one). Closed by the third review, in the inputs of the
     preventive check: a config with data after the first JSON value
     (rejected by `ChiaviCanoniche`, and incomplete for `nodo.Bersagli`) and
     the input field names compared with `strings.EqualFold`
     like `encoding/json` does (`hoſt`); tests `TestChiaviCanonicheDatiDopo`,
     `TestConfigIllegibile`, and the "long s" cases of
     `TestBersagliDegliIngressi`. The agent's tools receive the team's scopes,
     not also the agent's `targets` perimeter, which stays a
     preventive check.
7. **Windows** (case 29) and **approval from policy** (reuses
   `services/approvals`).

   **Time windows. Done**, with these choices:
   - **Syntax** (`services/policy/finestre.go`, standard-library-only):
     `<giorni> HH:MM-HH:MM <fuso IANA>`. The days are `lun`…`dom` or
     `mon`…`sun` (case-insensitive), a range `lun-ven`
     (also straddling Sunday: `ven-lun`), a list `sab,dom`,
     `lun-mer,ven`, or `*`. The hours are two-digit; the end is excluded and
     `24:00` counts only as an end; equal start and end are rejected (the
     whole day is `00:00-24:00`). A window with the end before
     the start (`22:00-06:00`) crosses midnight and the day is
     the start one: `ven 22:00-06:00` goes from Friday at 22 to Saturday
     at 6. At most 100 characters. `ParseFinestra` reads it,
     `Finestra.String` rewrites it in the canonical text (days in Italian from
     Monday, three or more in a row as a range, `*` if all), which the store
     saves and the reason quotes.
   - **The time zone is mandatory.** Without it, a window would depend on the
     machine's time zone (almost always UTC in a container), and `Local` for the
     same reason is not accepted; nor are paths (`..`, `/`), which
     `time.LoadLocation` would read as files. The name must be written
     exactly (`leggiFuso`): parts starting with an uppercase letter
     separated by a single `/` (`^[A-Z][A-Za-z0-9_+\-]*(/[A-Z][A-Za-z0-9_+\-]*)*$`),
     and the loaded time zone must repeat the same name (`loc.String()`). On
     macOS, with a case-insensitive filesystem, `LoadLocation`
     loads also `europe/rome`, `utc`, `./Europe/Rome`, or `Europe//Rome`, which
     then on Linux cannot be re-read: a rule saved by one machine would not
     apply on the other. The regex is not enough for the half-wrong case
     (`Europe/ROME`, `EUROPE/Rome`, `America/New_york`), which have the
     right shape and which `LoadLocation` on macOS loads repeating the name:
     `nomeFusoEsatto` redoes the search distinguishing case in the same
     sources as `time` (`$ZONEINFO`, `/usr/share/zoneinfo` and the other Unix
     folders, `zoneinfo.zip` of GOROOT), listing the entries of the folders
     (`os.ReadDir` gives them as written) and the names of the zip entries,
     instead of opening the file by name. The name is valid if a source has it
     exact, invalid if a source has it only with other case; if no
     readable source has it in any form, the time zone came from the embedded
     data of `time/tzdata`, which are searched by exact name, and it is valid. It was
     chosen to list rather than compare against a fixed list of the
     time zones (`time/tzdata` does not export it, and a list in the code
     would age with the IANA data) or to read only the GOROOT zip
     (missing in a binary distributed without the toolchain). The accepted names are
     remembered (`fusiEsatti`), so the rules re-read on every node do not
     re-list the folders. The only case left uncovered is a time-zone folder
     that is traversed but not listed (`x` permission without `r`) on a
     filesystem that ignores case. Also rejected are the names that fool whoever
     writes them: `Etc/GMT+N` and `Etc/GMT-N` (inverted POSIX sign: `Etc/GMT+1` is
     UTC-1), `Factory`, `posixrules`, and the abbreviations without `/` (`EST`,
     `CET`, `GMT`, `GMT0`, `MST7MDT`…), which have a fixed offset or rules
     that are not those of a place; the message asks for the IANA name of the
     place. `UTC` (and `Etc/UTC`) is accepted. The server's main imports
     `time/tzdata`: the time-zone data are in the binary even in a container
     without `/usr/share/zoneinfo` (about 450 KB). `services/policy` does not
     import it, since it reaches the plugins too.
   - **Time changes.** The time is compared against the time the clock of the
     time zone shows at that instant (`time.Time.In`). The hours that do not exist are not
     there: in Europe/Rome on 29 March 2026 `02:00-03:00` is empty and
     `02:30-03:30` lasts half an hour. The doubled hours count twice: on 25
     October 2026 `02:00-03:00` lasts two hours. A window therefore does not have a
     fixed duration, but an instant is in or out in a single way.
   - **In the rule.** `Regola.Finestre` is one more condition, in AND with
     the others: the rule applies when the time falls in at least one
     window. `Regola.FuoriFinestre` (`outside_windows`) flips it: the
     rule applies when the time falls in none, to write "it is always denied
     except during maintenance" without listing the complement. The
     windows are not enough on their own as a condition: at least one of
     `secrets`, `effects`, and `origins` is still needed (for a blackout of everything, the
     effects). The reason composed by the host adds, after the fixed
     part, `(finestra <testo>)` or `(fuori dalle finestre <testo>; <testo>)`.
   - **The time.** It is `Richiesta.Quando`, the field that already existed. Whoever
     builds the request sets it: `nodo.Chiamata.Ora`, which `nodo.Richiesta`
     puts in UTC (zero = now). The flow takes it from its clock
     (`Service.orologio`, `time.Now` if nil) and the agent from its
     (`Executor.orologio`): the tests replace them. If `Decidi` receives a
     request with `Quando` zero it uses `time.Now()`: a request without a time
     must not skip a `nega` rule that applies now.
   - **When it is evaluated.** At the time the node actually starts, in the `prima`
     hook, not at the launch time: a run launched off-hours that
     awaits an approval and continues on-hours has the nodes after the gate
     denied (`TestFinestraDopoLApprovazione`); a resume counts the same.
     The agent evaluates the time of each tool call, not the one at which
     its node started. A cron trigger that falls in a window
     launches the run as always: the denied nodes fail with the reason and the
     run fails. There is no deferral, and a node already started does not stop when
     a window opens.
   - **Prediction.** `SpiegaPolicy` evaluates the windows at the time of the
     request and, if some rule has any, every reason ends with
     `NotaFinestre` (`(finestre valutate alle <data ora> UTC, l'ora della
     previsione: al lancio conta l'ora in cui parte il nodo)`).
   - **Store.** Column `windows` (varchar 2100, the canonical windows
     separated by `;`, because the days have commas) and `outside_windows`;
     API `windows` and `outside_windows`. The validation requires windows
     readable with a time zone that exists, at most `MaxFinestre` (20), without
     duplicates (in the given order), only in the `nega` rules (the point is
     ready for `approvazione`: the windows do not apply to `consenti`, which
     is an authorized scope), and `outside_windows` only with windows. A
     window changed by hand in the DB that cannot be read narrows: without
     `outside_windows` the rule always applies, with `outside_windows` that
     window is skipped (and it is logged with `ATTENZIONE`). The same holds for a
     row saved before the time zone was checked as it is now
     (`europe/rome` from a macOS server, `Etc/GMT+1`, `CET`): at loading
     it cannot be read, it narrows, and the log asks to rewrite it with the
     IANA name; there is no migration that fixes it on its own, because `CET` or
     `Etc/GMT+1` do not say which place whoever wrote it meant.
   - **Console.** In the rule form a field with the windows, one per
     line, with help on the syntax and the "applies outside the
     windows" checkbox; the windows are chips in the list. The client check is
     light (shape, days, hours, time-zone shape with the same exclusions as
     the server); the real one, with the time zone that must exist, is on the server.
   - **Test.** Parser (good and bad, canonical text that re-reads),
     evaluation (inside, outside, midnight, different time zones, Europe/Rome at the end
     of March and end of October minute by minute), `Decidi` (reason, outside the
     windows, zero time), `nodo.Richiesta` (injected time and zero), store
     (validation, DB round trip, unreadable rows, rows with time zones now
     rejected), non-accepted time zones (`TestFusiNonAmmessi`, with the case
     half-wrong; `TestNomeFusoEsatto` with a fake folder and a fake zip,
     which holds on Linux too), API
     (`TestFinestrePolicyAPI`), flow with a fake clock (node denied
     inside and allowed outside, after the approval, prediction), agent
     (call inside and outside).
   - **What is missing**: the deferral of a run or a node that falls in a
     window (today it fails); stopping a node already started when the
     window opens; the per-target bandwidth limit of case 29; the
     environment-variable rules have no windows; the rows saved
     with a time zone now rejected are seen only in the log, not in the console.

   **Approval from policy. Done**, with these choices:
   - **Rule.** `outcome: "approvazione"` in the store, with the shape and the
     validation of a `nega`: at least one of `secrets`, `effects`, and
     `origins`, plus `team`, `except_teams`, `include_shared`, and the windows
     (`windows`, `outside_windows`); no `targets`. The reason composed
     by the host says `la regola "<nome>" chiede un'approvazione per
     l'effetto net:private (finestra …): <descrizione>`.
   - **Precedence** (`Insieme.Decidi`): a `nega` that applies always wins
     (even with team `*` against an approval of the exact team);
     then the target check if it denies (in `applica`: a target outside
     the scopes stays a denial); then the most specific `approvazione`
     rule (same order as the `nega` ones); then the target consent or
     the compatibility. An `approvazione` decision carries the scopes of the
     target check (`Netguard`, `SoloRegistra`, and in `registra` the
     reason of the check in parentheses): approved, the node starts with
     those. Without `approvazione` rules every decision is the earlier one
     (`TestSenzaApprovazioniNullaCambia`).
   - **Flow.** In the `prima` hook, with `EsitoApprovazione` the node does not start:
     `approvazioneDelNodo` computes the fingerprint and asks
     `approvals.Servizio.ChiediPerPolicy` (wired with
     `Service.UsaApprovazioni`; without it, the node fails with the reason) to
     find or open the request. Opened: the hook returns an
     `approvals.Attesa`, the node is WAITING and the run goes WAITING as with
     approval-gate; the decision makes it continue with `Prosegui`, which redoes
     the hook: **the policy decision is redone** (changed rules, time
     of the window), and only if it still gives approval is the request
     looked at. Approved: the node starts; rejected: it fails with `la
     richiesta di approvazione N chiesta dalla policy (regola db:5) è stata
     rifiutata da X: <commento>`; expired: it fails. If at the continuation the
     policy allows (rule removed or disabled) the node starts without
     asking and the open request is cancelled; if it denies, it denies (and the
     open request is cancelled), even with an approval already given.
   - **What the approval applies to.** To a run (not to the chain of the
     resumes: a resume is a new run, it asks again and cancels the
     requests still open of the runs it resumes), a node, a loop
     iteration (`Approval.Iterazione`), and a fingerprint (`Approval.InputHash`):
     sha256 of workflow, node, plugin, plugin version, and the fingerprint of
     its manifest (`improntaManifest`: API version, effects,
     `raw_network`, `netguard_proxy`, `requires`, `capabilities`, `context`,
     and the canonical config schema; description, examples, ports, and UI not),
     iteration, canonical config (keys in
     order, without spaces, after `ChiaviCanoniche`) and the gathered targets
     (`nodo.Bersagli`, the same as the target check, ambiguous
     included); the whole inputs enter only for a `writes:external`
     plugin (whose inputs are what it writes) or when the target
     gathering is incomplete. This way an input recomputed with
     a different time does not ask again, one more target does, and a
     plugin updated (another version, one more effect, a different
     schema) asks for a new approval. In the fingerprint there are also the
     sha256 of the installed binary (`InstalledPlugin.Checksum`) and the
     granted Linux capabilities, in order: services/plugins passes them to the
     registry (`Registry.RegisterBinario`, `pluginhost.Entry.Binario`, outside
     the JSON) at installation, at loading at startup, and at the grant
     of the capabilities. This way a binary reinstalled with the
     same version and the same manifest, or a capability granted while
     the request waits, asks again. A plugin that does not go
     through installation (built-in nodes, loaded from `PLUGIN_DIR`) has them
     empty. With a different fingerprint the open request is cancelled and a new one
     is opened.
   - **Validity.** Approved, the request is valid `ValiditaPolicy` (24 hours)
     from `decided_at`: the node starts if the hook finds it again within that
     time. Beyond (a run left WAITING on other iterations or other requests,
     a continuation that arrived late) a new one is opened and the old one
     stays approved, for the audit: whoever approved yesterday did not approve
     what the node does tomorrow. Within the 24 hours, the same node in the
     same iteration of the same run (a loop that restarts from the top at the
     continuation) reuses it. The targets are gathered also when no target
     check is on: they are what is approved.
   - **Request.** `model.Approval` has in addition `Kind` (`policy`; empty for
     approval-gate, which does not see the policy ones on the same node),
     `Iterazione`, `Rule`, and `RequestedBy` (new columns with defaults; the
     old rows stay the gate's). Title `Policy: <nodo> (<plugin>)[,
     giro N]`, message the reason, JSON summary with rule, reason, node,
     plugin, iteration, who launched, origin, config (truncated to 1500 bytes) and
     the first 50 targets with the total, masked like the outputs. An
     `operator` or an `admin` (`approver_role` fixed) decides, within 72 hours
     (`ScadenzaPolicy`, the gate's default expiry), then the node
     fails (`on_timeout fail`). The Approvals page, the API, and
     `daApplicare`/`Controlla` are the gate's.
   - **No signed links.** A signed link decides for whoever
     receives it, so it cannot apply the rule underneath; and the request does not
     have a downstream `notify` node to deliver them to (the node is a scan,
     not a gate). Whoever wants the notification with the links puts an approval-gate in the
     workflow. It is the only point where §3.3 ("the same signed links")
     does not hold.
   - **No self-approval.** There was no rule on self-approval
     (the gate has only a role and a list of emails): there is one now for the requests
     of the policy. The identities live in `services/identita`: a person
     with the IdP's subject and email, an API token with the key's ID and name
     (`Principal.KeyID`), a static token, `ignoto`. The launch carries them in
     `runctx.Lancio.Richiedenti`, saved in the run (`richiedenti` in the JSON of
     `WorkflowRun.Lancio`, an optional field: a launch saved earlier derives
     them from the subject, `identita.DiSoggetto`, with the person's name
     counting as subject and as email). `Approval.RequestedBy` is
     `identita.Codifica`: identities comma-separated,
     `persona:sub=<subject>;email=<email>` (email lowercased, the field that
     is missing is absent), `apikey:id=<ID>;nome=<nome>`, `token`, `ignoto`, with
     `%`, `;`, `=`, and `,` of the values written `%25`, `%3B`, `%3D`, `%2C`; the
     fields are truncated (255 and 320 bytes, 100 the name) the same way for
     whoever launches and whoever decides, and an identity always fits in the 2000
     characters of the column. The controller gives whoever decides the same shape
     (`identitaDi`, from the Principal, in `Decisore.Identita`) and `puoDecidere`
     responds 403 if they are one of the requesters (`identita.Fra`), both to approve and
     to reject. The comparison: two persons are the same if the
     subject **or** the email coincides, so a person for whom the IdP sends the email
     once and another time does not (or who changes email) stays recognized; two API
     tokens if the ID coincides (renaming the key is not enough, another key
     with the same name decides), by name only if one of the two does not have the ID
     (launch saved earlier); the static tokens are all equal (they have no
     name, whoever uses one is not distinguished from whoever launched); `ignoto` and
     no one never coincide. Whoever approves therefore: for a launch by a
     person, another person (another subject and another email) or a token with
     the role; for an API token, anyone else with the role except whoever
     created it; for a static token, an SSO person or an API token, never
     a static token; for a launch without credentials (loopback), anyone
     with the role.
   - **Who created the API token.** `APIKey.CreatedBy` (written by
     `attoreDi` at creation: the email or the subject of the SSO admin, `token
     admin` for ADMIN_TOKEN, the local access) arrives in the Principal
     (`KeyCreatedBy`, from the token lookup at startup) and `richiedentiDi`
     adds it to the requesters of the launches and triggers made with the token
     (`identitaDelCreatore`): the SSO user counts as subject and as email
     (`identita.DiSoggetto`, it is not known which of the two it is), ADMIN_TOKEN as
     `token` (so no static token decides the runs of a key created
     with ADMIN_TOKEN), the local access or an empty value as no one. Whoever
     creates a token does not thereby approve the nodes it launches with the token.
   - **Resume.** A resume (`POST /api/runs/:id/resume`) has as
     requesters whoever resumes it and, after, the requesters of the saved
     launch of the resumed run (`conRipreso` in `lancioDelRun`; for a launch saved
     before the identities, derived from the subject). The saved launch of each
     resume carries them all, so a resume of a resume has the whole
     chain. Without this, whoever launched a rejected run resumed it with
     another credential (an API token, someone else's too) and approved the
     new request, which had as its requester only that credential.
     Subject and origin stay those of whoever resumes: the policy looks at
     them. Beyond the 2000 characters of `RequestedBy` the older identities
     of the chain stay out.
   - **Trigger.** A trigger (cron or asset) responds on behalf of whoever
     created it: `Trigger.CreatedBy` (identita.Codifica, a new column with
     default) is written by the controller of `POST /api/workflows/:id/triggers`
     from the Principal, and `fire` puts in the launch (`lancioDelTrigger`) the
     subject `trigger` with that identity as the requester: whoever creates a
     trigger does not approve on their own the nodes of their runs. The triggers are not
     modified (they are created and deleted), so there is no `UpdatedBy`:
     a change, if it comes, will have to save who made it and exclude
     both. A trigger created before the field, or without credentials, has
     `CreatedBy` empty and the requester is `ignoto`: anyone with the role
     decides the request, including whoever created it, and the Approvals
     page says so ("requester unknown"). Whoever wants to close the
     hole re-creates the old triggers. The backup carries the column with the rest
     of the trigger, and the trigger response has `created_by`.
   - **Loops.** A policy approval can be inside a loop
     (approval-gate cannot): the wait says `AttesaNeiCicli`, and the engine keeps the
     iteration WAITING instead of failing it. A loop with an iteration waiting is
     incomplete, its collectors do not run (they would gather a half loop,
     and the downstream nodes would work on partial data) and the run is
     WAITING. At the continuation the loop restarts from the top, with the elements
     of the reused iterator, as in a resume: every iteration redoes the policy and
     finds its request again. So that a loop of N iterations does not redo itself at
     every decision, the approvals service continues a run
     only when no open requests remain on waiting iterations
     (`giriInAttesa`, checked in `avvia` before each continuation:
     it holds also for a decision of a gate outside the loop in the same
     run).
   - **Parallel nodes.** Each node opens its request and the run is
     WAITING as long as one stays open. A decision continues the run:
     the approved node starts, the one still waiting finds its
     request again (without opening another) and the run goes WAITING again; at the
     next decision, the node already started is reused.
   - **Run that ends without waiting.** If another node fails while one
     waits, the run is FAILED (as with the gate) and the policy requests
     still open are cancelled: a decision would continue
     nothing, and a resume asks again.
   - **Record.** `NodeRun.Policy` has in addition `approvazione` (`{id, stato,
     decisa_da, scade}`, absent in the other outcomes): `pending` with the node
     WAITING, `approved` with the node started, `rejected`/`expired` with the
     node failed. `dto.PolicyDecision` stays compatible (an extra field,
     optional). The error of the WAITING node is the wait's (`in
     attesa di approvazione (richiesta N, scade …)`).
   - **Agent.** A call to a tool with outcome approval cannot
     suspend the turn: it is rejected like a denial, with `<motivo>:
     la chiamata richiede un'approvazione, che l'agente non può aspettare:
     lancia il plugin in un workflow, dove il nodo attende la decisione`, and
     the trace has the decision with outcome `approvazione`.
   - **Prediction and console.** `SpiegaPolicy` gives `approvazione` with the
     rule and the reason (without opening requests); the editor indicator says
     "Chiederebbe un'approvazione". The rule form has the outcome (deny or
     ask for an approval) and the list an `approvazione` chip; in the
     run detail the node has the chip "attende approvazione (policy)" and
     the decision row the request's status with the link to the
     Approvals page, which for these requests says rule, iteration, and who
     cannot decide them.
   - **Test.** `policy` (precedences with nega, targets in applica and
     registra, specificity, origins and windows, nothing changes without approval
     rules), store (validation, round trip, nega that wins),
     `approvals` (request per run/node/iteration/fingerprint, resume, expiry,
     validity of 24 hours from the decision,
     self-approval for each type of launch, continuation that waits for the
     iterations, gate that ignores the policy), flow with approvals and SQLite
     (suspends, approve → starts, reject → fails, expire → fails,
     rule removed → starts without asking, rule become nega → denies,
     target changed in the loop → asks again, fingerprint that changes with
     version, effects, `raw_network`, and the plugin's schema, with the binary and
     with the granted capabilities but not with the description nor with the order
     of the capabilities, iterations of a loop, resume with the requesters of the
     chain and resume with an API token that still does not approve
     (`TestApprovazionePolicyRipresaAltraCredenziale`),
     parallel nodes, failed run, without the service, prediction, trigger with
     and without an author, launch saved before the identities), `identita`
     (stable shape and re-reading with the separators in the values, truncations,
     comparison by subject or email, by key ID), agent (call
     denied with the trace), API (`TestApprovazioneDaPolicyAPI`: person,
     also returned without email or with the same email from another account,
     and static token that do not decide their own request;
     `TestAutoApprovazioneTriggerEChiaviAPI`: the trigger's `created_by`,
     an API key recognized by the ID and not by the name, whoever created the
     key, SSO or ADMIN_TOKEN, who does not approve the runs and triggers of the
     key; `TestRipresaNonCambiaIRichiedentiAPI`: ada launches, bea
     rejects, a token resumes and ada does not approve), controller
     (`TestRichiedentiDelTokenAPI`, the forms of `CreatedBy`), registry
     (`TestRegistryBinario`), backup (`CreatedBy` restored).
   - **What is missing**: a notification for the policy requests (today they are
     seen in the Approvals page and in the badge, no notification: a
     gate for Slack or email is needed); minimum role, expiry, and outcome at the
     expiry per rule (today fixed: operator, 72 hours, fails); the
     validity of the approval per rule (today 24 hours for all) and a
     single use (within the 24 hours the same node and iteration of the same run
     reuse it); an
     approver indicated by name; the environment-variable rules
     do not grant approval; a loop that continues re-runs also the iterations already
     started (like a resume); a node with inputs that change at every
     execution inside a loop (different targets) asks again at every
     continuation; a person with two IdP accounts (different subject and email)
     approves with the other, and a token created before `CreatedBy` was
     saved (or from the local access) excludes no one beyond itself; an
     admin who creates a token for a colleague stays excluded from the colleague's launches
     with that token (whoever created it is excluded, not whoever uses it);
     a resume with a chain beyond the 2000 characters loses the older
     requesters; whoever modifies the workflow of someone else's trigger
     (the workflow does not save who modified it) can approve its
     nodes; the old triggers have an unknown requester until they are
     re-created.

Steps 1–4 change nothing for whoever uses the system and remove the debt.
Steps 5–7 are the new features.

## 7. Remote runners (after the policy)

Here are only the points the policy must already provide for. The runners' design
will have its own document.

- A runner is a **subject** (`tipo: runner`) with a name, a team, and the networks it
  reaches, declared and signed when it is registered.
- **Where a node runs** is a deterministic decision: a
  runner is chosen that reaches all the node's targets, has the plugin installed,
  and belongs to the workflow's team or is shared. If none fits, the node fails
  with the reason. If there is more than one, the least loaded one wins.
- The runner receives a signed job (node, config, targets, the rules that
  authorize it) and re-checks the policy locally before executing it: a
  compromised server must not be able to use a runner for anything else.
- The segments' secrets live **on the runner**, not on the server: the server
  knows only the names.

## 8. The AI's role

The question is whether where a node runs, and which node to run, can be decided by
an AI that orchestrates everything. This design's answer has three parts.

**Where a node runs: no.** The runner choice depends on reachability,
installed plugins, team, and load. It is a scheduling problem with a
right answer: a simple algorithm always finds it, in a
reproducible and explainable way. A model adds nothing, and if it is wrong it
sends a job into the wrong segment.

**Whether a node may run: never.** The authorization stays the deterministic
policy of §3. The reason is concrete: the AI reads the output of the plugins
(banners, pages, headers), and whoever controls a scanned host writes it as they
please. `llm_router` and the agent already treat it as untrusted data, with
delimiters and deterministic thresholds. If the AI also decided
the authorization, a well-crafted banner would be enough to widen the
perimeter.

**Which node to run: yes, as a proposal.** It is the ground where the AI really
counts:

- choosing the next check after a result (an open port 445
  leads to `smb-audit`, a found login leads to the authenticated DAST);
- building a plan for a new asset, starting from its class and its
  criticality;
- prioritizing the findings and grouping them by cause (`llmtriage`,
  `llmrootcause`);
- translating a request into a workflow (`nlbuilder` already does it).

The AI is therefore a **policy subject like the others**:

1. it acts with the permissions of whoever started it (person, token, or trigger) and
   never beyond;
2. every action of it goes through `policy.Decidi`, like that of a normal
   node (step 4 of the migration);
3. the rules can refer to the origin `agente`: for example, "everything
   that is `intrusive` or `net:private` and is proposed by an agent
   requires an approval";
4. the plan and the trace go into the run and the audit log, like today the
   agent's trace.

A "global" orchestrator that looks at all the assets is just an agent with
a trigger and a service subject (a shared API token). This design
does not forbid it. It makes it safe by construction, because the only way to
widen what it does is to write a rule, which only an
administrator can do and which ends up in the audit log.

## 9. Open questions

- **Targets that arrive from the inputs.** A node that scans the output
  of `subdomain-enum` receives the targets at runtime. The policy checks them
  in the `prima` hook, when they are already there, and discards only those out
  of rule or rejects the node. Step 6 rejects the node: discarding would mean
  rewriting the plugin's inputs (findings, rows, lists on multiple ports),
  and a badly rewritten input would pass an out-of-scope target. The
  `registra` mode serves to see beforehand which discovery workflows would
  suffer from it. The proposal to discard and flag remains, to be reconsidered
  with an input format that makes it safe.
- **DNS.** The comparison is on the text, without resolution, both in the preventive
  check and in netguard (step 6b), which compares the name before
  resolving it: a name does not authorize its addresses, and an address does not
  authorize the names that point to it. If an authorized name points to a forbidden
  network, netguard stops it on the resolved address; if it points to a
  non-public address, netguard allows it only with the IP or network entry
  in the scope. An authorized name may instead go to any public
  IP: whoever controls the DNS of that name chooses where the
  scanner connects on the Internet. The two defenses must be kept together and documented
  together. A plugin that resolves on its own and connects to the IP says so with
  `netguard.PerNome`, with the resolved IPs.
- **Always-allowed hosts (step 6b).** Only the system resolvers on
  port 53, for any connection on that port and not only for the
  DNS client. The plugins' fixed APIs (NVD, GitHub, the feeds, an external LLM) and
  the authoritative nameservers go into the scopes: for the DNS and
  threat-intel plugins this means long scopes or a team that stays in `registra`.
  If the exercise calls for it, a list of "fixed services" written by the
  administrator can be added, separate from the targets' scopes, that
  netguard allows for everyone: who writes it and how it is seen in the
  runs must be decided.
- **Plugins outside netguard.** A `.so` in `applica` does not start; a plugin
  `raw_network` starts only with a clean preventive check; a plugin
  that does networking outside netguard without declaring it leaves the scopes. A
  per-plugin network namespace, with the proxy as the only exit, would
  cover them all: it is the evolution of the sandbox (§7).
- **Performance.** `Decidi` runs for every node and every iteration. The
  rules are kept in memory with a version, and are reloaded when the
  version changes (even with multiple instances). Done in step 5: immediately
  on the writing instance, within 30 s on the others.
- **DB that does not respond (fail-open or fail-closed).** Choice of step 5:
  - on a failed reload the **last known rules** are kept and it is
    logged (once per series of errors): the policy neither widens nor
    narrows for a DB failure;
  - if at startup the DB rules do not load, they are **missing** (only the
    environment variables apply) and the error is in the log as "ATTENZIONE
    policy". It is a limited fail-open: with the DB down a run does not start
    anyway (the run and its nodes are written in the DB before running), and
    until the rules are loaded every decision retries loading them
    (at most once a second) in addition to the check every 30 s. This way
    the dangerous case, a DB coming back up and a node that starts before
    the rules are read, is closed at the first decision that retries:
    the window is at most one second from the last failed attempt, and a
    attempt that fails lets even the node that made it start without the DB
    rules. The attempt is marked at the end, so whoever waits
    for a slow query does not repeat it in a row. A fail-closed
    (denying everything to the team workflows until the rules are read)
    would stop also the workflows that no rule touches, for a failure
    that usually already stops everything else.
  - **With the authorized scopes (step 6).** The modes are loaded with
    the rules and with the same version. On a failed reload the
    last known rules **and modes** are kept: a team in `applica`
    stays in `applica` with its scopes, one in `off` stays in `off`.
    Missing a `consenti` rule narrows, so here the last known ones
    are the safe choice in both directions.
  - **Never loaded (startup with the DB down).** It is not known which team is in
    `applica`. Denying the `net:private` nodes of the team workflows would be the
    fail-closed, but it would stop also the teams in `off`, which before step 6
    ran. The choice: the decision on those nodes is a **record-only
    allow** (`bersagli:<team>`, `solo_registra`, reason "le
    modalità del controllo dei bersagli non sono state lette dal DB, i
    bersagli non si sono controllati"), so every node started without a
    check stays visible in the run; the error is in the log as "ATTENZIONE
    policy"; every decision retries loading (at most once a
    second). It is the safest one that does not block the teams in `off`: the window
    is the same as the `nega` rules (a run does not start without the
    DB, and the first decision after the DB comes back loads everything). Whoever wants the
    fail-closed for a team in `applica` must today stop the scheduler
    until the rules are read; a real fail-closed requires knowing
    without the DB which teams are in `applica` (for example an
    environment variable), to be evaluated with the first teams in production.
- **Windows and deferrals (step 7).** A node denied by a window fails,
  and with it the run: for a cron this means a failed run at every
  on-time trigger, until someone moves the cron. A deferral
  ("retry at the end of the window") is possible, because the end of the
  window can be computed, but it changes the run model (a state waiting
  for a time, like `WAITING` for an approval) and is to be decided with the
  first users. In the same way a long node started before the window
  continues inside: stopping it means interrupting a plugin halfway.
- **Policy approvals (step 7).** Three choices to review with
  use: the requests have no signed links nor notification (the rule
  on self-approval cannot be applied to a link, and the node has no
  downstream `notify`), so whoever has to decide finds them only in the
  Approvals page; role, expiry, and outcome at the expiry are fixed (operator,
  72 hours, the node fails); inside a loop the continuation restarts from the
  first iteration, like a resume, and the continuation waits for all the waiting
  iterations to be decided. An alternative for the loops is to resume a loop
  halfway, which today the engine cannot do.
- **History of the rules.** The audit log records who wrote, not the
  content: after a `PUT` or a `DELETE` the previous version of a
  rule stays nowhere, and on SQLite (and MySQL before 8.0,
  after a restart) the ID of the highest deleted rule can be
  reused, so a `db:N` in the old runs may indicate another rule.
  To be solved with a logical deletion or a versions table.
- **Rules cap.** `MaxRegole` (200) applies at creation, but is not
  guaranteed under concurrent creations nor after a restore: for this reason
  loading and listing do not apply it, and an extra rule is seen and
  counts.
- **Names.** The code uses Italian identifiers. If `policy` and
  `Effects` become the API for the third-party plugins, it is worth deciding first
  the language of the public SDK.
