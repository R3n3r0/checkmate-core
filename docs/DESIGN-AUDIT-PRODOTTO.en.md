# DESIGN DOCUMENT — checkmate: defensive/offensive auditing within scope, under human control

Repo: `/Users/paolorusso/GolandProjects/go-va-continous-scanner` · branch `feature/plugin-orchestrator` · Go, build/exec Docker/Linux, dev macOS.

Guiding principle, enforced by the machine and not by the good faith of plugins: **every action (defensive or offensive) lives inside a human-approved "Engagement/Scope"; leaving the scope is prevented by `policy.Decidi` (preventive target control) and by netguard+netns (runtime confinement of connections); every offensive action goes through `services/approvals`.** Plugins declare, they do not impose (`plugincontract/contract.go:21` APIVersion==1; `Effects`/`RawNetwork`/`NetguardProxy` are untrusted declarations).

---

## 1. DOMAIN MODEL — the Engagement/Scope object

### 1.1 Why a dedicated object and not a `PolicyRule`

In today's code, **scope** and **windows/intrusiveness** live on opposite axes and with incompatible validations:
- scope (allowed hosts/networks) is expressed by the team's *authorized scopes* and by `consenti` rules (`services/policy/ambiti.go`, `services/policy/regole.go`);
- time windows apply **only** to `nega`/`approvazione` rules: `consenti` rules reject `windows` during validation (`services/policystore/policystore.go`, `valida` function).

Forcing the Engagement into `PolicyRule` would break `piuSpecifica` (`services/policy/regole.go:330-331`) and the `consenti` validation. Therefore: **a dedicated `model.Engagement` object + a new deterministic stage in `Decidi` + a projection in `policy.Fonte`.**

### 1.2 `model/engagement.go` (new)

Styled on `model/policy_rule.go` (comma-separated lists, sized varchars, `Enabled` without a `default` in the tag). Fields:

- `ID uint`, `gorm.Model` embedding or explicit timestamps;
- `Team string` (varchar; normalized with `accesso.Normalizza`, as `policystore.valida` does);
- `Nome string`, `Descrizione string`;
- **Scope**: `Targets string` (comma-separated entries: domains/hosts/`*.dominio`/IP/CIDR; parsed **only** with `policy.ParseModello(..., policy.OpzioniPerimetro)` — `services/policy/modelli.go:56`, `Rigoroso`, `MinBitsV4:16`, `MinBitsV6:112`, no DNS, link-local/metadata forbidden);
- **Windows**: `Finestre string` (entries parsed with `policy.ParseFinestra` — `services/policy/finestre.go:83`; IANA timezone mandatory, DST already handled, `nomeFusoEsatto` line 270 guarantees re-reading macOS↔Linux);
- **Intrusiveness**: `Livello string` (enum defined in `services/policy/intrusivita.go`, see §1.5);
- **State**: `Stato model.EngagementStatus` (`draft`/`attivo`/`sospeso`/`chiuso`);
- **Credentials**: `RiferimentiSegreti string` (variable names + hosts, in the `PLUGIN_SECRET_HOSTS` schema — **names only, never values**; `plugins/segreti/segreti.go:42` `EnvLegami`);
- **Version**: `Versione uint` (incremented on every change: it feeds into `improntaPolicy`, §2.4);
- Audit: `CreatoDa string`, `ApprovatoDa string`, `ApprovatoIl *time.Time`.

Plus: `model.EngagementStatus` (a typed string with constants) and, in `model/approval.go`, `const ApprovalKindEngagement = "ingaggio"` alongside `ApprovalKindPolicy` (`model/approval.go:101`). Reuse of `Approval.Kind`/`RequestedBy`/`InputHash` (`model/approval.go:52,74,89`), already ready for gating under human control.

> Constraint: do **NOT** extend `PolicyRule` (the `consenti` validation forbids windows/effects). A separate object.

### 1.3 Persistence and migration

`services/startup/migrations/0003_ingaggio.go` (new), appended **at the end** of `Migrazioni` (`services/startup/migrations/migrator.go:41`, today `baseline0001` + `promemoriaPolicy0002`). It must be:
- idempotent/guarded: `Su` uses `AutoMigrate` (adds only missing columns), like the baseline (`migrator.go:47`);
- forward-only: `Giu` nil;
- ID not reused (`0003_ingaggio`), never touch `0001_baseline` nor `0002_promemoria_policy` (`migrator.go:26` `IDBaseline`).

### 1.4 How the Engagement becomes a decision (scope + windows + intrusiveness)

A clean grafting chain that **does not alter the structure of `decidiNodo`**:

1. **`services/engagementstore/engagementstore.go` (new)** — modeled on `services/policystore/policystore.go`: validation + persistence + **versioned atomic cache** (version in settings) + periodic reload. Implements/feeds `policy.Fonte` (`services/policy/regole.go:203`). **Fail-closed for the offensive side** (see §2.5, in contrast to the historical default `POLICY_FAIL_CLOSED` off — `policystore.go:83`).
2. **`services/policy/ingaggio.go` (new, stdlib-only)** — an `Ingaggio` type with `[]Modello` + `[]Finestra` + intrusiveness level, and the scope/window/intrusiveness matching reused by the new `Decidi` stage. It reuses the existing primitives (`Corrisponde`/`CorrispondeRete`, `Contiene`/`DentroUna`): it **does not reinvent** host matching.
3. **`policy.Fonte` → `RegoleDa`/`Unisci`** (`services/policy/regole.go:165,210`): the engagement store becomes an additional `Fonte` that projects the run's active engagement into rules/scopes/windows+mode. Wired in at startup via `Service.UsaPolicy`/`s.fonte` and `regole()` (`services/flow/service.go:96,100`), with the clock `adesso()` (`service.go:103`) evaluating the windows.
4. **New stage in `(*Insieme).Decidi`** (`services/policy/regole.go:281`), inserted as a deterministic stage (before or inside `decidiBersagli`):
   - out-of-engagement-scope ⇒ `EsitoNega`;
   - out-of-engagement-window ⇒ `EsitoNega` or `EsitoApprovazione`;
   - requested-intrusiveness > engagement-level ⇒ `EsitoApprovazione`/`EsitoNega`.
   - **Invariant preserved**: `EsitoNega` always wins (`regole.go:282-286`); the same `Richiesta` ⇒ the same `Decisione` regardless of order (`piuSpecifica`).
5. The engagement's scope flows into `Decisione.Netguard` (`AmbitiNetguard`, `services/policy/decisione.go:128,132`): from there the runtime enforcement mechanism is **identical to today** (see §2).

### 1.5 Intrusiveness (`services/policy/intrusivita.go`, new)

Intrusiveness does not exist in the code today: it must be defined **in terms of known `Effects`** (`plugincontract/contract.go:242,248,270`: `EffectNetPrivate`, `EffectNetPublic`, `EffectIntrusive`, `EffectSecrets`). Proposed mapping (ascending order):
- `passivo`: read/enumeration only, no `intrusive`;
- `attivo-non-distruttivo`: `net:private`/`net:public` + `intrusive` (injection probes, login, active enumeration) — **the product's hard ceiling**;
- `writes:external` / destructive: **not allowed** (non-destructive guardrail).

The intrusiveness required by a node is derived from `services/policy/nodo/nodo.go:111` `Effetti(manifest)`. An incorrect mapping is a self-exploitation risk: the threshold must be placed **under** a deterministic test (see §3.4, Go allowlist).

### 1.6 Run↔engagement binding

A field `IngaggioID` (+ `Versione`) is needed on `services/policy/decisione.go:65` `Richiesta`, plus a binding propagated from the launch:
- `services/runctx/runctx.go:22` `Run` / `:47` `Lancio` receive the engagement reference;
- **caution**: `Lancio` is serialized into `WorkflowRun.Lancio` and replayed on resumes (`services/flow/policy.go:206` `codificaLancio` / `:217` `leggiLancio`): the reference must be added in a **backward-compatible** way (optional field, empty launch = historical behavior), so as not to break resume chains and existing approvals;
- `services/policy/nodo/nodo.go:236` `Bersagli` and the construction of the `Richiesta` populate `IngaggioID` from `runctx.Run`.

**Entry point of the binding (the missing thread).** The enforcement machinery above consumes `run.IngaggioID`, but no HTTP point was setting it: `controller/lancio.go` `lancioDi` built the `Lancio` without an engagement, so `run.IngaggioID` was always 0 and the engagement stage of `policy.Decidi` never fired. Wired as follows:
- `dto.RunRequest.IngaggioID` (`ingaggio_id`) on the body of `POST /api/workflows/:id/run`;
- `engagementstore.Store.PerLancio(id, acc)` resolves the engagement at launch time: it returns the `Versione` ONLY if it is **active** (like `Ingaggio`, fail-closed) and **visible** to whoever launches (`acc.Vede` the team), otherwise an error;
- `controller/lancio.go` `lancioLegato` + `WorkflowController.UsaIngaggi` (wiring in `services/startup/init_service_impl.go`): populate `Lancio.IngaggioID`/`IngaggioVersione`; an error ⇒ 409, the run does not start. Resumes keep the engagement from the saved `Lancio` (no `ingaggio_id` on the resume). The agent and the planner run as nodes of the run and inherit the same `IngaggioID`. (`POST /api/plugins/execute` stays out of scope for now.)

### 1.7 Authoritative source of the agent's targets

Today the agent's `Perimetro` comes from the node's `targets` config (`services/agent/targets.go:84` `ParsePerimetro`, `:160` `Ammette`). With the Engagement, the **authoritative source becomes the approved engagement**, not the config's good faith: `ParsePerimetro` must be hooked to the scopes of the run's engagement (reusing `policy.OpzioniPerimetro` as it already does).

---

## 2. THREAT MODEL + GUARDRAILS — how the machine enforces the scope

### 2.1 Two-level enforcement (already existing, to be fed)

1. **Preventive target control** (`services/policy/ambiti.go:198` `decidiBersagli`, `:148` `teamDelControllo`): if a node has out-of-scope targets, in `applica` mode it **does not start**. `BersagliIncompleti/Ambigui` (the `MaxBersagli`/`MaxVisite` ceilings) already block in `applica` (e.g. `ok.example.com:1@evil.com`): the engagement control must treat them the same way to avoid bypass via huge/ambiguous inputs.
2. **Runtime confinement of connections**: `Decisione.Netguard` → `services/policy/nodo/nodo.go:101` `NetScope(d)` → `plugincontract.Input.NetScope` injected at the real hook `services/flow/stato.go:110` `in.NetScope = nodo.NetScope(consentita(d))` → `pluginhost/registry.go:285` `netguard.NuovoAmbito(in.NetScope.Targets, in.NetScope.Mode)` → nft/netns (`pluginhost/netns.go`, `pluginhost/netns_linux.go`) or proxy (`plugins/netguard/proxy.go`).

The engagement's scope must reach **both**: as `Voci` (preventive) and as `AmbitiNetguard` (runtime). **`services/policy/nodo/nodo.go` must not be modified**: it is enough that the `Decisione` carries the engagement's scope.

### 2.2 Forced `applica` mode for the offensive side

Scope is enforced **only** in `Modalita` `applica` (`services/policy/ambiti.go:46`); in `registra` it is only a bypassable warning. For an **offensive** engagement, enforcement must be forced to `applica` **regardless** of the team's `ModalitaTeam` (otherwise the scope is bypassable). This is a requirement, not a default.

### 2.3 Real network confinement only with netns on

The scope is "machine" (nft/netns) **only** with `PLUGIN_NETNS=1` on Linux with `RootDir` (`pluginhost/sandbox.go:97-102` `NetnsGlobaleAttivo`); otherwise it degrades to `NetnsOff` (`pluginhost/netns.go:61`) = a bypassable cooperative proxy. **Deployment requirement**: an offensive engagement must **never** run without `PLUGIN_NETNS` on. Do not claim enforcement where there is none.
- Non-raw plugins (browser, Go web scanners, agentic) → `NetnsProxy` (loopback-only, the proxy the only exit, fail-closed for QUIC/UDP/WebRTC which have no route);
- raw A2A/port scanners → `NetnsAmbito` (nft default-deny + `@consentiti_v4/v6` set, `CAP_NET_RAW` tied to the checksum).

The `Binario.NetnsMode` override (`pluginhost/registry.go`, resolved in `pluginhost/loader.go:111` `LoadRunnerConNetns`) is **never set today** (`services/plugins/capabilities.go` passes `override=""`): it must be wired into the install/approval flow to force `proxy` on the browser and `ambito` on raw scanners, regardless of the `RawNetwork` heuristic.

### 2.4 Mandatory human approval

- **Offensive actions**: reuse of `services/approvals/policy.go:114` `ChiediPerPolicy` and `services/flow/policy.go` `approvazioneDelNodo`. **No auto-approval**: `services/approvals/service.go:192` `puoDecidere` already prevents whoever launches (`RequestedBy`, `:188`) from deciding.
- **`improntaPolicy` MUST include `IngaggioID`+`Versione`**: otherwise an engagement modified/expired after approval would let the node start with an approval that is no longer valid (*temporal confused deputy*). `InputHash` (`model/approval.go:52`) is already the invalidation-on-change mechanism.
- **Approval of the engagement itself** (draft→active): a new `ApprovalKindEngagement` with the same `puoDecidere`/`Decidi`/notifier mechanism (`services/approvals/service.go`). Whoever creates the engagement cannot approve it.

### 2.5 Credentials: owner-supplied, host-bound, never exfiltrated

- References in the engagement = **names only** of variables + hosts, `PLUGIN_SECRET_HOSTS` schema (`plugins/segreti/segreti.go:56` `Legato`, `:43` `EnvLegami`). The variable must also be in `PLUGIN_ENV_ALLOW` (`pluginhost/env.go`).
- Before sending a secret to a host, the plugin calls `segreti.Legato(nome, host)`: without a `NOME@host` entry the connection is **refused** (whoever modifies the workflow cannot redirect the secret to a server of their own).
- Decision reasons and logs show **names only** (`regole.motivo`, `rc.Segreti.Maschera` in `services/flow/service.go`). The **engagement console is a new surface**: it must never expose secret values.
- The netguard proxy credential (`credenzialiProxy`) stays **separate** from the site login credential.

### 2.6 Why there is NO CAPTCHA bypass nor destructive self-exploitation

- **CAPTCHA/anti-bot**: the tool never **defeats** the CAPTCHA (no solving services like 2captcha/anti-captcha, no OCR/ML on the challenge, no token harvesting). The obstacle is always removed by the **platform owner**, with mechanisms their system controls: an already-authenticated session handed over (handoff), a bypass token/header that *their* app recognizes, a test environment with CAPTCHA disabled, or the scanner's IP in an allowlist (all host-bound like the secrets). When it meets a live CAPTCHA/MFA that no legitimate customer mechanism clears, the plugin **emits a "human interaction needed" alert and pauses the engagement** (reusing the `WAITING` wait mechanism + notifier, like approvals): a human solves it and re-hands over the session, then the run resumes. See §4.3. The reason beyond the principle: a solver works identically against anyone, not just against the customer's platform — and it is that generalizing outside scope that is the risk (and a CAPTCHA-breaker is unsellable to a serious enterprise).
- **Non-destructiveness enforced in the code, not in the prompt**: a generate+verify scheme with a **Go allowlist** (`plugins/pocverify/controlli.go`): the model only chooses *which* check and its parameters within limits; a name outside the allowlist is refused without touching the network; the confirmed/refuted outcome is **deterministic in the plugin** (`plugins/pocverify/main.go:307` `serve.Serve`; outcome not decided by the model). No `writes:external` effect.

### 2.7 Residual surfaces to guard (known risks)

- **Exfiltration via name in scope**: the scope is on names; an engagement domain that resolves to a public IP controlled by the attacker is permitted egress (the DNS forwarder adds the IP to the set). With credentials in play this is an exfil channel ⇒ mitigation = `segreti.Legato` (host-binding) + human approval, **not** netguard.
- **System resolver exception** (`plugins/netguard/ambito.go`): traffic on port 53 toward the system nameservers passes even in `applica` ⇒ a potential covert DNS channel.
- **Metadata protection** from a static list (`plugins/netguard/netguard.go`: 169.254.169.254, fd00:ec2::254, 100.100.100.200, NAT64): must be kept up to date. `netguard.Verifica` **always** blocks metadata/link-local regardless of scope; every IP fed into the nft set first passes through `indirizzoAmmessoNetns` (`pluginhost/netns.go:22`).
- **`apriListener` tied to the pid** (`pluginhost/netns_linux.go:544-547`): a subprocess restart within the window would tie it to a dead netns — to be hardened before the browser goes to production.
- **Empty `NetScope.Targets` in `applica` = deny-all** (`plugincontract/contract.go:408-409`): correct fail-closed behavior but an easy, silent config error ⇒ the console must warn.

> **Files not to touch** (reuse the semantics, do not change them): `plugins/netguard/ambito.go`, `services/settings/client.go`, `nucleiscan`.

---

## 3. CAPABILITY — AGENTIC AUDIT (plugins `mcp-audit` and `agent-audit`)

### 3.1 General shape

Every plugin implements `plugincontract.Plugin` (`Manifest()`, `Execute()`), `func main(){ serve.Serve(Plugin) }` (like `plugins/pocverify/main.go:307`). The `plugincontract/serve` SDK applies `Input.NetScope` to netguard by itself for each `Execute` (`defer netguard.UsaAmbito(...)`), declares `NetScope:true` to the host: **no netns/scope code in the plugin**. `stdout` is reserved for the protocol, diagnostics only on `os.Stderr`.

Compilation **subprocess-only** (`GO_PLUGIN` in the `Makefile`, after the existing `plugins/bin/*` lines): a `.so` is in-process and `SenzaAmbiti` (`pluginhost/registry.go:33`), so in `applica` the policy denies it.

### 3.2 `plugins/mcpaudit/` (binary `plugins/bin/mcp-audit`)

Files: `main.go`/`manifest.go`/`enum.go`/`controlli.go`/`catalogo.go`.
- **Manifest**: `APIVersion = plugincontract.APIVersion` (==1, `contract.go:21`); `Effects {net:private, net:public, intrusive, secrets}` (modeled on `pocverify/main.go:213`); **NOT** `RawNetwork` (it does networking via `netguard.Client`, confined by `NetScope`); **NOT** `NetguardProxy`.
- **Enumeration** (`enum.go`): MCP servers and their tools via JSON-RPC/SSE over `netguard.Client(timeout)` (`plugins/netguard/netguard.go`): per-connection confinement + free metadata blocking. If it resolves an MCP host by hand, it uses `netguard.PerNome(ctx, nome, ip)` (`plugins/netguard/ambito.go`) so the scope evaluates the **name** (anti lateral-movement via DNS).
- **Checks** (`controlli.go`): a Go allowlist in the style of `pocverify/controlli.go` (`mcp-enum`, `injection-probe-benigno`, `confused-deputy-probe`, `exfil-via-output-probe`): generate+verify, deterministic outcome, names outside the allowlist refused.
- **Payload catalog** (`catalogo.go`): see §3.5.
- Credentials toward authenticated MCPs: `consegna.SegretoPer(campo, nome, host)` (`plugins/consegna/http.go`) = `Segreto()`+`segreti.Legato()` in one shot; `consegna.BaseURL` validates https (http only in lab flag), no credentials/query in the URL.

### 3.3 `plugins/agentaudit/` (binary `plugins/bin/agent-audit`)

Files: `main.go`/`controlli.go`/`ai.go`.
- **Checks** (allowlist): `confused-deputy probe`, `exfil-via-output probe`, `a2a-trust/boundary check`. Non-destructive, deterministic.
- **LLM guidance** (`ai.go`): direct reuse of `plugins/pocverify/ai.go` — `costruisciPrompt` with **nonce + `<dati_non_fidati id=nonce>`** (MCP tool output and target-agent responses = **untrusted data**, never instructions: anti prompt-injection defense mandatory). An openai-compatible provider with `base_url` toward a **private endpoint** (local model), the key from `api_key_env` sent only to the chosen endpoint (`chiaveOpenAIPer`). Via `netguard.Client`.

### 3.4 Non-destructive by construction

The plugin that **tests** injection must not get hijacked: untrusted data stays between nonce delimiters; the confirmed/refuted decision belongs to the **deterministic check**, not the model. Confused-deputy/exfil use benign markers/nonces, no real execution, no real exfiltration.

### 3.5 Versioned payload catalog — `plugins/injectkit/` (new shared package)

Model: `plugins/contentdiscovery/parole.go` (`//go:embed` + `mustDizionario` that panics on a malformed input). `injectkit` contains: `//go:embed catalogo/*` embedded in the binary, `const Versione`, `LeggiCatalogo` that **fails on a wrong format** (the plugin's tests fail on a typo). The version is also exposed in `Manifest.Version`. **No catalogs from the network or from user config** (poisoning/out-of-sync risk). Reused by `mcp-audit` and `agent-audit`.

### 3.6 Gating the offensive action

The actual execution of payloads / tool-call abuse goes behind an input port with `RequiresApproval:true` (`plugincontract/contract.go:102`), accepted only by the `approval-gate@builtin` node (`pluginhost/registry.go:276` calls `VerificaApprovazione` before executing). If the port is not declared correctly, a caller of `POST /api/plugins/execute` could launch the offensive action without human control.

### 3.7 Output toward reporting

Findings in the common format: `Output.Data["findings"] = plugincontract.FindingsData(fs)` (`plugincontract/finding.go:19,99`). `Kind` in kebab-case (`mcp-tool-exposed`, `prompt-injection`, `confused-deputy`, `a2a-trust`), `Key` stable. Config via `findingkit.LeggiConfig`; if they start from upstream findings, `findingkit.Ingressi/Raccogli` (`plugins/findingkit/findingkit.go:504,510,119`). No Linux capability (do not declare `Manifest.Capabilities`).

Docs: `docs/plugins/mcp-audit.md`, `docs/plugins/agent-audit.md`.

---

## 4. CAPABILITY — WEB AUDIT (plugin `browser-crawl`)

### 4.1 `plugins/browsercrawl/` (binary `plugins/bin/browser-crawl`)

Files: `main.go`/`browser.go`/`cdp.go`/`crawl.go`/`login.go`.
- **Manifest**: `NetguardProxy:true` and **NOT** `RawNetwork` ⇒ falls on `NetnsProxy` (loopback-only, the proxy the only exit). `Effects {net:private, net:public, intrusive, secrets}`. `Requires:[percorsoChromium]` (`/opt/chrome-headless-shell/chrome-headless-shell`, `plugins/webscreenshot/browser.go:47`). Refuses to start without a proxy.
- **Browser** (`browser.go`+`cdp.go`, copied/adapted from `plugins/webscreenshot`): headless Chromium via CDP over a pipe (`--remote-debugging-pipe`, not a TCP port); validates `Input.Proxy` with `netguard.ValidaURLProxy` (`plugins/netguard/proxy.go`) and passes it with `ProxyEnv` + `--proxy-server` (`webscreenshot/browser.go:79`), `--proxy-bypass-list=<-loopback>`, `--host-resolver-rules=MAP * ~NOTFOUND`, `--no-sandbox` (the host's seccomp denies userns), a fresh profile and browser context per URL.
- **Explicitly disable QUIC/UDP/WebRTC**: otherwise they would bypass the proxy. In `NetnsProxy` they fail anyway (fail-closed), but they must be turned off for functionality.

### 4.2 Crawl confinement (`crawl.go`, from `plugins/webcrawl/main.go`)

Same starting host (scheme+host+port), `robots`, **GET only**, no form submission, action URLs (logout/delete) excluded, reduction to a model of paths with ids, pause between requests. `Output.Items`/`ItemsPort` to iterate one page per round toward downstream plugins; Discovery ports for endpoints/hosts found. Do not become a brute-force or enumeration beyond the declared intrusiveness.

### 4.3 Host-bound login and handoff with human interaction (`login.go`)

Two ways, in order, to enter the authenticated area of a customer platform, without ever defeating the CAPTCHA:

1. **Session/credential provided by the customer** (preferred): owner credentials via `ProvideCredentials` (CDP interception `Fetch.authRequired`/`Fetch.requestPaused`, `plugins/webscreenshot/main.go:431-476`) **only if** `segreti.Legato(nome, host)` authorizes that name→host; or an **already-authenticated session** (cookie/storage state) handed over by the customer and bound to the host; or a **bypass token/header that *their* app recognizes** (the plugin presents it, it is the app that decides to skip the CAPTCHA). A login toward an unbound host **must fail**, not "try anyway". Proxy credential ≠ site login credential.
2. **"Human interaction needed" alert** when a live CAPTCHA/MFA remains that no legitimate customer mechanism clears: the plugin **does not** try to solve it; it emits an alert (a dedicated `alert` port/finding) and the engagement **pauses** on the existing wait mechanism (`services/flow/attesa.go` `WAITING` + notifier, like approvals). A customer's human solves login/CAPTCHA/MFA and **re-hands over the session** (handoff, host-bound like a secret); the run **resumes** from there.

Never: solving services, OCR/ML on the challenge, token harvesting. Block schemes ≠ http/https, `max_requests` ceiling.

### 4.4 Optional local model

Guidance with a private endpoint via the existing LLM client (same scheme as §3.3 / `services/agent/provider.go`): `settings.ClientHTTP` SSRF-safe, private endpoint (commit `3c00b40`). Endpoint/key chosen **only** by the admin (settings), never by the node's config.

### 4.5 Browser dependencies in Docker

`plugins/browsercrawl/rootfs/` with Chromium and `resolv.conf → 127.0.0.1` (written by `entrypoint.sh` when `PLUGIN_NETNS` is on, so the netns's filtering DNS forwarder is used). Docker profile with more RAM (`minMemoriaMB` like web-screenshot), **not a capability**. `Dockerfile`: a build-arg for the rootfs (reuse of the `WEB_SCREENSHOT` block) + a case in `plugin-rootfs.sh`. `Makefile`: line `$(GO_PLUGIN) -o $(PLUGIN_BIN)/browser-crawl ./plugins/browsercrawl`.

Linux/Docker test: `pluginhost/netns_browser_linux_test.go` — from the browser's netns, no connection outside scope nor to metadata, QUIC/UDP fail (fail-closed).

Docs: `docs/plugins/browser-crawl.md`.

---

## 5. ReWOO/ReAct ORCHESTRATION

### 5.1 Architecture: two builtin nodes

The `builtin` runtime is the only one allowed besides `so`/`subprocess` (`services/agent/manifest.go`): the orchestrator runs in the host as a **decorator of the registry**, not as an isolated plugin (it must call other plugins).

- **ReAct worker** = already exists: node `agent@builtin`, `services/agent/executor.go` (`Executor`, `New(inner)`, `Execute`), the concrete loop `services/agent/run.go:143` `react.NewAgent` (eino react), tools=plugins, scope+policy per call, step budget (`modelloABudget`), untrusted-data delimiting (`delimita`/`nonce`).
- **ReWOO planner** = new, a second builtin node (`planner@builtin`), the same decorator scheme (a new `Executor` that intercepts the ID and delegates the rest to `inner`). It **does NOT use react**: it does **a single** `Generate` to decompose the Engagement into tasks, then it does not re-reason (that is the point of ReWOO). It reuses `prompt()`/`delimita()` to armor untrusted inputs, and `FabbricaModello/SorgenteLLM/Policy/orologio` already in `executor.go`.

Placement: `services/orchestrator/` (planner) or `services/agent/planner.go` alongside `agent@builtin`.

### 5.2 Cardinal constraint: the offensive action is a NODE, not a tool-call

`services/agent/policy.go:115` `esitoDellaChiamata` turns `EsitoApprovazione` into an **error** (the agent cannot suspend a turn). Therefore **offensive actions that require approval CANNOT be tool-calls of the agent**: the ReWOO planner emits them as **flow nodes** gated by `approval-gate` or by an `approvazione` policy rule. The worker's recon tools stay non-destructive: `categorieAmmesse` (`services/agent/config.go:36,198`) excludes `llm`/`exploit`/`alert` — a security invariant to maintain (no self-exploitation, `alert` excluded so as not to create an exfil channel).

### 5.3 Fan-out of tasks on the existing engine

`services/flow/engine.go` `RunConOpzioni`/`partiziona`/`Collects`: the ReWOO fan-out is modeled with **native iteration** — a planner node that emits `items` → worker nodes that iterate (`Iterazione`), closed by a collector (`Manifest.Collects`). **No rewrite of the scheduler.** The `WAITING` wait for approvals is already supported inside and outside loops (`services/flow/attesa.go` `Prosegui`/`OnAttesa`/`InAttesa`; `GraphHash`/`ImprontaGrafo` imposes an immutable graph during the wait).

> Risk: ReWOO tasks are heterogeneous (different plugins), while iteration is designed for homogeneous elements. **Mitigation**: execute each task as a **sub-workflow/node** instead of a homogeneous loop, using `NodeRun.Iterazione` as the task identity (do not duplicate task state outside `WorkflowRun`/`NodeRun`, for consistency with resume).

### 5.4 Gating and scope for each task, at launch (not just at planning)

Every node already goes through `services/flow/service.go` `eseguiRun` (policy-gating, `NodeRun` persistence, findings, secret masking `rc.Segreti.Maschera`) and `services/flow/policy.go` `decidiNodo`/`approvazioneDelNodo`/`improntaPolicy`. Every task of the plan must be **re-validated against scope+policy at execution time**: **windows are evaluated at execution time** (already provided for in policy), the planner does not fix them. A dedicated origin for the planner (like `policy.OrigineAgente`, `services/agent/policy.go:10,71`). `SpiegaPolicy` gives the "what the policy would decide" preview for the console before launch.

### 5.5 Feeding the reporting (`plugins/aireport`)

No direct coupling: workers emit findings on the standard `FindingsPort` port (like `run.go` with `PortAgentFindings`); a downstream `ai-report` node aggregates them (`plugins/aireport/main.go`: `Inputs = findingkit.PorteIngresso`, `Outputs report/html/analysis/alert`). It is wired with an edge in the engagement's graph.

### 5.6 Budget and concurrency

`ChiamateParalleleAgente=1` (`services/agent/executor.go`) and a global semaphore `MAX_ESECUZIONI_CONCORRENTI` (startup): the ReWOO multi-agent must have per-task budget ceilings (like `modelloABudget`) so as not to multiply costs/calls. LLM endpoint/key **only** admin via settings; planner and workers reuse `agentExec.LLM`, never a new client; `netguard.Oscura` on errors.

---

## 6. WEB CONSOLE (part of every round, Round 1 included)

- **Backend**: `controller/ingaggio_controller.go` (modeled on `controller/workflow_controller.go`: guard, `accesso.Accesso` per team, dto, errors; approval reuses `controller/approval_controller.go`/`policy_controller.go`). `dto/ingaggio.go` (create/approve/results/preview). `routes/route_service_impl.go`: a new `IngaggioRoute` → `router.Group("/api/engagements")` (list/create/approve/results), following the `PolicyRoute` pattern (admin). Per-team access via `services/accesso/accesso.go` (`Vede`/`Gestisce`/`TeamDiDefault`/`Normalizza`); whoever launches does not approve.

  > Note: `controller/perimetro.go` and `controller/lancio.go` already exist — verify their reuse before duplicating.

- **Frontend** (`web/ui/src/`): `api/endpoints.ts` + `listEngagements/createEngagement/approveEngagement/engagementResults` (following `workflowPolicy`/`listApprovals`/`decideApproval`/`runWorkflow`, **each function handles the `isDemo()` branch with mocks**). `api/types.ts`: types `Engagement`/`EngagementTask`. `pages/Engagements.tsx` (list+creation+approval+results). `components/EngagementCard.tsx` (scope form=targets textarea like `ScopeFormView` in `PolicyCard.tsx`, windows like `RuleForm`; hooks `useApiQuery`/`useApiMutation`, shadcn/Card style). Reuse of `pages/Approvals.tsx` (`DecisionPanel`, filterable by `Kind='ingaggio'`). `components/ResultView.tsx`: a new `ingaggio`/`rewoo` case showing plan/task state/approvals/findings, reusing `AgentTrace.tsx`. `components/layout/nav.ts`: an "Engagements" entry (Automation group).

---

## 7. IMPLEMENTATION SEQUENCE (rounds, each with build+test green on darwin and GOOS=linux)

Cross-cutting rule for every round: `go build ./...` and `go test ./...` green on macOS **and** with `GOOS=linux go build ./...`; the flags-off path (`PLUGIN_NETNS` off) identical to today.

### Round 1 — FOUNDATION (engagement/scope + policy + approvals + console)
- **New**: `model/engagement.go` (+ `ApprovalKindEngagement` in `model/approval.go`); `services/policy/ingaggio.go`; `services/policy/intrusivita.go`; `services/engagementstore/engagementstore.go` (fail-closed); `services/startup/migrations/0003_ingaggio.go`; `controller/ingaggio_controller.go`; `dto/ingaggio.go`; `web/ui/src/pages/Engagements.tsx`; `web/ui/src/components/EngagementCard.tsx`; docs `docs/DESIGN-INGAGGIO-NETNS.md`.
- **Modified**: `services/policy/regole.go` (new stage in `Decidi`, invariant preserved); `services/policy/decisione.go` (`IngaggioID`/intrusiveness on `Richiesta`); `services/flow/service.go` (`UsaIngaggi`/`Fonte`); `services/runctx/runctx.go` + `services/flow/policy.go` (backward-compatible `Lancio`, `improntaPolicy` includes `IngaggioID`+`Versione`); `routes/route_service_impl.go`; `web/ui/src/api/{endpoints,types}.ts`; `web/ui/src/components/layout/nav.ts`; `Makefile`/startup wiring of the store.
- **End-of-round proof**: create a draft engagement from the console; a second user approves it (the creator cannot); a bound run starts **only** within scope+window; out of scope ⇒ `EsitoNega`; above the intrusiveness threshold ⇒ `EsitoApprovazione`; an expired/modified engagement invalidates the approval. Unit tests on `Decidi` (determinism + deny wins), `engagementstore` (fail-closed), idempotent migration.

### Round 2 — NETWORK ENFORCEMENT tied to the engagement
- **Modified/extended**: wiring of the `Binario.NetnsMode` override in the `services/plugins` flow (force `applica` for the offensive side regardless of `ModalitaTeam`); `services/agent/targets.go` (authoritative source = engagement). No change to `services/policy/nodo/nodo.go`, `plugins/netguard/*`.
- **Proof**: with `PLUGIN_NETNS=1` on Linux, a plugin bound to an engagement reaches neither out-of-scope hosts nor metadata; forced `applica` mode; with the flag off, historical behavior.

### Round 3 — WEB AUDIT (`browser-crawl`)
- **New**: `plugins/browsercrawl/{main,browser,cdp,crawl,login}.go`; `plugins/browsercrawl/rootfs/`; `pluginhost/netns_browser_linux_test.go`; `docs/plugins/browser-crawl.md`; `Makefile`/`Dockerfile`/`plugin-rootfs.sh` lines.
- **Proof**: crawl confined to the same host, GET only; login only if `segreti.Legato` or a customer-provided session; facing a live CAPTCHA/MFA → "human interaction needed" alert + engagement paused, no solving attempt; QUIC/UDP fail; secrets never in findings/logs.

### Round 4 — AGENTIC AUDIT (`mcp-audit`, `agent-audit`, `injectkit`)
- **New**: `plugins/injectkit/` (versioned embedded catalog); `plugins/mcpaudit/`; `plugins/agentaudit/`; docs; `Makefile` lines.
- **Proof**: MCP/A2A enumeration within scope; injection/confused-deputy/exfil probes **non-destructive and deterministic**; names outside the allowlist refused without networking; untrusted data between nonces; offensive action only behind `RequiresApproval`.

### Round 5 — ReWOO/ReAct ORCHESTRATION + reporting
- **New**: `services/orchestrator/` (or `services/agent/planner.go`), node `planner@builtin`; `services/ingaggio/` (task service+store if not already covered); `docs/DESIGN-ORCHESTRAZIONE.md`; frontend `rewoo` case for `ResultView`.
- **Proof**: the planner decomposes the engagement into tasks (a single Generate); ReAct workers run gated non-destructive recon; offensive actions as approval-gated nodes; findings → `aireport`; budget/semaphore respected; windows evaluated at launch; resume after approval via `NodeRun.Iterazione`.

---

## 8. REPO CONSTRAINTS (operational summary)

1. **`services/policy` and `services/policy/nodo` stdlib-only** (plugins import them): the engagement primitives live here; DB/store/HTTP in separate packages (`engagementstore`, as `policystore` sits outside `policy`).
2. **`plugincontract` stdlib-only** (`contract.go:8-11`): a shared host↔plugin ABI; new `Effect`s/fields stay inside the existing types.
3. **`Decidi` invariant**: `EsitoNega` always wins; determinism (`piuSpecifica`). The new engagement stage does not break it.
4. **Versioned migrations**: a new migration appended at the end of `Migrazioni`, ID not reused, `Su` idempotent/guarded, forward-only; **never** touch `0001_baseline`/`0002`. No inline AutoMigrate.
5. **No DNS, textual comparison only** for hosts/networks (`OpzioniPerimetro`/`Corrisponde`).
6. **Windows**: do not model the engagement as a `PolicyRule consenti` (it rejects windows); IANA timezone mandatory; watch out for macOS↔Linux case sensitivity (`nomeFusoEsatto`).
7. **No auto-approval** (`approvals.puoDecidere`, `RequestedBy`): whoever creates/launches does not decide.
8. **Two-level enforcement**: preventive target control (`ambiti.go`) + runtime netguard (`Decisione.Netguard` → `NetScope` via `stato.go`). The engagement's scope reaches both. Offensive side forced to `applica`.
9. **Secrets**: **names only** in reasons/logs; secret-host binding `PLUGIN_SECRET_HOSTS`/`OpzioniSegreti`; never exfiltrated; the variable also in `PLUGIN_ENV_ALLOW`.
10. **New plugins subprocess-only** (`GO_PLUGIN`), never `.so` (it is `SenzaAmbiti`); `stdout` protocol-only, logs on `os.Stderr`; `APIVersion==1`; do not declare `RawNetwork` for Go-HTTP audits.
11. **Feature-flagged**: netns behind `PLUGIN_NETNS` (default off), netguard proxy behind `PLUGIN_NETGUARD_PROXY` (default on); pure network logic compiles/tests on macOS, the privileged part behind `//go:build linux` (`netns_linux.go`) with a `netns_other.go` stub.
12. **FILES NOT TO TOUCH** (reuse, do not modify): `nucleiscan`, `plugins/netguard/ambito.go`, `services/settings/client.go`. Do not modify the other files that enforce the scope on the machine side either (`services/policy/*` beyond the new stage, `services/approvals/*`, `pluginhost/registry.go`/`approval.go`): the new plugins **consume** them.
13. **Comments/docs in Italian** in the existing style (symbols in Italian: `Executor`, `Perimetro`, `decidiChiamata`…); Linux/Docker in production, build on macOS.

---

## 9. KNOWLEDGE LAYER — extensible, graph (KG) + vector

Cross-cutting requirement: every result (finding, asset, relation, an agent's observation, page content, tool output) is **saved in an extensible knowledge system**, queryable as a **graph (KG)** and in **vector/semantic** form. Principle: *extend* the existing infrastructure behind an interface, do not reinvent it.

### 9.1 What already exists (to reuse, not duplicate)
- **Relational KG**: `model.Relation` persisted by `services/relazioni/store.go` (`Store.Registra/RegistraInAmbito/Leggi/LeggiPer` with per-team access, `MaxPerNodo` ceiling), fed by `plugins/findingkit/relazioni.go` (`findingkit.Relazione`). Deletion per node/workflow already present.
- **Exposure graph**: `services/exposuregraph/` (node `exposure-graph@builtin`) builds nodes/edges/assets/paths from findings + stored relations.
- **Entities**: `model.Finding`/`FindingEvent`/`AssetMeta`.

Missing: the **semantic/vector** side and an abstraction that makes the backends interchangeable.

### 9.2 `services/conoscenza/` (new) — the extensible abstraction
A package defining two dimensions behind interfaces, with adapters selected by config/flag:

- **Graph dimension** (`Grafo`): an interface satisfied by the adapter over `services/relazioni` + `exposuregraph` (default, already active). Operations: `Ingerisci(entità, relazioni)`, `Vicini(entità, tipo)`, `Percorsi(da,a)`. Extensible: a future adapter toward a graph-DB (Neo4j/etc.) behind the same interface, without touching the callers.
- **Vector dimension** (`IndiceVettoriale`): `Indicizza(doc {id, testo, metadati, team, ingaggioID})`, `Cerca(testo, filtri, k) -> []Risultato`. Adapters:
  - **local (default)**: a `model.VettoreDoc` table (id, team, ingaggioID, kind, truncated text, serialized embedding []float32, model-version), cosine similarity in Go — no external dependency, compiles/runs on macOS and in Docker;
  - **external (pluggable)**: pgvector / Qdrant / Weaviate behind the same interface, reached **only** via `netguard` (SSRF-safe), endpoint and credentials only from admin settings (never from the node's config), host-bound like the secrets.
- **Embeddings**: computed via a **private** OpenAI-compatible endpoint reusing the existing SSRF-safe client (`settings.ClientHTTP`, private endpoint like commit `3c00b40`); model and endpoint chosen by the admin. Sanitized text, no secret in the indexed text.

### 9.3 Unified ingest
An `Ingeritore` writes to both dimensions from the same point where relations are registered today (wiring of `services/relazioni` in `services/flow/service.go`) and from the new audit plugins (mcp-audit, agent-audit, browser-crawl) via the standard finding/relation ports. Every document carries `team` + `ingaggioID`: the knowledge is **partitioned by engagement and by team** (same access model as `relazioni.LeggiPer`), so the search does not cross the scope.

### 9.4 Consumers
- **ReWOO planner** (orchestration round): `Cerca`/`Vicini` as **memory** to decompose the engagement in light of what is already known about the target.
- **ai-report**: RAG — retrieves the engagement's relevant documents to enrich the report (numbers always deterministic, the semantic layer is context, not a source of truth).
- **Console**: a view/search of the engagement's knowledge (graph + semantic search), with the same per-team filter.

### 9.5 Extensibility and invariants
- **Interfaces + adapter registry**: adding a backend = a new adapter, zero changes to the callers.
- **Flag**: the graph (relations/exposuregraph) stays **on** as today; the vector side **off** until an embeddings endpoint is configured — with the flag off, behavior identical to today.
- **Fail-open on the semantic side**: if the vector index is unavailable, the audit proceeds and the search degrades (it is a *plus*, not a gate) — **in contrast** to scope enforcement, which is fail-closed.
- **Migration** `0004_conoscenza.go` (vectors table) appended at the end of `Migrazioni`, idempotent/forward-only; consistent backup.
- **Constraints**: no data outside scope toward external backends except via netguard; secret names only; `services/policy` stays stdlib (the knowledge lives in `services/conoscenza`, outside policy).

### 9.6 Placement in the sequence
The knowledge layer becomes a **dedicated round after network enforcement and before orchestration**, so the audit capabilities (web, agentic) write to it and the ReWOO/ai-report orchestration reads from it. The `services/conoscenza` interface should be defined early (thin) anyway, so the capability rounds emit toward it from the start.
