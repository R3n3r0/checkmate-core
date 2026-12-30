# agent

Category `llm`, ID `agent@builtin` (`services/agent`). It is not an installed
plugin: it is a node **built into the host**, built on
[CloudWeGo Eino](https://github.com/cloudwego/eino) (ReAct agent from
`flow/agent/react`, with the `openai` component from `eino-ext`). It talks to
any **OpenAI or compatible** endpoint (OpenAI, OpenRouter, vLLM,
Ollama, LM Studio…), configured from the console under
**Settings → LLM model (agent)** (see [LLM model](#modello-llm)). It
appears in the palette and in `GET /api/plugins` like the others, with the
`builtin` runtime, and cannot be uninstalled.

Why it lives in the host: the agent has to call the other plugins, and a
plugin, isolated in its sandbox, has no access to the registry. The node is a
decorator of the registry: it handles `agent@builtin` itself and passes every
other ID to the registry.

## What it does

It receives an **objective** ("assess the web exposure of example.com") and
pursues it by calling, at its own discretion, the installed plugins that have
been **allowed** to it, only toward the **authorized targets**. On each turn
the model reads the tool outputs and decides whether to call more or to
finish. In the end it produces:

- `report`: a summary written by the model (what it verified,
  the problems with their severity, what it could not verify);
- `result`: the trace of each step;
- the findings of the tools it called, deduplicated by fingerprint, on
  `findings` or on `agent_findings` (see below).

Each allowed plugin becomes an Eino tool: the name comes from the ID
(`tls-check@subprocess` → `tls-check_subprocess`), the description from the
manifest, the parameters from the `config_schema` converted to JSON Schema for
the model. A call runs the plugin with `Input{Config: arguments}` and a
timeout of 2 minutes; `Input.Data` stays empty: the target must be in the
arguments, where it can be verified.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `objective` | text | — | Required, at most 4000 characters. What the agent must assess |
| `allowed_tools` | list of IDs | — | Required, at most 20. IDs of the installed plugins (`name@runtime`), no wildcards. Only the `scan`, `webappscan`, `healthcheck` categories, and only plugins with a target parameter (`host`, `url`, `domain`, `target`, `ip`...). In the console it is a multiple choice among the installed plugins |
| `targets` | text (one entry per line) or list | — | Required. Authorized targets, see below |
| `max_steps` | integer | 8 | Model turns with tools, 1-25. Once the turns run out, one summary call with no tools |
| `max_tool_calls` | integer | 10 | Tool calls, 1-30. Rejected ones count too |
| `timeout_s` | integer | 300 | Maximum time for the whole node, 1-600 seconds |
| `model` | text | the one from settings | Optional: overrides, for this node, the model from Settings → LLM model (default `gpt-4o-mini`). The endpoint and key stay those from the settings |

Unknown fields (for example a `base_url`) make the config invalid: the
endpoint is not chosen per node, otherwise whoever edits a workflow
could send the API key to a server of their own. The old `provider` field
is still accepted empty or `"openai"`, for saved workflows;
`"anthropic"` (which the agent used to support) is rejected with a message that says
to remove the field and configure an OpenAI or compatible endpoint.
The config is checked when the workflow is saved and again at run time:
a tool that is no longer installed makes the node fail instead of vanishing
silently.

### Authorized targets

One entry per line (comma-separated is fine too); lines with `#` are comments.

| Entry | Authorizes |
|---|---|
| `example.com` | only `example.com`, not its subdomains |
| `*.example.com` | the subdomains of `example.com`, not `example.com` |
| `203.0.113.10` | that address (IPv4 or IPv6) |
| `203.0.113.0/24` | the addresses of the network, at most /16 in IPv4 and /112 in IPv6 |

Link-local addresses are not allowed (`169.254.0.0/16`, `fe80::/10`, where the
cloud metadata lives), nor multicast and the unspecified address. The
comparison is textual, **with no DNS**: a name does not authorize the addresses
it resolves to, and an address does not authorize the names that point to it.

For every argument whose name indicates a target (`host`, `url`, `domain`,
`target`, `ip`, `address`, `server`, `resolver`, `sni`, `endpoint`, `asset`,
also in the plural or as a suffix: `smtp_host`, `base_url`), at any
depth, the host is derived: from a URL, from `host:port` or `[v6]:port`, from
an email (the domain counts), from a CIDR network (it must fall inside an
authorized network). If even a single value is outside, the call does not
start; if there is no target at all, likewise. The model receives the
rejection and can correct itself.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| input `data` | any | Optional context from upstream nodes. It reaches the model as untrusted data, truncated to 16 KiB |
| `report` | text | The model's summary (≤ 32 KiB). If the model writes none (timeout, error), a deterministic recap of the steps |
| `result` | agenttrace | The trace, see below |
| `findings` | findings | The findings, only with full coverage |
| `agent_findings` | findings | The findings, when coverage is not full |

The trace (`result`) contains the objective, provider (`openai`), endpoint
(scheme and host) and model, targets,
tools, and for each step: tool, arguments (with the values of the
secret keys replaced by `[redacted]`), targets read, duration, outcome (`ok`,
`error`, `rejected`, `limit`), error, output truncated to 2 KiB, number of
findings, whether the tool looked and the policy decision
(`policy`: `{outcome, rule, reason}`, see [Security](#sicurezza)). Then the counters (turns, calls,
rejected, errors), the stop reason (`completed`, `max_steps`,
`timeout`, `model_error`), the coverage and the warnings. The console shows it
as a list of steps; the host log reports its recap and every rejection.

If the node times out or the provider responds with an error **before**
any call to a tool, the node fails; after that, it finishes with the
outputs gathered up to that point and a warning.

## Findings and ownership

A node that emits the `findings` output becomes the **owner** of the findings
it reports, and the host resolves those it used to report and now does not
(`services/findings`). For a scanner this is correct: if it looked and the
problem is gone, it is resolved. The agent, on the other hand, chooses its
tools every time: if in a run it does not call `http-headers`, the missing
header found the day before would disappear from the output and would be
**resolved without anyone having re-checked it**.

The rule: the agent emits on `findings` only if **coverage is
full**, that is if every tool in `allowed_tools` looked at every exact
entry of `targets` (successful call, `findings` output present, even
empty, and target arguments that point to exactly that entry). Otherwise the
findings go on `agent_findings`, the host does not take them on and does not
resolve anything, and the trace lists the missing tool × target pairs. It
follows that:

- a `*.domain` entry or a network is never covered: with these entries the
  findings always come out on `agent_findings`;
- a tool that does not apply to a target (for example
  `dns-mail` on an IP) makes coverage incomplete: it is best to allow only
  the tools that are needed for those targets;
- a manipulated model may skip calling a tool, and thus make a finding
  missing, but not make it be resolved.

The limit that remains: coverage looks at tool and host, not at the other
arguments. If in a run the model calls `http-exposure` on a different path,
or `port-scan` on fewer ports, the findings not reported can be
resolved. For strict continuous monitoring a deterministic workflow is best;
the agent suits exploration and one-off assessments. `agent_findings` can be
connected to a node that reads findings (for example `markdown-report` or
`finding-filter`); it must not be connected to a node that re-emits them on
`findings`: that node would become their owner and we would be back to the
problem of wrong resolutions.

## Example

Objective "assess the web exposure of example.com", four tools, one
target:

```json
{
  "objective": "valuta l'esposizione web di example.com",
  "allowed_tools": ["tls-check@subprocess", "http-headers@subprocess", "http-exposure@subprocess", "dns-mail@subprocess"],
  "targets": "example.com",
  "max_steps": 8,
  "max_tool_calls": 10,
  "timeout_s": 300
}
```

A typical run: `tls-check` with `{"host":"example.com"}`,
`http-headers` with `{"url":"https://example.com"}`, `http-exposure` with
`{"url":"https://example.com"}`, `dns-mail` with `{"domain":"example.com"}`,
then the summary. Four calls across four tools for a single exact
entry: full coverage, findings on `findings`. If the model were to call
`tls-check` on `www.example.com` the call would be rejected (it is not in
`targets`); if a banner suggested it try `169.254.169.254`, likewise.

```
agent ──report──▶ notify
  └──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Reconnaissance of a network

A network as a target: the agent starts from `port-scan` and decides where to
dig deeper.

```json
{
  "objective": "Individua i servizi esposti nella rete 192.0.2.0/24 e verifica la configurazione di SSH e TLS dove presenti. Non provare credenziali.",
  "allowed_tools": ["port-scan@subprocess", "ssh-audit@subprocess", "tls-check@subprocess"],
  "targets": "192.0.2.0/24",
  "max_steps": 15,
  "max_tool_calls": 25,
  "timeout_s": 600
}
```

Every call must indicate an address inside the network: `port-scan` with
`{"host":"192.0.2.10"}` passes, with `{"host":"198.51.100.1"}` is rejected.
A network is never covered in full, so the findings come out on
`agent_findings`: they connect to a node that reads them without re-emitting them.

```
agent ──agent_findings──▶ markdown-report ──report──▶ notify
  └──report──▶ notify
```

With at most 25 calls the agent does not scan 254 hosts: it chooses. For a
complete, repeatable inventory it is best to use `split` or `csv` with `port-scan`.

### Targeted mail check

Two exact entries, two tools, a model different from the one in the
settings for this node alone:

```json
{
  "objective": "Verifica la sicurezza della posta di example.com: SPF, DMARC, MTA-STS e configurazione del server mail.example.com.",
  "allowed_tools": ["dns-mail@subprocess", "smtp-check@subprocess"],
  "targets": "example.com\nmail.example.com",
  "max_tool_calls": 6,
  "model": "gpt-4o-mini"
}
```

Full coverage requires every tool on every entry: `dns-mail` on
`mail.example.com` and `smtp-check` on `example.com` are usually not needed, and
without those calls the findings come out on `agent_findings`. To have them on
`findings` you split the two checks into two agent nodes, one per entry.

The same three examples appear in the node's detail in the console, with the
button that applies the configuration.

## Limits and costs

- Every turn is one request to the provider with the whole conversation: an
  example like the one above makes 5-6 requests and a few tens of thousands of
  input tokens (the tool outputs, up to 16 KiB each,
  stay in the conversation). For frequently scheduled runs
  a small model is best (the default `gpt-4o-mini`), a local one or a
  deterministic workflow. `max_steps` and `max_tool_calls` are also the cap
  on the spend.
- The model must support the tool calls (function calling) of the OpenAI
  API: with vLLM you need a model and a tool parser
  suited to it, with Ollama a model with tool support.
- Model responses ≤ 4096 tokens per turn; every HTTP request
  to the endpoint has a timeout of 3 minutes, always within `timeout_s`.
- Tool calls are sequential, even if the model asks for
  more than one per turn.
- The report is generated text: it must be verified. The severities stay those
  of the tools.
- The engine's node timeout (`FLOW_NODE_TIMEOUT`, 10 minutes) applies
  regardless.

## Security

The trust boundary is described in [SECURITY.md](../SECURITY.md#nodo-agente-le-tool-call-le-sceglie-un-llm).
In short: the model is considered untrusted. What counts is `allowed_tools`
(no `llm`, no `alert`, no `exploit`, never the agent itself),
`targets` checked on every target argument, the argument schema
with no paths, environment variables, files and credentials, the caps on steps,
calls, time and sizes, and the absence of any administrative
operation (the agent cannot install or uninstall plugins). The
tool outputs reach the model delimited with a nonce, as in
`llm-router`, and the system prompt forbids exploitation.

Every call that passes the `targets` check also goes through
`policy.Decidi`, like an engine node ([DESIGN-POLICY.md](../DESIGN-POLICY.md)
§6, step 4), with the same rules (today those of `PLUGIN_SECRET_TEAMS`,
re-read on every call). The request has the subject of whoever launched the
run (never a broader one), the team and the workflow of the run, the agent node,
the `agente` origin, the tool with its effects, the secrets indicated
in the arguments and, if a rule looks at them, the targets read from the
arguments. A denied call (or one with an outcome the agent does not handle,
such as approval) does not start: the model receives an error with the reason,
delimited like any untrusted data, and the step is `rejected` with
`policy.esito` different from `consenti`; the console marks it "rejected by the
policy". `targets` remains a further narrowing: the policy never widens
what `targets` forbids.

## LLM model

The endpoint, the default model and the API key are set under **Settings →
LLM model (agent)** in the console. Non-administrators see the values
(never the key) read-only; the inspector of an agent node shows which
model and which endpoint it will use.

| Field | Meaning |
|---|---|
| Base URL | OpenAI or compatible endpoint, with the API path: `https://api.openai.com/v1`, `https://openrouter.ai/api/v1`, `http://127.0.0.1:11434/v1` (Ollama), `http://vllm:8000/v1`. Empty = `https://api.openai.com/v1` if there is a key from the console, otherwise the environment |
| Model | Default model of the agent nodes (empty = `gpt-4o-mini`); a node can indicate another in `model` |
| Allow http | Permits `http://` for a local endpoint without TLS, only toward loopback or private networks |
| API key | Optional for a local endpoint. It is replaced or removed; it never comes back, the console only sees `set ••••1234` |

**Test connection** calls `GET {base_url}/models` with the key (no
token consumed) and says whether the endpoint responds, how many models it lists and whether
the chosen model is among them. Errors come back cleaned up (no full
URL, the key replaced by `[redacted]` if the endpoint were to report it).

### API

| Method and path | Who | What |
|---|---|---|
| `GET /api/settings/llm` | every role | `base_url`, `model`, `allow_http`, `api_key_set`, `api_key_hint` (last 4 digits, empty for keys under 12 characters), `updated_at`, `updated_by`, the configuration in use (`effective`: source `ui`/`env`/`none`, endpoint, model, error) and the defaults. **Never the key** |
| `PUT /api/settings/llm` | admin | Body `{base_url, model, allow_http, api_key?}`: `api_key` omitted leaves the saved key, `""` clears it. Unknown fields rejected |
| `POST /api/settings/llm/test` | admin | With no body it tests the configuration in use; with the same body as the PUT it tests those values before saving them (`api_key` omitted = the saved one). It responds `{ok, endpoint, models, model_found, latency_ms, error, warning}` |

Admin means: with SSO the `admin` role; with tokens `ADMIN_TOKEN`, or
`API_TOKEN` if `ADMIN_TOKEN` is not set; with no authentication (only on
loopback) anyone, if there is no `ADMIN_TOKEN`. The changes end up
in the audit log like every request that changes something (without body) and in the
host log (endpoint reduced to scheme and host, model, whether the key was
changed or cleared).

### Endpoint validation

- `https://`; `http://` only with "Allow http" and toward loopback or private
  networks (RFC 1918, ULA `fc00::/7`, CGNAT `100.64.0.0/10`). With a name
  (`http://ollama:11434/v1`) the check is done at connection time,
  on the resolved address: a name that points to a public IP is stopped;
- no credentials in the URL (`user:password@`), query or fragment;
- no link-local and no cloud metadata endpoints.

The HTTP client of the agent and of the test goes through netguard (metadata and
link-local blocked on the resolved IP, even after a DNS rebinding; with
`NETGUARD_BLOCK_PRIVATE=1` also loopback and private networks, so no
local endpoint), ignores `HTTP_PROXY`/`HTTPS_PROXY` and **does not follow
redirects**, so the `Authorization` header does not end up on another host.

### Precedence and environment variables

The agent runs in the host process and reads the **host environment**
(`PLUGIN_ENV_ALLOW` is not involved). Precedence is per block, not per field:

1. if there is a base URL or a key from the console, the base URL and key
   from the console apply (without a base URL, `https://api.openai.com/v1`; without a key,
   no key);
2. otherwise `OPENAI_BASE_URL` (default `https://api.openai.com/v1`; `http`
   allowed only toward loopback or private networks) and `OPENAI_API_KEY`
   (optional with a local endpoint);
3. otherwise the node fails with "no LLM model configured".

This way the environment key never goes to an endpoint chosen from the
console, nor the console key to `OPENAI_BASE_URL`. The console model applies in
both cases; the node model applies above all.
`ANTHROPIC_API_KEY` and `ANTHROPIC_BASE_URL` are no longer needed by the agent (they
are still used by `llm-router` and `llm-triage`).

### Where the API key lives

In the `settings` table of the database, encrypted with AES-256-GCM (random
nonce, ciphertext bound to the setting). The encryption key is:

- `CHECKMATE_SECRET_KEY`, if set: 32 bytes in base64
  (`openssl rand -base64 32`). A malformed key stops startup;
- otherwise the `secret.key` file, generated on the first save of an
  API key with `0600` and `O_EXCL` permissions, and never overwritten. It lives in the
  **data directory**: with SQLite the one of the database file
  (`DB_NAME`, by default the working directory), with MySQL and Postgres the
  working directory; `CHECKMATE_SECRET_KEY_FILE` points to another path.

Without the encryption key (file lost, variable changed) the saved API
key cannot be decrypted: the agent fails with a message that asks to
reset it from the console. It is best to keep `secret.key` out of the
database backups, or to use `CHECKMATE_SECRET_KEY` from a secrets manager.
