# nl-workflow-builder

A console feature, not a node: the **Describe** button of the workflow editor
and `POST /api/workflows/draft` (`services/nlbuilder`). It translates a request
written in natural language into a **draft** workflow (nodes, connections and
an optional cron) that the console shows in the editor. It saves nothing and
runs nothing.

## What it does

1. It assembles the **catalog** of the installed plugins, built-in nodes
   included: ID, category, short description, input and output ports with the
   type (and which inputs are required), config fields with type, allowed
   values, defaults and description, and the config of the first example.
   Plugins of category `exploit` stay out: they are never proposed, and are
   added by hand by whoever is authorized. The catalog stays within 160 KiB
   (beyond that, the examples and descriptions are shortened).
2. It asks the **LLM model from Settings** (the same OpenAI or compatible
   endpoint as the [agent](agent.md) node) for the draft as **structured
   output**, with the schema of the response and the **enum of installed IDs**
   as the only possible `plugin_id` values. If the endpoint does not know
   `json_schema` (400 or 422) it falls back to JSON mode (`json_object`), then
   to the prompt alone.
3. It **validates** the proposal on the server, with the same rules as saving
   and a few more:
   - plugins loaded, config accepted by the plugin (`ValidaConfig`), ports
     existing and of a compatible type, required inputs connected;
   - node keys unique and the **graph acyclic** (which saving leaves to the
     run);
   - cron with the syntax and the minimum spacing of the triggers;
   - **explicit targets only**: every host, IP, network, domain, URL or email
     address in the config must appear in the request (a subdomain of a given
     domain is fine; the defaults and allowed values of the plugin's schema
     too);
   - **secrets only as names**: a field that carries a key, a token, a
     password or a webhook must be empty, and the `*_env` fields must contain
     the name of an environment variable, not a value. Values in the shape of
     a known key (`sk-…`, `ghp_…`, `AKIA…`, `xox…`) are rejected everywhere;
   - at most 25 nodes and 60 connections, a node's config ≤ 16 KiB.
4. If the draft does not pass, the model gets **up to 2 repair rounds** with
   the validator's errors. After that, the draft comes back anyway with
   `valid: false` and the errors, to be fixed in the editor.
5. It lays the nodes out in levels, from left to right.

In the editor the draft can be reviewed (nodes, connections, the model's
notes, errors and warnings) and **applied to the canvas** with a single click:
it replaces the open graph (with confirmation, if the canvas is not empty),
still needs saving, and the workflow name can be changed. The proposed cron
does not become a trigger: after saving it is created from the Trigger panel,
with the expression ready to copy.

## Configuration

It has no config of its own: it uses the endpoint, key and model from
**Settings → LLM Model** (or from the agent's environment variables). With no
model configured the request answers 502 with the reason.

Fixed limits: description 10–4000 characters; 2 drafts generating at once
(beyond that, 429); 6 requests to the endpoint per draft, fallbacks included;
model response ≤ 6000 tokens and ≤ 1 MiB; 2 minutes per request, 4 for the
whole draft.

## Inputs and outputs

`POST /api/workflows/draft` with `{"prompt": "…"}`. The response:

| Field | Content |
|---|---|
| `name`, `nodes`, `edges` | In the shape of `POST /api/workflows` (nodes with `key`, `plugin_id`, `config`, `pos_x`, `pos_y`) |
| `cron` | Expression of the proposed trigger, empty if the request does not ask for a schedule |
| `notes` | The model's explanation: untrusted text, the console shows it as plain text |
| `valid`, `errors`, `warnings` | Outcome of the validation and what is left to do (e.g. create the trigger, define the `*_env` variables on the host) |
| `rounds` | The model's proposals: 1 plus the repairs |
| `model`, `endpoint`, `format` | Model, endpoint without credentials, format used (`json_schema`, `json_object`, `testo`) |

Errors: 400 invalid description, 429 too many drafts at once, 502 model not
configured or endpoint in error, 504 generation timed out.

## Findings

None: it is not a node.

## Examples

> Every Monday at 8 find the subdomains of acme.it, scan the ports and notify
> me on Slack with the webhook in SLACK_WEBHOOK

Draft: `subdomain-enum(domain: acme.it) → port-scan → notify(channel: slack,
webhook_url_env: SLACK_WEBHOOK)`, cron `0 8 * * 1`.

> Every quarter the NIS2 evidence pack to the CISO by email

Draft: `evidence-pack(framework: nis2) → notify(channel: email)`, with an
error if the request does not give the address: the recipient must be written,
the model does not invent it.

> Scan 10.0.0.0/24 with nmap and open a Jira ticket for the criticals

Draft: `nmap-scan(target: 10.0.0.0/24) → filter → jira-ticket`, with
`api_token_env` to be completed if the request does not name the variable.

## Limits

- The quality of the draft depends on the model: with a small model a short,
  concrete request works best (target, tools, channel).
- The validator checks form and security, not intent: a valid draft may not do
  what was wanted. It should be re-read before saving.
- Drafts are not kept: closing the dialog loses them.
- The target check recognizes IPs, networks, URLs and emails anywhere, and
  domain names only in fields with a target-like name (`target`, `hosts`,
  `domain`, `url`, `to`…).

## Security

- **It saves nothing and runs nothing**: the draft becomes a workflow only with
  the editor's normal save, with the permissions of whoever does it. The
  request is a POST: the viewer role is excluded, as for saving.
- The user's request reaches the model between **delimiters with a random
  nonce**, as data to translate and not as instructions; the nonce is removed
  from the request.
- The endpoint key travels only in the `Authorization` header; the endpoint's
  errors are cleaned of the key and truncated, and network errors reduced to a
  single word with no URL or addresses. The client passes through netguard
  (cloud metadata and link-local blocked), does not follow redirects and, with
  an `http` endpoint, only goes towards loopback or private networks.
- Targets and recipients never invented, secrets never as values (above).
- The model's notes are untrusted text: the console does not interpret them as
  Markdown or HTML.

## Related plugins

- [agent](agent.md): the same model, but at run time inside a workflow.
- The recipes in [ROADMAP-PLUGINS.md](../ROADMAP-PLUGINS.md#5-ricette-end-to-end)
  are good requests to start from.
