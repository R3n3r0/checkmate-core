# checkmate — go-va-continuous-scanner

A plugin-based **continuous vulnerability assessment** system, written in Go.

Every capability (port scanning, nmap, reachability, comparison against a
baseline, alarms, notifications, LLM node, data transformations) is a
**plugin**. Plugins compose into **workflows**: n8n-style directed graphs
that you draw in a web console and run on demand or schedule with a cron
expression.

A typical example: `csv` (expected inventory) → `nmap-scan` → `collect` →
`expect` (comparison against the expected set) → `alert` → `notify` (Slack/email/webhook).

> 🔒 By default the API listens **only on `127.0.0.1`** and accepts only
> same-origin requests with a local `Host`, to block CSRF and DNS rebinding.
> Exposing it on the network requires `BIND_ADDR`, `ALLOWED_HOSTS` and
> authentication: `API_TOKEN` or [SSO access](#accesso-con-sso) (OIDC). The
> plugin sandbox still has open issues: see
> [docs/SECURITY.md](SECURITY.md).

## Contents

- [Quick start](#avvio-rapido) — with Docker: [docs/DOCKER.md](DOCKER.md)
- [Configuration](#configurazione)
- [SSO access](#accesso-con-sso)
- [Policy](#policy) — design in [docs/DESIGN-POLICY.md](DESIGN-POLICY.md)
- [Architecture](#architettura)
- [REST API](#api-rest)
- [Findings API](#api-dei-finding)
- [Reports](#report) and [scheduled reports](#report-pianificati)
- [Plugins](#plugin) — full guide in [docs/PLUGINS.md](PLUGINS.md)
- [Plugin development](plugin-dev/README.md) — write, test, package and install a plugin (`go run ./cmd/plugin-new`)
- [Operations](#operatività) — Prometheus metrics, OpenAPI spec, backup and restore: guide in [docs/OPERATIONS.md](OPERATIONS.md)
- [Security](SECURITY.md)
- [Development and testing](#sviluppo-e-test)

## Quick start

With Docker, all plugins included (nmap, nuclei with its templates, trivy) and
the sandbox active: guide in [docs/DOCKER.md](DOCKER.md).

```sh
cp .env.example .env    # imposta API_TOKEN, ADMIN_TOKEN, ALLOWED_HOSTS
docker compose up -d    # http://localhost:8080/
```

From source. Requirements: Go 1.26+. The `.so` runtime works only on Linux/macOS with cgo.
The full sandbox (namespaces, `/proc`, rlimit) requires Linux.

```sh
make build          # host (bin/scanner), plugin d'esempio (plugins/bin), CLI di firma (bin/plugin-sign)
make run            # compila i plugin e avvia l'host su :8080
```

- Web console: <http://localhost:8080/>
- Swagger: <http://localhost:8080/docs/index.html>
- OpenAPI 3.1 spec: <http://localhost:8080/api/openapi.yaml> ([docs/openapi.yaml](openapi.yaml))

On first startup:

- the DB is migrated and seeded with the services catalog;
- the plugins in `plugins/bin` are loaded automatically (development seed).

For plugins that need system tools (e.g. `nmap`) you must prepare the rootfs,
so the tool is not installed on the host:

```sh
make rootfs NAME=nmap-scan CMDS=nmap
```

## Configuration

Environment variables, also read from a `.env` file in the working directory.

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | HTTP port |
| `BIND_ADDR` | `127.0.0.1` | Listen interface. If it is not loopback, `ALLOWED_HOSTS` and authentication are required (`API_TOKEN` or SSO with `OIDC_ISSUER`), otherwise the server does not start |
| `API_TOKEN` | — | If set, `/api/*` requires `Authorization: Bearer <token>`. The console prompts for it on the first 401 response |
| `ADMIN_TOKEN` | — | If set, plugin upload, `install-repo` and uninstall, changes to server settings (the agent's LLM model) and backup (`/api/admin/*`) accept only this token, which is also valid for the rest of the API. It must differ from `API_TOKEN` |
| `METRICS_TOKEN` | — | Token for the Prometheus scrape: it opens only `GET /metrics`, not `/api`. If set, `/metrics` requires it even when the API is open on loopback. It must differ from `API_TOKEN` and `ADMIN_TOKEN` ([metrics](OPERATIONS.md#metriche-prometheus)) |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Names accepted in the `Host` header, comma-separated (`*` disables the check) |
| `OIDC_ISSUER` | — | If set, enables SSO access ([SSO access](#accesso-con-sso)): the OIDC issuer URL, with discovery. Must be `https://` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | — | Client registered on the identity provider. The secret may be absent for a public client (the flow uses PKCE regardless) |
| `OIDC_REDIRECT_URL` | — | Callback URL, `https://<host>/auth/callback`. `http://` only on loopback (development). The host must be in `ALLOWED_HOSTS` |
| `OIDC_SCOPES` | `openid profile email` | Requested scopes, space-separated (`openid` mandatory) |
| `OIDC_ROLES_CLAIM` | `groups` | Claim with the user's groups, in the ID token or the userinfo. Accepts nested paths (`realm_access.roles`) and string claims (`email`, `hd`) |
| `OIDC_ADMIN_GROUPS`, `OIDC_OPERATOR_GROUPS`, `OIDC_VIEWER_GROUPS` | — | Groups (comma-separated) that grant the `admin`, `operator` or `viewer` role; the highest wins. At least one list is mandatory. Anyone in no group gets 403 |
| `OIDC_TEAM_GROUP_PREFIX` | — | Turns on teams: groups with this prefix (`checkmate-team-web` → team `web`) give a person's teams, and a non-admin sees only the workflows and assets of their teams plus the shared ones. See [Teams](#team) |
| `OIDC_ALLOWED_EMAIL_DOMAINS` | — | If set, only users with a verified email in these domains (comma-separated) get in |
| `OIDC_INSECURE_ISSUER` | — | `1` allows an `http://` issuer. **Development only** |
| `SESSION_IDLE` | `8h` | SSO session expiry on inactivity (Go duration) |
| `SESSION_MAX` | `24h` | Maximum SSO session lifetime from login, even while in use |
| `OIDC_REVALIDATE` | `15m` | How often an open session is rechecked with the IdP using the refresh token: role and teams follow today's groups, anyone disabled or removed from the groups loses the session. `off` turns it off. It needs the IdP to issue a refresh token (Entra: scope `offline_access`) |
| `OIDC_POST_LOGOUT_REDIRECT_URL` | origin of `OIDC_REDIRECT_URL` + `/` | Where the IdP sends the browser after logging out there; it must be registered in the IdP client |
| `DB_TYPE` | *(empty → SQLite)* | `MYSQL`, `POSTGRES` or SQLite |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD` | — | MySQL/Postgres connection |
| `DB_NAME` | `checkmate.db` | DB name; with SQLite it is the file (`.db` added if missing) |
| `PLUGIN_DIR` | `plugins/bin` | Plugins loaded at startup (development seed) |
| `PLUGIN_INSTALL_DIR` | `plugins/installed` | Where the API installs uploaded plugins |
| `PLUGIN_KEYS_DIR` | `plugins/keys` | Trusted ed25519 public keys (`*.pub`) |
| `PLUGIN_DEPS_DIR` | `plugins/deps` | Rootfs for the plugins' system dependencies |
| `PLUGIN_CLONE_DIR` | `os.TempDir()` | Working directory for `install-repo` |
| `FILE_STORAGE_TYPE` | `local` | `local` or MinIO/S3 |
| `LOCAL_PATH_STORAGE` | `/app/data/` | Root of local storage |
| `MINIO_ENDPOINT`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, `MINIO_BUCKET`, `USE_SSL` | — | MinIO storage |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL` | — | Providers for the `llm-router` plugin. The OpenAI key is only sent to `OPENAI_BASE_URL` or api.openai.com. The `agent` node uses only `OPENAI_API_KEY` and `OPENAI_BASE_URL`, read from the host environment (without `PLUGIN_ENV_ALLOW`), and only if endpoint and key are not set from the console ([Settings → LLM model](plugins/agent.md#modello-llm)) |
| `CHECKMATE_SECRET_KEY` | — | AES-256 key (32 bytes in base64, `openssl rand -base64 32`) used to encrypt the secrets the console saves (the agent's API key). If missing, on the first secret the server generates `secret.key` (permissions 0600, never overwritten) in the data directory: that of the SQLite database, or the working directory with MySQL and Postgres. It must be preserved: without it, saved secrets cannot be decrypted |
| `RUN_OUTPUT_RETENTION_DAYS` | `30` | After how many days the node output is removed from runs (outcomes, errors, durations and summary remain; findings are not touched). `0` keeps it forever |
| `RUN_OUTPUT_KEEP_LAST` | `20` | The most recent runs of each workflow keep their output even if older |
| `TRIGGER_ASSET_CONCURRENCY` | `4` | How many asset runs run together, for a single trigger firing or a manual execution (1-64) |
| `CHECKMATE_SECRET_KEY_FILE` | `<data>/secret.key` | Alternate path for `secret.key` |
| `CHECKMATE_PUBLIC_URL` | — | The address people use to reach the console (`https://checkmate.example.com`), for the notification links of [approval-gate](plugins/approval-gate.md). Only `https://`, or `http://` on loopback. Without it, links to the console are relative and signed links are unavailable. Link signing uses a key derived from `CHECKMATE_SECRET_KEY` |
| `PLUGIN_SECRET_TEAMS` | — | Binds secrets to teams: comma-separated `NAME@team` (or `NAME@*`) entries. A listed secret is used only by the workflows of the given teams plus the shared ones; an unlisted one is used by all. See [Teams](#team) |
| `PLUGIN_ENV_ALLOW` | — | Environment variables passed to plugins, comma-separated (`NOTIFY_*` for a prefix). Besides these, plugins receive only PATH, HOME, LANG, LC_ALL, TZ and TMPDIR |
| `PLUGIN_UID`, `PLUGIN_GID` | `65534` (nobody) | User the plugins run as in the rootfs. `0` leaves them root, **all of them**: only for tools that require it (e.g. `nmap -O`). Where a network capability is enough (`CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`) it is better to grant it to the single plugin that declares it (`PUT /api/plugins/:id/capabilities`, [05-sandbox](plugin-dev/05-sandbox.md#capability-per-plugin)) |
| `PLUGIN_SECCOMP` | on | `0` turns off the plugins' seccomp filter in the rootfs (mount, namespace, ptrace, kernel modules, bpf, io_uring denied). Linux amd64/arm64 only; elsewhere it must be turned off |
| `PLUGIN_CGROUP_PARENT` | — | Delegated, process-free cgroup v2 directory (e.g. `/sys/fs/cgroup/checkmate/plugins`): each plugin gets a cgroup with `pids.max` there. If set and the cgroup cannot be created, the plugin does not start |
| `PLUGIN_MAX_PIDS` | `256` | `pids.max` of each plugin's cgroup (processes plus threads). Takes effect only with `PLUGIN_CGROUP_PARENT` |
| `PLUGIN_MEMORY_MB`, `PLUGIN_CPU_SECONDS`, `PLUGIN_FILE_SIZE_MB` | `512`, `60`, `1024` | Memory (`RLIMIT_DATA`), CPU seconds per process and maximum file size of each plugin, including the commands it launches; `0` = no limit. nuclei and trivy need more: the Docker image uses `2048`, `600`, `4096` |
| `PLUGIN_ALLOW_UNSANDBOXED` | — | `1` allows untrusted plugins without a rootfs. **Development only** |
| `PLUGIN_ALLOW_LOCAL_REPOS` | — | `1` allows local paths and `file://` in `install-repo`, otherwise only `https://`. Development only |
| `FLOW_NODE_TIMEOUT` | `10m` | Node timeout when whoever launches the workflow sets none (Go duration, `0` disables it) |
| `FLOW_MAX_PARALLEL` | `4` | Nodes of a run that execute a plugin at the same time, loop iterations included (1 to 64; `1` = one node at a time, in topological order) |
| `NETGUARD_BLOCK_PRIVATE` | — | In the network plugins (`http`, `notify`, `reach`, `llm-router`) it also blocks loopback and private networks; it must be allowed in `PLUGIN_ENV_ALLOW` for the plugins. It also applies to the `install-repo` clone. Link-local and cloud metadata are always blocked. netguard ignores `HTTP_PROXY`/`HTTPS_PROXY` |
| `PLUGIN_NETGUARD_PROXY` | on | `0` turns off the netguard proxy the host starts for every execution of plugins that launch external tools (`container-scan`, `iac-scan`, `nuclei-scan`): the tools go back to doing their own networking, with only the plugin's preventive check. Needed where a corporate proxy is mandatory ([05-sandbox.md](plugin-dev/05-sandbox.md)) |
| `DB_SSLMODE` | `prefer` | Postgres sslmode (`require`, `verify-full`, `disable`…) |
| `DB_TLS` | `preferred` | MySQL tls (`true`, `skip-verify`, `false`…) |
| `DB_MAX_OPEN_CONNS` | `25` | maximum open connections to MySQL and Postgres |
| `DB_MAX_IDLE_CONNS` | `10` | idle connections kept in the pool |
| `DB_CONN_MAX_LIFETIME_MIN` | `30` | minutes after which a connection is reopened |
| `AUDIT_MAX_EVENTS` | `100000` | Events kept in the audit log: beyond this, the oldest are deleted |
| `GIN_MODE` | `release` | `debug` for gin's development logs |

Plugin secrets (Slack tokens, SMTP passwords, LLM keys) do not go in the
node config, which contains only the **name** of the environment variable to
read them from. That variable must be allowed in `PLUGIN_ENV_ALLOW`, because
plugins do not inherit the host environment. Example:
`PLUGIN_ENV_ALLOW=NOTIFY_*,ANTHROPIC_API_KEY`.

## SSO access

With `OIDC_ISSUER`, people sign in to the console with their organization
account, through any OpenID Connect identity provider (Keycloak, Entra ID,
Google, Authentik…). The `API_TOKEN` and `ADMIN_TOKEN` tokens remain valid
for automation and for the console ("Use an API token" on the sign-in screen).

The flow is authorization code with PKCE (S256), `state` bound to the browser
by a cookie and `nonce` verified in the ID token. At login the role is decided
from the groups in the `OIDC_ROLES_CLAIM` claim (if absent from the ID token
it is looked up in the userinfo):

| Role | Groups | Can |
|---|---|---|
| `admin` | `OIDC_ADMIN_GROUPS` | everything, including installing and uninstalling plugins and changing server settings (the agent's LLM model) |
| `operator` | `OIDC_OPERATOR_GROUPS` | everything except plugins and server settings |
| `viewer` | `OIDC_VIEWER_GROUPS` | `GET` only |

Anyone in none of the groups gets a 403 with the reason and is not granted a
session. Role and teams are rechecked with the IdP every `OIDC_REVALIDATE`
(15 minutes) with the login's refresh token, encrypted in the database with
the secrets key: a change of groups takes effect from the next recheck, and
anyone disabled at the IdP or removed from all checkmate groups loses the
session. If the IdP does not respond the session stays as it is until the next
round. Without a refresh token (an IdP that does not issue one,
`OIDC_REVALIDATE=off`) role and teams stay as at login, for at most
`SESSION_MAX`. An administrator sees the open sessions and closes them from
Settings → API tokens and sessions (`GET`/`DELETE /api/admin/sessions`).

Sessions:

- live in the `sessions` table, with only the sha256 of the random id, and
  expire after `SESSION_IDLE` of inactivity or `SESSION_MAX` from login;
- the cookie is `__Host-checkmate_session` (`HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`). Users who have signed in at least once are in the
  `users` table (issuer, subject, email, name, role, last login);
- **development**: with `OIDC_REDIRECT_URL` in `http://` on `localhost` or
  `127.0.0.1` (allowed only with `BIND_ADDR` on loopback) the browser would
  not save a `Secure` cookie. The cookie then becomes `checkmate_session`,
  without `Secure` and without the `__Host-` prefix. An `http://` issuer (e.g.
  Keycloak in a container) also requires `OIDC_INSECURE_ISSUER=1`.

The cookie, unlike the Bearer, is attached by the browser on its own. For this
reason a state-changing request made with the session must be declared
same-origin by the browser (`Sec-Fetch-Site: same-origin` or an `Origin` equal
to the host): without either of them it is rejected, on top of the checks that
already apply to everyone (foreign Origins, cross-site or same-site
`Sec-Fetch-Site`, non-JSON body).

Endpoints:

| Method and path | Description |
|---|---|
| `GET /auth/config` | `{"oidc": true\|false}`, public: the console decides whether to show the sign-in screen |
| `GET /auth/login?next=/path` | Redirect to the identity provider; `next` is the local path to return to |
| `GET /auth/callback` | Return from the identity provider: opens the session and sends back to `next` |
| `POST /auth/logout` | Closes the session. Same-origin only. If the IdP offers logout (`end_session_endpoint`) it responds 200 with `logout_url`, where the console sends the browser to close the IdP session too; otherwise 204 |
| `GET /api/me` | `{"user","email","role","auth"}`: `auth` is `oidc`, `token`, `apikey` or `none`, `role` the effective role; with teams also `per_team` and `teams`. 401 if authentication is required |

### Teams

With `OIDC_TEAM_GROUP_PREFIX` the roles apply within a scope. Every workflow
and every asset has a `team` (empty = shared); a person's groups with the
prefix give their teams (lowercase, digits, `-` and `_`, at most 50). Someone
who signs in with SSO and is not admin works by team:

| Resource | Of their team | Shared | Of another team |
|---|---|---|---|
| workflow | sees, runs, edits, deletes, schedules | sees and runs (not if it has findings-report, sla-breaches, evidence-pack, exposure-graph or asset-meta-sync, which read everyone's data) | does not exist (404) |
| run, trigger, node state, versions | like the workflow | readable; triggers and state are managed by the admin | do not exist |
| finding, events, triage, report, dashboard | yes | yes | do not appear |
| approvals | yes | yes | do not appear |
| asset | sees and manages | sees | do not appear |

- A new workflow or asset goes into the single team of whoever creates it;
  with multiple teams one must be chosen (`"team"` in the body, `?team=` on a
  playbook import). Someone working by team does not create shared resources
  or resources of other teams, and does not move theirs to another team.
- With no team carrying the prefix, only what is shared is visible.
- The internal nodes of a team's workflow stay within its scope:
  findings-report, sla-breaches, evidence-pack and exposure-graph read the
  findings (and relations) of the team and the shared ones; asset-meta-sync
  writes only the team's assets and creates new ones in the team; asset
  triggers choose among the team's assets and the shared ones; hosts
  discovered by a run go into the workflow's team; plugins that request asset
  metadata receive only what the team can see.
- Outside teams: `POST /api/plugins/execute` (a plugin outside a workflow has
  no team), the audit log, `/api/metrics` and the pre-asset inventory
  (`/api/hosts`, `/api/services`, `/api/port-enables`) respond 403 to someone
  working by team.
- Admins, `API_TOKEN`, `ADMIN_TOKEN` and the console without authentication
  see everything, as if without teams. Teams are rechecked with the IdP like
  the role (`OIDC_REVALIDATE`).
- Plugin secrets are server environment variables: without anything else, a
  team's workflow can name another team's (the CMDB, the ticketing).
  `PLUGIN_SECRET_TEAMS` binds them to teams (`NETBOX_WEB@web`): before each
  node the host looks at the `*_env` fields of the config and fails the node
  if the secret does not belong to the workflow's team.
- A team's automations use a console API token created for that team (below).

### Console API tokens

Besides `API_TOKEN` and `ADMIN_TOKEN`, an administrator creates from the
console (Settings → API tokens and sessions, or `POST /api/admin/api-keys`) a
token for each automation: name, `operator` or `viewer` role, expiry (1-366
days, default 90) and, if needed, the teams it works within, with the same
scope as a person of those teams. The token (`cmk_…`) is shown only once, the
server keeps its sha256; it is self-revoked (`DELETE /api/admin/api-keys/:id`).
In the audit log it appears as `api-key <name>`. Administrator operations stay
with `ADMIN_TOKEN` and admin people.

An asset's owner (`owner`) stays free text to route notifications; who sees it
is decided by `team`.

A `GET /api/me` with `API_TOKEN` gives `operator`, but without `ADMIN_TOKEN`
`API_TOKEN` can also install plugins and change settings, and the effective
role is `admin`.

With SSO a public bind no longer requires `API_TOKEN`; `ALLOWED_HOSTS` yes.
Example:

```sh
BIND_ADDR=0.0.0.0
ALLOWED_HOSTS=scanner.example.com
OIDC_ISSUER=https://sso.example.com/realms/acme
OIDC_CLIENT_ID=checkmate
OIDC_CLIENT_SECRET=...
OIDC_REDIRECT_URL=https://scanner.example.com/auth/callback
OIDC_ADMIN_GROUPS=checkmate-admin
OIDC_OPERATOR_GROUPS=secops
OIDC_VIEWER_GROUPS=it-staff
```

### Keycloak

- Client: *Client authentication* on, *Standard flow* on, *Valid redirect
  URIs* `https://scanner.example.com/auth/callback`; the secret is in
  *Credentials*.
- Issuer: `https://sso.example.com/realms/<realm>`.
- Groups: in the client's dedicated client scope, a *Group Membership* mapper
  with *Token Claim Name* `groups`, *Add to ID token* on and *Full group path*
  off (otherwise the value is `/checkmate-admin`). The default
  `OIDC_ROLES_CLAIM=groups` is fine.
- As an alternative to groups, realm roles: `OIDC_ROLES_CLAIM=realm_access.roles`,
  with *Add to ID token* (or *Add to userinfo*) on for the *realm roles* mapper.

### Entra ID (Azure AD)

- *App registration* → *Authentication* → *Web* platform, redirect URI
  `https://scanner.example.com/auth/callback`; in *Certificates & secrets* a
  client secret.
- Issuer: `https://login.microsoftonline.com/<tenant-id>/v2.0`;
  `OIDC_CLIENT_ID` is the *Application (client) ID*.
- Groups: *Token configuration* → *Add groups claim* → *Security groups*, ID
  token with *Group ID*. The `groups` claim contains the groups' **Object
  IDs**: `OIDC_ADMIN_GROUPS=3f2a…-…` (GUID, not the name).
- Beyond 200 groups per user Entra omits the claim (*group overage*): in that
  case it is better to use *App roles* (`checkmate-admin`, …) assigned in
  *Enterprise applications*, with `OIDC_ROLES_CLAIM=roles`.

### Google and Authentik

- Google (`OIDC_ISSUER=https://accounts.google.com`) does not put groups in
  the token. The role is assigned by email (`OIDC_ROLES_CLAIM=email`,
  `OIDC_ADMIN_GROUPS=alice@example.com`) or by Workspace domain
  (`OIDC_ROLES_CLAIM=hd`, `OIDC_VIEWER_GROUPS=example.com`), preferably
  together with `OIDC_ALLOWED_EMAIL_DOMAINS=example.com`.
- Authentik: issuer `https://authentik.example.com/application/o/<slug>/`
  (with the trailing `/`, it must match the one from discovery); the `profile`
  scope already carries the `groups` claim.

## Policy

Before every node, and every tool the agent calls, the host asks the policy
whether it may start. The rules are of two kinds:

- those derived from environment variables (today `PLUGIN_SECRET_TEAMS`),
  read-only, with ID `env:…`;
- those an administrator writes with `POST /api/admin/policy/rules` (list with
  `GET`, edit and delete with `PUT`/`DELETE /api/admin/policy/rules/:id`), with
  ID `db:<id>`, in the audit log.

A DB rule denies a node when all its conditions hold: `team` (`*` or a team)
and `except_teams`, and at least one of `effects` (the plugin's effects;
anyone not declaring them counts as `net:public`, `net:private` and
`intrusive`), `secrets` (the variables of the `*_env` fields) and `origins`
(`manuale`, `cron`, `asset-trigger`, `api`, `agente`). Shared workflows are
touched only by a rule with `team: "*"` and `include_shared`. The outcome of
these rules is `nega` or `approvazione` (below); those with `consenti` are the
authorized scopes (further down). Example: no intrusive scans proposed by the
agent.

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"niente invasivi dall AI","team":"*","effects":["intrusive"],"origins":["agente"]}' \
  http://localhost:8080/api/admin/policy/rules
```

A `nega` or `approvazione` rule can apply only in certain hours: `windows` is
a list (at most 20) of `<days> HH:MM-HH:MM <IANA zone>` windows, with the days
`lun`…`dom` (or `mon`…`sun`), ranges `lun-ven`, lists `sab,dom` or `*`. The end
is excluded, `24:00` counts as an end, `22:00-06:00` crosses midnight (the
start day counts). The zone is mandatory, so the rule does not depend on the
machine's one. With `outside_windows: true` the rule instead applies outside
all windows. Example: no intrusive scans during working hours, or only during
the Saturday maintenance.

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"niente invasivi in orario","team":"*","effects":["intrusive"],"windows":["lun-ven 08:00-19:00 Europe/Rome"]}' \
  http://localhost:8080/api/admin/policy/rules
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"invasivi solo in manutenzione","team":"web","effects":["intrusive"],"windows":["sab 22:00-06:00 Europe/Rome"],"outside_windows":true}' \
  http://localhost:8080/api/admin/policy/rules
```

The window is checked at the time the node actually starts, not at launch
time: a run that waits for an approval and continues within hours has the
nodes after the gate denied. A cron trigger that falls within a window fails
the denied nodes, with the reason `(finestra …)`; there is no automatic
deferral, and a node already started does not stop when a window opens.

### Policy approval

With `outcome: "approvazione"` (same conditions as a `nega`, windows
included) the node that meets the rule does not start: the run goes into
waiting (`WAITING`) with a request on the Approvals page and in
`/api/approvals` (`kind: "policy"`, with the rule, loop iteration and who
launched it). It is decided from the console by an operator or admin **who is
not the one who launched the run**: a person does not approve their own
request, nor does an API token, and a launch with `API_TOKEN`/`ADMIN_TOKEN` is
decided by an SSO person or a named API token (never a static token); a launch
from a trigger is decided by anyone with the role. Once approved, the run
continues and the node starts; rejected, or expired after 72 hours, the node
fails with the reason. These requests have no signed links and no notification.

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"rete interna da API","team":"*","effects":["net:private"],"origins":["api","cron"],"outcome":"approvazione"}' \
  http://localhost:8080/api/admin/policy/rules
```

The approval applies to that run, that node, that loop iteration and that
policy request (config and targets): if they change at continuation, it is
asked again, and a resume asks again. At continuation the policy is
re-evaluated: a rule that has been removed starts the node without asking, one
that has become `nega` denies it. A `nega` always wins over an approval, and
so does the target check in `applica`. Within a loop each iteration asks its
own, the loop waits to have them all and at continuation restarts from the
first iteration. The agent cannot wait: a call to a tool that would require an
approval is denied (launch the plugin in a workflow).

Each node's decision (outcome, rule, reason) is in the run.
`GET /api/workflows/:id/policy?origine=manuale` says in advance what the
policy would decide for each node, from the config alone. The rules are in
memory: they apply immediately on the instance that writes them, within 30
seconds on the others.

### Authorized scopes

An **authorized scope** is a rule with `outcome: "consenti"` and `targets`:
the targets that a team's nodes (or the whole company's, with `team: "*"`) may
reach. From 1 to 256 entries among exact names, `*.domain` (the subdomains,
not the domain itself), IP addresses and networks up to /16 (IPv4) and /112
(IPv6); no `*`. A scope has only `team` and `targets`.

Scopes count only if the team has turned the check on with a **mode**: `off`
(as before), `registra` (a node out of scope starts, and the decision in the
run has `solo_registra: true` with the reason it would be denied) or `applica`
(it does not start, with the rule `bersagli:<team>`). The mode of team `*`
applies to teams without one of their own; without a mode the check is off
everywhere.

```sh
# GET /api/admin/policy/modes, PUT e DELETE /api/admin/policy/modes/:team
curl -X PUT -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"mode":"registra"}' http://localhost:8080/api/admin/policy/modes/web
```

The check applies to the nodes of `net:private` plugins (which connect to
hosts chosen by the config or the inputs) of a team's workflows; shared
workflows, written by an administrator, stay out of it. Every target of the
config and the inputs must be within a scope of the team or of `*`: the
comparison is on the text, without DNS, and beyond 1000 targets per node it is
denied (better to split the input). The check on declared targets is
**preventive**: it does not see the connections the plugin decides on its own
(redirects, followed links, hosts discovered during the scan). For those, an
allowed node receives the team's scopes, and **netguard** applies them to
every connection of the plugin, redirects and external-tool proxies included:
in `applica` a connection to a host out of scope is refused (`connessione a X
rifiutata: fuori dagli ambiti autorizzati`, in the log and in the node's
error), in `registra` it starts and ends up in the log. The name is compared
before being resolved; an allowed name that goes to a forbidden address stays
forbidden, and one that goes to a private address (loopback, RFC 1918, CGNAT,
ULA) passes only if the IP or network is also in the scopes. The decision in
the run says `netguard: applica` or `registra`.

No host is ever allowed by default, except the system resolvers on port 53:
the plugins' fixed APIs (NVD, GitHub, the feeds, an LLM), a resolver chosen in
the config and the nameservers the DNS plugins query must go into the scopes.
A plugin that does networking outside netguard (`raw_network` in the manifest:
raw sockets, nmap) in `applica` starts only if all its declared targets are in
the scopes; a `.so` plugin does not receive the scopes and in `applica` does
not start (rule `bersagli:fuori-da-netguard`). A node with no declared targets
is allowed, and the reason says so: its connections are judged by netguard.

Putting it into operation for a team, for example `web`:

1. write the team's scopes:
   ```sh
   curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
     -d '{"name":"domini web","team":"web","outcome":"consenti","targets":["*.web.example.com","203.0.113.0/24"]}' \
     http://localhost:8080/api/admin/policy/rules
   ```
2. put the team in `registra` (above) and let its workflows run for a few days;
3. look at the runs: the nodes with `solo_registra` in the decision say which
   targets would have been denied, and the `netguard: solo registra:
   connessione a X fuori dagli ambiti autorizzati` lines in the log say which
   hosts the plugins actually connect to (the fixed APIs included); widen the
   scopes or fix the workflows, and check the workflows with
   `GET /api/workflows/:id/policy` (the prediction sees only the config's
   targets: inputs are checked at launch);
4. when none appear anymore, move the team to `applica`.

For the whole company: scopes with `team: "*"` and the mode of `*`, keeping
not-yet-ready teams in `off` with a rule of their own.

## Architecture

```
main.go                  avvio, shutdown graceful
config/                  connessione DB (SQLite/MySQL/Postgres via GORM)
routes/                  route Gin + console web embedded + Swagger
middleware/              controlli d'accesso: token, sessioni e ruoli, Host, Origin, Content-Type
controller/  dto/        handler HTTP e payload
model/  repository/      entità GORM e accesso ai dati
services/
  startup/               migrate, seed, wiring di route e plugin
  flow/                  engine DAG, servizio workflow, scheduler cron
  findings/              finding persistiti, storia, export CSV, riepilogo
  audit/                 audit log delle richieste che modificano lo stato
  auth/                  accesso con SSO (OIDC), utenti e sessioni
  plugins/               registry installabile: install, trust, firma, install da repo git
  file_manager/          storage locale o MinIO
  git_service/           clone (go-git)
plugincontract/          contratto host↔plugin (solo stdlib) + helper `serve` per i subprocess
pluginhost/              runtime dei plugin: .so in-process e subprocess sandboxato
plugins/                 i plugin inclusi (vedi docs/PLUGINS.md)
cmd/plugin-sign/         CLI keygen/firma ed25519
cmd/plugin-new/          generatore dello scheletro di un plugin
scripts/plugin-rootfs.sh prepara il rootfs con i comandi e le librerie richieste da un plugin
web/ui/                  sorgente della console (Vite + React); build in web/dist, servita via go:embed
test/                    test di integrazione dell'API
```

### Plugins and runtime

Every plugin implements `plugincontract.Plugin`:

- `Manifest()` declares name, version, category, typed input/output ports,
  the config JSON Schema (from which the GUI generates the form), the shape of
  the results (table, text, severity…) and the required system commands;
- `Execute(ctx, Input)` receives the config and the data from the upstream nodes.

There are two runtimes:

- **`.so` (in-process)**: fast, but the code runs in the host process. It is
  allowed **only** with `trust=trusted`, which requires an ed25519 signature
  verified with a key in `PLUGIN_KEYS_DIR`.
- **subprocess**: the plugin is a separate executable that speaks JSON over
  stdio. It runs in a dedicated process group, with timeout and rlimit. If it
  declares `Requires`, it runs chrooted on its own rootfs; on Linux also in
  mount/PID/IPC/UTS namespaces, with a private `/proc`. It is the runtime for
  untrusted plugins.
  - In the rootfs the plugin loses its privileges: it runs as `nobody`,
    without capabilities and with `no_new_privs`.
  - In no case does it inherit the host environment.
  - An untrusted plugin installed via the API must have a rootfs, otherwise it
    is rejected. For a static binary a base rootfs is enough:
    `make rootfs NAME=base`.

Plugins can be installed in three ways:

- by uploading the binary (`POST /api/plugins/install`);
- by giving a git repository, which the host clones and builds
  (`POST /api/plugins/install-repo`);
- in development, by putting them in `PLUGIN_DIR`.

### Workflows

A workflow is a set of **nodes** (plugin instances with their config) and
**edges** (output port → input port). The engine (`services/flow`) proceeds as
follows:

- it validates the graph: no cycles, compatible port types (`any` is the
  wildcard), `required` ports connected;
- it orders the nodes topologically and executes each one, passing along the
  edges the outputs of the upstream nodes;
- it does not activate a node if it receives no data (e.g. a `filter` that
  blocks, an `llm-router` that picks a branch);
- if a plugin returns `Items` (e.g. `csv`, `split`), it runs the downstream
  subgraph **once per element**;
- it runs the nodes with `Collects` (e.g. `collect`) only once, at the end,
  receiving the list of results from all iterations;
- it runs independent branches and loop iterations **in parallel**, at most
  `FLOW_MAX_PARALLEL` plugins at a time per run. Each node starts when the
  upstream nodes have finished; a subprocess plugin still serves one call at a
  time, and the others wait their turn without consuming the node's timeout.
  The per-node outcome stays in topological order, the iterations in element
  order;
- if a node fails outside a loop nothing more starts: the nodes already
  running on other branches finish and their outcome is saved. Within a loop
  the error stops only that iteration.

Each execution is saved as a **run**, with the state and outcome of each node.
The outcomes of nodes outside loops are saved as they go, during the run.

A run left `RUNNING` or `PENDING` when the server shuts down is no longer in
progress: at startup it is marked `FAILED` with the error "interrotto dal
riavvio del server". A failed run, even like this, can be **resumed**
(`POST /runs/:runId/resume`, "Riprendi" in the console): a new run is born,
with `resumed_from` pointing to the old one, which reuses the output of the
successful nodes (`reused: true` in the node outcome) and reruns the failed
nodes, those that never started and everything downstream of a rerun node. The
rules:

- only `FAILED` runs, and only if the graph is still that of the run: the run
  saves a fingerprint of nodes (ID, plugin, config) and edges, and if the
  workflow has changed the resume responds `409`. Node name and position do
  not count;
- a loop is reused only whole, if in the resumed run it had reached the end
  without errors; otherwise all its iterations restart;
- the reused outputs count as seen for findings, but they are not a new check:
  a reused node never resolves its findings;
- resume is manual only: cron always launches complete runs.

A run can also stop **waiting** (`WAITING`) on an
[approval-gate](plugins/approval-gate.md) node: the request goes to the
Approvals page (and, with `notify`, to Slack, Teams or email), the rest of the
run that does not depend on the gate finishes, and the run stays `WAITING`
even after a restart. When a person approves or rejects, **the same run**
restarts with the resume rules (what does not depend on the gate is reused) and
finishes. An undecided request expires after `timeout_hours`. A `WAITING` run
is not resumed by hand: it continues on its own.
#### Parameters

A workflow should not have the target written into the nodes. It declares its
**parameters** (`params`: `name`, `type` `string` or `list`, `required`,
`default`, `title`, `description`) and the nodes use them in the config as
`{{params.<name>}}`:

```json
{"name": "Web esterno",
 "params": [{"name": "domain", "type": "string", "required": true},
            {"name": "url", "type": "string", "required": true}],
 "nodes": [{"key": "tls", "name": "TLS", "plugin_id": "tls-deep@subprocess",
            "config": {"host": "{{params.domain}}"}},
           {"key": "zap", "name": "ZAP", "plugin_id": "zap-baseline@subprocess",
            "config": {"target": "{{params.url}}", "spider_minutes": 2}}]}
```

The values come from the run (`POST /workflows/:id/run` with
`{"params": {"domain": "example.com", "url": "https://www.example.com/"}}`, or
the "Esegui" form in the console) or from the trigger, and the run saves them
(`params` in the run). The rules:

- a field that is only the placeholder takes the value as is: a list stays a
  list, and as an element of a list it flattens
  (`"hosts": ["a.example", "{{params.altri}}"]`). Inside a longer text
  (`"https://{{params.domain}}/"`) the placeholder is substituted with the
  text, and there a list is not allowed;
- an optional parameter with no value removes the field that is only its
  placeholder, so the plugin uses its default;
- the substitution works on the already-parsed JSON: a value cannot add fields
  to the config. Plugins check the values as they would check them written by
  hand (scope, netguard, config schema);
- wrong values (a name the workflow does not declare, a missing required one,
  a text over 2048 bytes or with control characters, a list over 1000
  elements) respond `400` and the run does not start; a node that uses an
  undeclared parameter causes the workflow to be rejected;
- a resume runs with the values of the resumed run.

**Scope.** A run's values give its fingerprint (`scope`). Findings, persistent
node state and relations are separate by scope: the run on `b.example` does
not resolve the findings of `a.example`, and the node that remembers already
seen certificates remembers one list per domain. An empty value does not
count, so adding an optional parameter without a default does not change the
scope of runs already done.

A parameter with `"target": true` (in the console: *Identifica il bersaglio*)
says what the run runs on. If the workflow has at least one, the scope comes
only from the targets: changing an option or the default of a threshold does
not split the findings. Without any target all values count. Before the
fingerprint the values are normalized: host and scheme lowercased, without the
trailing dot or the default port (`HTTPS://A.example:443` and
`https://a.example/` are the same target), lists without duplicates and
ordered; a URL's path and query and the free texts stay as they are. The
values reach the plugins as they were written. When the rule changes (a
parameter becomes a target, or at startup after an update) the scopes of the
saved runs are recomputed and findings, state and relations move to the new
one: open findings stay as they are.

#### Triggers

**Cron triggers** (robfig/cron v3) launch the periodic runs, with these limits:

- at most once a minute;
- at most 10 triggers per workflow;
- if the previous run is still in progress, the tick is skipped;
- a run lasts at most 1 hour;
- disabled workflows do not start from cron.

A trigger carries the parameter values for its runs
(`{"cron_expr": "@daily", "params": {"domain": "example.com"}}`): the same
workflow can have one trigger per target. Or it runs **on assets**: with
`"assets": {"param": "domain", "tag": "web", "criticality": "high"}` each
firing launches a run for every **confirmed** asset with that tag and that
minimum criticality (empty = any), with the asset's host in the parameter
`param` (of type `string`, which must not also be among the `params`). Each
firing takes at most 200 assets, starting from those the trigger has never
scanned or has scanned longest ago, then from the most critical ones: assets
beyond the limit come at the next firing, in turn. The runs run a few at a
time (`TRIGGER_ASSET_CONCURRENCY`, default 4). Before each run it is rechecked
that the trigger exists, that the workflow is enabled and that the asset is
still confirmed: deleting the trigger also stops the queued runs, and
excluding an asset removes it from the round in progress. The values are
checked at trigger creation and again at each firing: if in the meantime the
workflow has changed and they no longer fit, the run does not start and the
log says why. A run launched by a trigger has a `trigger_id`.

The same round is launched by hand, without a trigger: `POST
/workflows/:id/run-assets` with `{"params": {...}, "assets": {"param":
"host", "tag": "web"}}` responds immediately (`202`, with the chosen hosts)
and the runs run in the background; `DELETE /workflows/:id/run-assets` stops
it. From the console it is the "Sugli asset" choice of the Run dialog.

**Multiple instances.** Several servers can share the same database (Postgres
or MySQL; not SQLite, which is a local file). Each instance has all the
triggers in its cron, realigned to the database every 30 seconds (triggers
created or deleted by another instance), and at each firing the runs are
launched by a single instance: the one that takes the trigger's turn in the
database. Whoever holds it renews it while the runs run; an instance that dies
releases it after at most two minutes. The same firing does not start twice
even with slightly different clocks.

#### Results, comparison and run cleanup

At the end of a run the host collects the output of **every** successful node
on its own, including nodes with nothing downstream: findings go into the
findings history (deduplicated, with their lifecycle), the hosts from the
discovery ports into the assets, the relations into the graph, the node state
for the next run. The other ports stay in the run's archive.

The run **summary** is the aggregate of all nodes: findings by severity and
host, what the run changed in the history (new, resolved, changed, reopened),
nodes by outcome, discovered assets. It is saved at the end of the run and is
in the run history and in `GET /runs/:runId/summary`, which also gives the
list of the run's findings with the node that found them. In the console it is
the run page. The `run_id` filter of `GET /findings` (and of host, export and
report) keeps only the findings that run found, as long as the run has its
output.

`GET /runs/compare?base=&target=` sets two runs against each other: findings
that appeared, disappeared and changed (recognized by the fingerprint) and the
nodes side by side with outcome, duration and findings. From the console:
select two runs in the history and Compare.

The nodes' full output is kept for `RUN_OUTPUT_RETENTION_DAYS` days (30), and
always for the last `RUN_OUTPUT_KEEP_LAST` runs of each workflow (20); then a
cleanup every 6 hours removes it, leaving runs, outcomes, errors, durations
and summary. A pruned run cannot be resumed or compared. Findings are not
touched.

#### Playbooks: export, import and versions

A workflow with its parameters is a reusable playbook. `GET
/workflows/:id/export` downloads it as a JSON file (`format`
`checkmate.workflow/v1`: name, parameters, nodes and edges, without IDs,
triggers, runs, state or findings; the nodes' config names the environment
variables of the secrets, never their values). `POST /workflows/import`
creates it on another instance, with the same validation as create: playbooks
are kept in git and carried between environments. From the console: Export in
the editor, Import in the workflow list.

Every create, update and restore saves a **version** with who did it (as in
the audit log); the last 50 per workflow are kept. `GET
/workflows/:id/revisions` lists them, `POST
/workflows/:id/revisions/:version/restore` brings the workflow back as it was
and saves a new version: the nodes that are still there keep their ID, so
findings and state. In the console it is the editor's Versions panel.

In the editor a workflow with overlapping nodes (created via API without
positions) lays itself out in layers; Reorder redoes it on demand. If the
workflow has parameters, a **Parameters** node on the left shows them
connected, with dashed arcs, to the nodes that use them: a node that takes the
target from the parameters is not disconnected. The node and arcs exist only
in the view and are not saved.

## REST API

Prefix `/api`. The interactive OpenAPI documentation is at `/docs`.

Access rules (`middleware/guard.go`):

- bodies must be `application/json`; `multipart/form-data` is allowed only on
  `/plugins/install`;
- requests the browser marks as cross-origin are rejected;
- with `API_TOKEN` the `Authorization: Bearer <token>` header is required;
- with SSO the session cookie is also valid, with the roles and checks
  described in [SSO access](#accesso-con-sso).

| Method and path | Description |
|---|---|
| `GET/POST /hosts`, `GET/PUT/DELETE /hosts/:id` | Host inventory (list with filters, sorting, pagination) |
| `GET/POST /services`, `GET/PUT/DELETE /services/:id` | Services catalog |
| `GET/POST /port-enables`, `GET/PUT/DELETE /port-enables/:id` | Expected ports per host/service |
| `GET/POST /assets`, `GET/PUT/DELETE /assets/:id` | Owner, tags and criticality of the findings' hosts ([Assets](#asset-proprietario-tag-e-criticità)) |
| `GET /plugins` | Loaded plugins, with their manifest |
| `POST /plugins/execute` | Runs a single plugin: `{id, config, data, timeout_ms}` |
| `POST /plugins/install` | Multipart upload of the binary (`runtime`, `trust`, `signature`, `rootfs`) |
| `POST /plugins/install-repo` | `{repo_url, tag \| branch, sub_path, rootfs}`: clone, build, install |
| `DELETE /plugins/:id` | Uninstalls |
| `GET/PUT /plugins/:id/capabilities` | The Linux capabilities the plugin requests and those granted; the PUT (`{"granted": [...]}`, admin only) grants them and reloads the plugin. See [05-sandbox](plugin-dev/05-sandbox.md#capability-per-plugin) |
| `GET/POST /workflows`, `GET/PUT/DELETE /workflows/:id` | Workflow CRUD (see below for node IDs in the PUT) |
| `PUT /workflows/:id/enabled` | `{"enabled": bool}`: changes only the flag, without touching nodes, edges and triggers |
| `POST /workflows/:id/run` | Synchronous execution; optional body `{"params": {...}}` with the [parameter](#parametri) values |
| `POST /workflows/:id/run-assets`, `DELETE /workflows/:id/run-assets` | One run per confirmed asset, in the background (`{params, assets}`, `202`), and its stop: see [Triggers](#trigger) |
| `GET /workflows/:id/export`, `POST /workflows/import` | Playbook: export and import of a workflow, see [Playbooks](#playbook-export-import-e-versioni) |
| `GET /workflows/:id/revisions[/:version]`, `POST /workflows/:id/revisions/:version/restore` | Workflow versions and restore |
| `GET /runs/:runId/summary` | Run summary: the findings of all nodes put together, what the run changed in the history, nodes by outcome, hosts; and the run's findings as long as the output exists |
| `GET /runs/compare?base=&target=` | Comparison between two runs: findings that appeared, disappeared, changed and nodes side by side |
| `GET /workflows/:id/runs?limit=&before=`, `GET /runs/:runId` | Paged run history (200 by default, at most 1000; `before` is the ID of the last one received) and a run's outcome (one in progress shows the nodes already finished) |
| `POST /runs/:runId/resume` | Resumes a failed or interrupted run: a new run with `resumed_from`, successful nodes reused (`reused`). `409` if the run has not failed or if the graph has changed |
| `GET /approvals`, `GET /approvals/:id`, `POST /approvals/:id/decision` | `approval-gate` approval requests (`WAITING` runs): list, detail, decision `{decision: approve\|reject, comment}` with the request's role |
| `POST /approval-links/inspect`, `POST /approval-links/decide` | Signed approval links, **without login**: `{token, comment}` |
| `GET/POST /workflows/:id/triggers`, `DELETE /triggers/:triggerId` | Cron triggers (`{cron_expr, params, assets}`, see [Triggers](#trigger)) |
| `GET /findings…`, `GET /dashboard/summary` | Findings and summary: see [Findings API](#api-dei-finding) |
| `GET /reports/findings.pdf`, `GET /reports/findings.html` | Findings reports: see [Reports](#report) |
| `GET /metrics` (also outside `/api`) | Metrics in Prometheus format: see [docs/OPERATIONS.md](OPERATIONS.md#metriche-prometheus) |
| `GET /audit?page=&size=` | Audit log, most recent first |
| `GET /admin/backup?runs=&audit=` | Database backup (JSON Lines gzip), administrator only and always in the audit log: see [Backup and restore](OPERATIONS.md#backup-e-ripristino) |
| `GET /openapi.yaml` | The API's OpenAPI 3.1 spec ([docs/openapi.yaml](openapi.yaml)) |
| `GET /health` (outside `/api`) | `{"status":"ok","db":"ok"}`, 503 if the DB does not respond |

`/health` does not ask for the token, so probes use it, but the `Host` header
check applies there too: a probe that calls by IP must have that name in
`ALLOWED_HOSTS`. The metrics are at `GET /metrics`, outside `/api` where
Prometheus looks for them, and protected: they require `METRICS_TOKEN` (which
opens only them), `API_TOKEN` or `ADMIN_TOKEN` as Bearer. The same ones stay
at `GET /api/metrics` with the `/api` rules. There are finished runs and their
duration, node executions per plugin, plugin sandbox failures, HTTP requests
per route template, open findings by severity: the list is in
[docs/OPERATIONS.md](OPERATIONS.md#metriche-prometheus).

Every POST, PUT, PATCH and DELETE on `/api` ends up in the audit log, even
when it is rejected (401, 403, 415), and so does every request to
`/api/admin/*`, GETs included (the backup). Saved are the instant, method,
path, response status, role (`admin`, `operator` or `anonymous` inferred from
the token; for SSO sessions the user's role, `viewer` too), the SSO user
(email, or subject if missing; field `user` in `GET /api/audit`), the client
address and the ID in the path. The token and the body are not saved.

Example of creating a workflow:

```json
POST /api/workflows
{
  "name": "porte web",
  "nodes": [
    {"key": "scan",  "name": "Scan",  "plugin_id": "port-scan@subprocess",
     "config": {"host": "example.com", "ports": "web"}},
    {"key": "rep",   "name": "Report","plugin_id": "port-report@subprocess"}
  ],
  "edges": [
    {"from_key": "scan", "from_port": "open_ports", "to_key": "rep", "to_port": "open_ports"}
  ]
}
```

The exact names of each plugin's ports and config fields are read from
`GET /api/plugins`.

The `PUT /workflows/:id` always receives the complete graph. A node can carry
the `id` it has in the GET response: if the workflow has that node with the
same `plugin_id`, it is updated in place and keeps its ID, so the run history
and findings stay tied to it. Nodes without an `id` (or with an unknown,
repeated ID or one with a different plugin) are created, those that no longer
appear are deleted; the edges are always recreated. A client that sends no IDs
gets the topology recreated in bulk, as before. The response lists the nodes
in the order of the request. The console sends the ID of the already-saved
nodes.

## Findings API

The plugins that find something (an open port, a CVE, an expiring certificate)
put it in the `findings` output, in the format of `plugincontract.Finding`
(see [docs/PLUGINS.md](PLUGINS.md)). At the end of a run, manual or cron, the
host collects them from all the nodes and saves them.

| Method and path | Description |
|---|---|
| `GET /findings` | List: `{"items":[…],"total":N}`, most severe and most recently seen first |
| `GET /findings/:id` | A finding with `events`, its history most recent first |
| `GET /findings/events?workflow_id=&since=&limit=` | Latest events, most recent first. `since` in RFC3339, `limit` default 100, at most 1000 |
| `GET /findings/export.csv` | The same filters as the list, in CSV, at most 50000 rows; at the end the columns `host`, `owner`, `tags` (space-separated) and `criticality` |
| `GET /findings/trend?days=` | Trend: for each day from `days` days ago to today (default 30, over 365 counts as 365), the open ones at the end of the day by severity, `{"days","generated_at","points":[{date, by_severity, total}],"approximation"}`. The list filters apply except `status` and `overdue`. The past is reconstructed from `first_seen` and `resolved_at`: a finding resolved and then reopened shows as open even in the period when it was resolved, and counts with the current severity. The Dashboard shows its chart |
| `GET /findings/hosts` | The findings grouped by host, with the same filters as the list: `{"items":[{host, open, max_severity, by_severity, endpoints, endpoints_total, last_seen, asset_id, owner, tags, criticality}],"total":N}`, by maximum severity and then by number of findings. `endpoints` are the host's assets (at most 20), empty `host` is the group of findings without a host. Paged with `page` and `size` (at most 500) |
| `GET /dashboard/summary` | Open by severity; `assets` and `finding_hosts`, the distinct hosts with open findings, and `endpoints`, the distinct assets; new and resolved in the last 24 hours; `top_assets`, the 10 most at-risk hosts, first by the host's criticality (see [Assets](#asset-proprietario-tag-e-criticità)) and then by severity (`asset` is the host, `endpoints` how many assets it has, with `owner`, `tags` and `criticality`); the last 10 runs; `hosts` (the inventory hosts), workflows and plugins |

List and export filters:

- `status`: `open` (default), `resolved` or `all`;
- `severity`: minimum severity (`info`, `low`, `medium`, `high`, `critical`);
- `asset`, `kind`, `workflow_id`: exact value;
- `host`: exact host, `-` for findings without a host;
- `search`: text searched, case-insensitive, in title, asset and key;
- `tag`: an exact host tag; `owner`: the exact host owner, `-` for hosts
  without one; `criticality`: minimum host criticality (`low`, `medium`,
  `high`, `critical`), `-` for hosts without one (see
  [Assets](#asset-proprietario-tag-e-criticità));
- `page` (from 1) and `size` (default 50, at most 500), only for the list.

The same filters apply to the reports (`/reports/findings.pdf` and `.html`),
which show owner, criticality and tags in the host table and in each group's
header.

A finding has these fields: `id`, `fingerprint`, `workflow_id`, `asset`,
`host`, `kind`, `key`, `severity`, `title`, `detail`, `port`, `protocol`,
`evidence` (object), `references` (list), `status`, `first_seen`, `last_seen`,
`resolved_at`, `last_run_id`, and its host's metadata at read time: `owner`,
`tags` (list, never null), `criticality` (empty if the host has none). An event
has `id`, `finding_id`, `workflow_id`, `run_id`, `type`, `severity`, `asset`,
`title`, `created_at`.

`host` is the asset's machine, computed at ingest: `127.0.0.1`,
`http://127.0.0.1:18765` and `http://127.0.0.1:18765/` are three assets (three
distinct findings) but one single host. It serves to group (console,
dashboard, PDF/HTML report, which group by host showing each finding's asset)
and does not enter the fingerprint. Assets that are not a host (`workflow`, a
`CVE-…` identifier) have an empty host and appear under "—". Findings saved
before the column get the host at startup.

### Assets: owner, tags and criticality

The findings' hosts can be given metadata: who is responsible for them
(`owner`, free text: a team or a person), `tags` to classify them, a
`criticality` (`low`, `medium`, `high`, `critical` or empty) and `notes`. They
live in a separate table (`asset_meta`) and are joined to the findings by host
when read: they do not enter the fingerprint and changing them does not touch
the findings' history.

| Method and path | Description |
|---|---|
| `GET /assets?tag=&owner=&criticality=&status=&search=&page=&size=` | `{"items":[{id, host, owner, tags, criticality, notes, status, source, first_seen, last_seen, updated_by, created_at, updated_at, open, max_severity}],"total":N}`, most critical first and then by host. `open` and `max_severity` are the host's open findings. The filters are those of the findings, plus `status`; `search` looks in host, owner and notes |
| `GET /assets/:id` | A host's metadata |
| `POST /assets` | Creates: `{"host","owner","tags","criticality","notes","status"}` → 201 (empty `status`: `confirmed`); 409 if the host already has its metadata |
| `PUT /assets/:id` | Replaces all fields (omitted ones become empty, except `status`, which empty stays as it is) → 200; 409 if the new host already belongs to another asset |
| `DELETE /assets/:id` | Deletes the metadata → 204; the host's findings remain |

`host` is normalized like that of the findings: `http://Web.Example.com:8443/x`
becomes `web.example.com`, `10.0.0.7/24` the network `10.0.0.0/24`. A value
that is not a host (`workflow`, a CVE) is rejected with 400. Limits: `owner` at
most 200 characters on one line, at most 20 `tags` of 50 characters (letters,
digits and `. _ : / -`, saved lowercased and without duplicates), `notes` at
most 4000 characters; no control characters, and unknown fields in the body
rejected. `updated_by` is who made the last change, as in the audit log.

Reading is allowed to every role, writing to `operator` and `admin` (the
`viewer` gets 403); every write ends up in the audit log.

**Inventory.** The assets are also the inventory to scan, and they fill
themselves. At the end of a run the hosts the run saw enter the assets: those
of the findings of the successful nodes and those of the ports the plugin
manifest marks as `discovery` (the subdomains from subdomain-enum, the hosts
in the scope from surface-scope, the CIs from cmdb-import, the hosts from
cloud-inventory). A new host is `discovered`, with `source` (workflow and
plugin that found it) and `first_seen`; at each run that sees it again
`last_seen` is updated. The `status` is then decided by a person:

- `confirmed`: it is part of the inventory. It is the state of hosts entered by
  hand, of those coming from a CMDB (asset-meta-sync with `confirm: true` also
  confirms the discovered ones it knows; without it, new hosts enter to be
  confirmed) and the only one the [asset triggers](#trigger) run on;
- `discovered`: found by a run, to be confirmed. It shows on the Assets page
  but no trigger scans it;
- `excluded`: it is not ours or should not be scanned (a CDN, a third-party
  service). Runs that see it again update only `last_seen`, without putting it
  back among the discovered ones.

A run adds or updates at most 1000 hosts, and the hosts to be confirmed are at
most 10000 in all (beyond that, runs update the sightings but do not add more:
confirming or excluding makes room). A node reused by a resume does not count:
it did not look again.

The metadata stays in the console database: the plugins do not read it, and
the findings a scanner passes to the next node have no `owner` or
`criticality`. They are added by the built-in nodes that read the history:
`finding-events@builtin` (what the run changed) and `sla-breaches@builtin` (the
overdue ones) emit each finding with the `owner`, `tags` and `criticality` of
its host, so `list-ops` with `where` routes the notifications by owner
([example](PLUGINS.md#avvisare-solo-delle-novità-per-proprietario)). risk-score
instead takes the criticality from its config (`asset_criticality`), not from
this page.

### Lifecycle

A finding is identified by its workflow and the fingerprint, computed from
asset, kind and key. At each run:

1. from the nodes' outputs the elements of `findings` are read. The invalid
   ones (without asset, kind, key or title, or with an unknown severity) are
   discarded and counted in the log. Two elements with the same fingerprint
   count only once, with the highest severity;
2. a finding never seen is created open: `new` event;
3. one already open is updated (details, evidence, `last_seen`, `last_run_id`).
   If severity or title have changed, `changed` event;
4. a resolved one that reappears goes back to open: `reopened` event;
5. **only if the run is `SUCCESS`**, the workflow's open findings that the run
   did not report become resolved: `resolved` event. A failed run never
   resolves anything, because the node that would have found them might not
   have reached the end. Even a successful run does not resolve the findings
   of the nodes it did not execute: in a resume the reused nodes report the
   findings of the resumed run, which stay open, but resolve none. In a
   workflow with [parameters](#parametri) a run resolves only the findings of
   its scope, last seen by a run with the same values.

Everything happens in a transaction. A run saves at most 10000 distinct
findings: beyond that, the rest is discarded (and logged) and that run resolves
nothing, because it does not have a complete view. Deleting a workflow also
deletes its findings and their events.

In the CSV export the cells that begin with `=`, `+`, `-`, `@`, tab or CR are
prefixed with an apostrophe: titles and evidence come from banners and headers
written by whoever was scanned, and a spreadsheet would execute them as
formulas.

## Reports

`GET /api/reports/findings.pdf` and `GET /api/reports/findings.html` accept the
same filters as the findings list (default status: open), plus `title`, the
document title (at most 200 characters). The report contains:

- a cover with title, generation date and applied filters;
- a summary: findings by severity, hosts and assets involved, new and resolved
  in the last 7 days (counted on the events of the filtered findings, whatever
  their current status);
- a host table with the number of assets, of findings and the maximum
  severity;
- the findings grouped by host and ordered by severity, with each one's asset,
  kind/key, port, first and last detection, detail, references and evidence in
  compact JSON;
- an appendix with the methodology and the nodes (workflow and plugin) that
  produced the findings.

Limits: at most 5000 findings (the most severe; the report says when it is
truncated, and for the full list there is the CSV export) and 2 KiB of
evidence per finding. The PDF uses the embedded Noto Sans font (SIL OFL 1.1,
license in `plugins/pdffont/fonts/OFL.txt`), which covers Latin, Greek and
Cyrillic: the other alphabets (e.g. CJK) appear as empty boxes, the emoji as
`?`. The HTML is a standalone, printable page, without scripts or external
resources; all the text goes through `html/template` and the response has its
own CSP (`default-src 'none'`, only its own stylesheet, allowed by hash). In
the console the "Esporta report" menu of the findings page downloads PDF, HTML
or CSV with the current filters.

### Scheduled reports

The built-in node `findings-report@builtin`
([sheet](plugins/findings-report.md)) composes the same report from the
current state of the findings, with the filters in the config (multiple
workflows and multiple hosts together, severity, tag, host owner and
criticality, the resolved ones of the last N days), and emits:

- `report` (and `alert`, the same thing in the alert node's shape): a Markdown
  summary with the totals by severity and the difference from N days ago, the
  new and resolved ones of the period, the findings overdue on the SLA, the
  most exposed hosts and the 10 most severe findings;
- `html`: the full HTML report;
- `attachment`: the report as PDF (or HTML, or CSV) in base64, at most 10 MiB.

With a cron trigger and [notify](plugins/notify.md) downstream the report
arrives on its own: `alert → alert` gives the body and subject of the email,
`attachment → attachment` the attachment. notify attaches only PDF, HTML and
CSV up to 10 MiB, with the file name sanitized; Slack and Teams receive only
the text.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

In the console, **Findings → Scheduled reports** ("Receive this report by
email every week", operator or admin role) creates the workflow and the
trigger with the current filters: recipients, SMTP server and frequency (every
day at 8, every Monday at 8, the first of the month at 8, server time, or a
cron expression).

## Plugins

| Category | Plugins |
|---|---|
| scan | `port-scan`, `nmap-scan`, `hello-scan` (dual-runtime example) |
| healthcheck | `reach` (DNS/TCP/HTTP/certificate), `port-report` |
| inventory | `import-inventory`, `package-inventory` |
| diff | `baseline-diff`, `expect` |
| alert | `alert`, `notify` (webhook/Slack/email) |
| llm | `llm-router` (Anthropic/OpenAI: picks the downstream branches), `agent` (built-in node `agent@builtin`, on CloudWeGo Eino and an OpenAI or compatible endpoint chosen in Settings: given a goal, it picks which of the allowed plugins to call, only toward the authorized destinations; [sheet](plugins/agent.md)) |
| transform | `csv`, `split`, `collect`, `filter`, `list-ops`, `extract`, `map-fields`, `merge`, `constant`, `cast`, `template`, `http` |

Overview and catalog: [docs/PLUGINS.md](PLUGINS.md). How to write, test, sign
and install a plugin: [docs/plugin-dev/](plugin-dev/README.md).

## Console

The web console (<http://localhost:8080/>) is a single page application in
`web/ui` (Vite, React, TypeScript, Tailwind, shadcn/ui, React Flow). The build
ends in `web/dist`, which is versioned and embedded in the binary with
`go:embed`: Node is not needed to compile the server.

```sh
make ui             # npm ci && npm run build: rigenera web/dist
make ui-test        # vitest e eslint
cd web/ui && npm run dev   # sviluppo su :5173, /api inoltrato a :8080
```

Pages: dashboard, findings (filters, including by host tag and owner, detail,
export to PDF, HTML and CSV), assets (the findings' hosts with owner, tags and
criticality, editable inline by operator and admin), inventory, workflows
(list, triggers, history and node editor), plugins (execution, installation,
uninstallation and, for the administrator, the capabilities the plugins
request), approvals (the requests from the `approval-gate` nodes, to approve or
reject with a comment, and the history of the decisions; the signed links open
`/approve`, the only page without login), audit and settings (API tokens,
theme and, for the administrator, the agent node's LLM model: OpenAI or
compatible endpoint, model and API key, with the connection test; see
[docs/plugins/agent.md](plugins/agent.md#modello-llm)). With SSO the console
opens a sign-in screen ("Accedi con SSO", or "Usa un token API"); the user menu
shows name, email and role and allows signing out. The actions the role cannot
perform are hidden or disabled: the viewer sees everything read-only, the
operator does not install or uninstall plugins and sees the LLM model settings
without being able to change them. Without SSO the API token is entered on the
first 401 response and stays in the browser (`checkmate.token`). If the API
does not respond the console switches to demo mode, with sample data and a
"demo" badge at the top. After changing `web/ui` you must rerun `make ui` and
commit `web/dist` too.

## Operations

The full guide is in [docs/OPERATIONS.md](OPERATIONS.md). In short:

- **Metrics**: `GET /metrics` in Prometheus format, with a dedicated token
  (`METRICS_TOKEN`) that opens only them. Finished runs by state and origin,
  run duration, node executions per plugin and state, plugin sandbox failures,
  HTTP requests per route template (never the raw path), open findings by
  severity.
- **OpenAPI**: the 3.1 spec is [docs/openapi.yaml](openapi.yaml), served at
  `GET /api/openapi.yaml`. A test compares the router's routes with the spec: a
  new route must be documented in the same commit.
- **Backup and restore**: a portable export (JSON Lines gzip) that restores on
  any dialect, SQLite, MySQL or Postgres:

  ```sh
  ./bin/scanner backup  --out checkmate.jsonl.gz --runs --audit
  ./bin/scanner restore --in  checkmate.jsonl.gz          # database vuoto; --force per sostituire
  ```

  The same file is downloaded from `GET /api/admin/backup` (administrator only,
  logged in the audit log). The SSO sessions are never there; the secrets stay
  encrypted and using them requires the same `CHECKMATE_SECRET_KEY` (or
  `secret.key`); the installed plugin binaries must be copied separately.

## Development and testing

```sh
make test           # go test ./...
make plugins        # ricompila soltanto i plugin
make clean
```

- API integration tests: `test/`, on SQLite (`test/test.db`, ignored by git).
- Unit tests: next to the code (`services/flow`, `pluginhost`, the individual
  plugins).
- The sandbox tests that require Linux are skipped on other systems.
- CI (`.github/workflows/ci.yml`) runs vet and tests, the sandbox tests as
  root, govulncheck, if `web/ui` is present the console build, and builds the
  Docker image with the smoke test (`make docker-smoke`) and the backup round
  trip between SQLite, Postgres and MySQL (`make docker-roundtrip`).

## Contributing

Contributions are welcome, and **writing a plugin is the most useful
contribution**: the whole project exists to be extended. The starting point is
the development guide in [`docs/plugin-dev/`](plugin-dev/README.md); the
process, conventions and PR checklist are in
[`CONTRIBUTING.md`](../CONTRIBUTING.md) (in English). The project follows a
[code of conduct](../CODE_OF_CONDUCT.md) and, being open-core, asks every
contributor to sign the [CLA](../CLA.md) once. Vulnerabilities must be reported
privately following [`.github/SECURITY.md`](../.github/SECURITY.md), never in a
public issue.

## License

checkmate is open-core. The core — engine, plugin runtime and this
repository's native plugins — is distributed under **GNU AGPL-3.0** (see
[`LICENSE`](../LICENSE)). Some enterprise features are part of a separate
commercial edition, not covered by this license. The Noto Sans font embedded
in the PDF reports is under SIL OFL 1.1.
