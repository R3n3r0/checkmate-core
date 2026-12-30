# Putting checkmate into production

Operational checklist to bring checkmate into production safely. It comes
from the six-dimension security review (auth, secrets, network/SSRF, policy, API/console,
deployment). The product is a multi-team vulnerability scanner: its database
contains exactly what an attacker is looking for, so the stakes of a weak
configuration are high.

Urgency legend for each item:
- **[BLOCKING]** fix before exposing the service.
- **[RECOMMENDED]** do before production; mitigates real risks.
- **[LATER]** hardening to plan after go-live.

Many blocking items are **mitigable right away via configuration** (the ones below):
the definitive fix in code is tracked in `docs/SECURITY-REVIEW.md` / in the
findings summary, but the operator can close the risk at deploy time by setting the
indicated variables.

---

## 1. Authentication and access

- **[BLOCKING] `ALLOWED_HOSTS` set to the service's real names.**
  Protects against DNS rebinding and requests with a forged `Host`; with a non-loopback bind
  and no `ALLOWED_HOSTS`, startup is already refused (`middleware/guard.go:389`).
- **[BLOCKING] Strong, distinct API tokens.** `API_TOKEN`, `ADMIN_TOKEN`, `METRICS_TOKEN`
  generated with `openssl rand -hex 24`, all different from one another, never the example values.
  The entrypoint refuses empty/example tokens, tokens under 24 characters, and `ADMIN_TOKEN == API_TOKEN`.
  Why: tokens are long-lived and grant full access; a weak or shared token
  is the most direct way to bypass everything else.
- **[BLOCKING] Bind to loopback or behind a reverse proxy, never `0.0.0.0` exposed without auth.**
  The port is published on `127.0.0.1` by default (`CHECKMATE_BIND`); if you
  open it to the outside, there must be external TLS + `API_TOKEN`/OIDC + `ALLOWED_HOSTS`.
  Why: "wide open" is allowed only on loopback.
- **[RECOMMENDED] SSO/OIDC configured for operators** (`OIDC_ISSUER`, client id/secret,
  `OIDC_TEAM_GROUP_PREFIX` for multi-team) instead of static tokens alone.
  Why: revocable sessions, idle/absolute expiries, periodic re-check with the IdP;
  static tokens have no identity and no fine-grained revocation.
- **[RECOMMENDED] ✅ TLS terminated in front of the server.**
  Why: avoids downgrade/SSL-strip on first access. **Done:** the server now emits
  `Strict-Transport-Security` (`max-age=31536000; includeSubDomains`) on requests served
  over direct TLS (`middleware/limits.go`, `SecurityHeaders`). When TLS is terminated by a
  reverse proxy (cleartext connection to the app), `c.Request.TLS` is nil and the header is not sent, so as
  not to constrain that deploy: there, HSTS must be set on the terminator.

## 2. Secrets and encryption

- **[BLOCKING] ✅ `CHECKMATE_SECRET_KEY` or `CHECKMATE_SECRET_KEY_FILE` set explicitly,
  especially with Postgres/MySQL.** 32 bytes base64 (`openssl rand -base64 32`), on an
  absolute and stable path (e.g. the `/data/secret.key` volume).
  Why: with `DB_TYPE=POSTGRES`/`MYSQL` and the key not set, the path is relative to the
  CWD (`config.DataDir` returns `"."`); a restart with a different CWD could not find the file and
  **generated a new one**, silently making unreadable all the encrypted secrets (LLM key,
  OIDC session tokens, approval links). **Done:** outside Docker, with
  Postgres/MySQL, no explicit key source, and `secret.key` absent, startup now **stops**
  (`services/startup/init_service_impl.go`, using `config.DataDirSuCWD`) with a message
  that asks you to set `CHECKMATE_SECRET_KEY`/`CHECKMATE_SECRET_KEY_FILE` or a stable data dir,
  instead of generating the key silently. In the Docker image this is already mitigated
  (`CHECKMATE_SECRET_KEY_FILE=/data/secret.key` + `WORKDIR /data`), so there startup proceeds
  as before; a `secret.key` already present in the CWD is reused anyway.
- **[BLOCKING] `secret.key` included in backups and protected at `0600`.**
  Why: losing the key = losing all the encrypted secrets in the DB; the file is never
  regenerated as long as it exists, so keep it like the DB.
- **[RECOMMENDED] Secrets via `<VAR>_FILE` / docker secrets, never committed values in `.env`.**
  The notification configuration stores only the **names** of environment variables, not the values;
  keep this approach for all operational secrets.

## 3. Network, SSRF, and egress

- **[BLOCKING on shared networks] `NETGUARD_BLOCK_PRIVATE=1`.**
  (`EnvBloccaPrivati` constant, `plugins/netguard/netguard.go:50`.) By default netguard blocks
  only cloud metadata and link-local, but **lets loopback and private networks through**.
  Why: without it, plugins — including RawNetwork ones such as nmap/lan-discovery/nuclei — can
  hit the host's internal/management network directly. Setting it to 1 confines egress
  to the intended public destinations only. Consider the exception only if the scanner must
  really reach internal targets, and in that case restrict it with policy scopes.
- **[RECOMMENDED] LLM endpoint over HTTPS only.**
  Why: the "http only toward loopback/private" restriction promised for `http://` endpoints
  is currently inert (in `services/settings/client.go:34` it uses `Dialer.Control`, which Go ignores
  when `ControlContext` is set), so an `http://` endpoint toward a public IP
  still starts and the LLM API key travels in cleartext. Until the code composes the
  control inside `ControlContext`, use only `https://` for the agent endpoint.
- **[RECOMMENDED] ✅ Trusted OIDC issuer on a controlled network.**
  Why: a hostile discovery document could point discovery/JWKS/token toward internal hosts
  or metadata. **Done:** the OIDC client now goes through netguard (`services/auth/oidc.go`,
  `NewProvider` uses `netguard.Transport()`), so cloud metadata endpoints and link-local
  are blocked as for the other server-side egress. A trusted IdP is still recommended and, if
  possible, a network egress allowlist; with `NETGUARD_BLOCK_PRIVATE=1` internal/loopback
  hosts are blocked too (the IdP must then be public or explicitly allowed).
- **[RECOMMENDED] Notification destinations (webhook/Slack/Teams/PagerDuty/email) verified.**
  Why: with `NETGUARD_BLOCK_PRIVATE` off, these server-side paths can reach the internal
  network; they are admin-gated, but if the threat model includes the admin it is worth forcing
  the private block or an allowlist.

## 4. Policy and confinement

- **[BLOCKING] ✅ Do not start runs before the policy rules are loaded; plan for the
  behavior when the DB is absent.**
  Why: by default, at startup `Carica()` is not fatal: until the first load succeeds,
  `Insieme()` returns **only the environment variables, without any `nega`/`approvazione` rule
  from the DB** (`services/policystore/policystore.go`, `Insieme` method). An unattended cron/trigger
  that fires in that window runs in full-compatibility mode, bypassing policies.
  **Done (opt-in):** by setting `POLICY_FAIL_CLOSED=1` (or `true`/`yes`/`on`), a first failed load
  becomes **fatal** and startup stops, instead of continuing in the fail-open window
  (`services/startup/init_service_impl.go` + `policystore.FailClosed`). The default stays off
  (historical behavior), so as not to change existing deploys and because, on a DB not yet ready
  at the very first instant, blocking startup may be undesirable. Alternatively or in addition,
  operationally: order startup (DB ready before the app), avoid automatic triggers in the first
  moments, and check the logs for the message "policy: regole del DB caricate".
- **[RECOMMENDED] Seed at least one target mode (`registra`, better `applica` on `*`).**
  Why: on a clean install no team has a mode → the preventive target check
  does not run at all and, combined with `NETGUARD_BLOCK_PRIVATE` off, the system scans without
  scopes. Starting in `registra` turns on confinement in observe mode without blocking.
- **[RECOMMENDED] Explicit admin rules** (e.g. "deny nuclei toward prod", "approval for
  intrusive scans") loaded and verified before allowing unattended runs.

## 5. API and console

- **[RECOMMENDED] ✅ Cap on concurrent executions / rate limiting on expensive endpoints.**
  (`POST /api/plugins/execute`, `POST /api/workflows/:id/run`, `/run-assets`, `/api/runs/:id/resume`,
  `POST /api/settings/llm/test`.) Two controls:
  - a **GLOBAL semaphore** (`MAX_ESECUZIONI_CONCORRENTI`, default 8, 0 = unlimited) on
    plugin/node executions: it wraps the agent executor before passing it to the plugin
    controller and the workflow service (`pluginhost.LimiteConcorrenza`), so the cap is shared across
    all runs, the agent, and single execution; over the cap, executions wait their turn
    respecting the node timeout. It does not wrap the agent's calls to its tools (already
    limited by the agent's internal caps), so as not to deadlock with multiple agents together.
  - a **PER-PRINCIPAL rate limiter** (in-memory token bucket, `middleware.RateLimit` after Guard)
    on the endpoints that start executions and on the LLM test: `RATE_LIMIT_AVVII_PER_MINUTO` (default
    120, 0 = disabled) starts per minute per principal, with burst `RATE_LIMIT_AVVII_BURST`
    (default = per minute). Over the threshold: `429` with `Retry-After`. The principal is the API token
    key, the SSO person, the static token role, or the client address when there are no credentials.
  Why: without it, the scanner can become a port-scan/DoS amplifier toward third parties, saturate
  the host's CPU/subprocesses, and multiply the model cost. The defaults are high enough not to
  hinder normal use or tests; rate limiting on the reverse proxy is still useful. Covered
  by `middleware.TestRateLimit*`/`TestAvviaEsecuzione` and `pluginhost.TestLimiteConcorrenza*`.
- **[RECOMMENDED] ✅ Cross-team authorization check on common findings.**
  The finding scope now aligns writes with asset/trigger/approvals: in
  `controller/perimetro.go`, triaging and commenting on a finding (PATCH `/api/findings/:id/triage`,
  POST `/api/findings/:id/comments`) require `acc.Gestisce` in addition to `acc.Vede`, so a common
  finding is modified only by an administrator (403 for the per-team operator), while reading stays
  with anyone who sees it. Bulk editing (`POST /api/findings/triage`, `services/findings` →
  `TriageBulkPer`/`limitaWorkflowGestiti`) touches only the findings of managed teams, skipping common
  ones and those of other teams with "finding not found". Covered by `TestTeams` and by
  `services/findings.TestTriageBulkPerTeam`.

## 6. Deployment and container

- **[BLOCKING] ✅ TLS to the DB verified when the DB is not loopback.**
  Postgres: `DB_SSLMODE=require` (better `verify-full`); MySQL: `DB_TLS=true`.
  Why: the old application defaults were `prefer`/`preferred`: they used TLS only if offered,
  otherwise **fell back to cleartext**, and **without verifying the certificate**. On an external DB a MITM
  could downgrade to plaintext or present any certificate and exfiltrate DB passwords,
  findings, and secret metadata. **Done (secure by default):** with a non-loopback `DB_HOST` and
  `DB_SSLMODE`/`DB_TLS` unset, `config/database.go` now raises the default to
  `sslmode=require` (Postgres) / `tls=true` (MySQL) and logs it; on a loopback `DB_HOST` it stays
  `prefer`/`preferred`. An operator who wants the old opportunistic behavior sets it
  explicitly (`DB_SSLMODE=prefer` / `DB_TLS=preferred`), and can turn TLS off with `disable`/`false`.
  `verify-full` is still recommended when the DB has a verifiable certificate. On the internal
  compose network, `disable`/`false` are set explicitly (the DB presents no certificate),
  so those deploys do not change.
- **[BLOCKING] ✅ Strong `DB_PASSWORD` when `DB_TYPE` is POSTGRES/MYSQL.**
  Generated with `openssl rand -hex 24`. Why: plugins run on the same compose network and
  reach `postgres:5432`/`mysql:3306` directly; a weak or empty password lets a
  compromised plugin bypass the entire API/Guard layer (and an empty value sends the
  Postgres image into a crash loop). **Done:** with `DB_TYPE=POSTGRES`/`MYSQL`, the entrypoint now refuses
  startup (and `backup`/`restore`) if `DB_PASSWORD` is empty or trivial (`password`, `postgres`, ...);
  it remains to choose a strong password via `.env` / `DB_PASSWORD_FILE` / docker secret.
- **[RECOMMENDED] ✅ Resource caps on the container.** `mem_limit`, `cpus`, `pids_limit` on the
  `checkmate` service. Why: the existing limits are per-plugin and wide
  (`PLUGIN_MEMORY_MB=2048`, `FLOW_MAX_PARALLEL=4`); 4 heavy nodes in parallel can OOM
  the host and the co-located services (including the DB). **Done:** the compose includes the three caps (commented,
  with reasonable starting values): tune them to the host's RAM/CPU and to `FLOW_MAX_PARALLEL`,
  then uncomment them (a cap that is too low stops nuclei/trivy).
- **[RECOMMENDED] Keep the existing container hardening.** `cap_drop: ALL` + only the
  necessary caps, `no-new-privileges`, no `--privileged`, plugins as `nobody`, trusted proxies
  disabled (`SetTrustedProxies(nil)`). Why: it is the basis of the plugin sandbox; do not loosen it.
  The only planned exception is `CAP_NET_ADMIN`, to add **only** if you enable the per-execution
  network namespace (`PLUGIN_NETNS=on`, [DESIGN-SANDBOX-RETE.md](DESIGN-SANDBOX-RETE.md)):
  the host needs it to confine the plugins' network, no plugin receives it, and it does not widen
  privileges beyond the `SYS_ADMIN` already present (which is strictly more powerful). Without the cap, with the flag
  on, the entrypoint falls back on its own to the current behavior and flags it. Default: flag off,
  cap not added — the server keeps only the sandbox caps.
- **[LATER] ✅ Exclude nested `.env` files from the build context.** Add `**/.env` /
  `**/.env.*` to `.dockerignore` (today `test/.env` with `DB_PASSWORD=password` enters the build
  layer, even though it does not reach the final image). **Done:** `.dockerignore` now excludes `.env` and
  `.env.*` including nested ones, keeping only the `.env.example` exception.

## 7. Backup and restore

- **[BLOCKING] Regular backup of DB + `secret.key` + `plugins/` together.**
  Why: `secret.key` without the DB is useless and the DB without `secret.key` is unreadable for the encrypted
  parts; they must always be restored as a pair.
- **[RECOMMENDED] Restore tested at least once** in a staging environment, verifying that the
  LLM key decrypts and the OIDC sessions work. Why: it confirms that key and DB are consistent.
- **[LATER] A planned cadence for updating the nuclei templates and the trivy DB**
  (see `docs/OPERATIONS.md`). Why: a scanner with stale feeds loses coverage.

## 8. Observability

- **[RECOMMENDED] ✅ Container log rotation.** `logging: {driver: json-file, options:
  {max-size, max-file}}` on the service. Why: with the default, logs grow unbounded until they fill
  the disk → DoS. **Done:** the `checkmate` service in the compose rotates the logs (`max-size: 10m`,
  `max-file: 5`).
- **[RECOMMENDED] `/metrics` protected by `METRICS_TOKEN` and scraped on the internal network.**
  Why: it is outside `/api` but gated by `MetricsAuth`; do not expose it publicly.
- **[RECOMMENDED] ✅ Avoid secrets in the application logs.** Why: gin's HTTP logger records the
  path with the query string, and on the OIDC routes the callback's `code`/`state` pass through there. **Done:**
  `main.go` now uses `gin.New()` + `gin.Recovery()` and a logger (`loggerSenzaQueryOIDC`) identical to
  the default one but which, on `/auth/*` routes, logs the path without the query; the query stays on the
  other routes, where it is useful.
- **[LATER] Alert on the "policy not loaded" warning message** and on the rule-loading
  retry, so the fail-open window (§4) is noticed right away.

---

## Current state (honest)

### Already in place (verified in review)
- **AuthZ/scope:** `Guard` mounted globally, `AdminOnly` covers plugin/settings/admin, cross-team
  IDOR fail-closed on workflow/run/trigger/finding/asset/approvals, lists filtered by query.
- **Tokens and sessions:** constant-time comparisons, static tokens fail-closed on non-loopback bind,
  256-bit console tokens stored as SHA-256 with expiry/revocation, OIDC sessions with idle+absolute
  expiry and re-check with the IdP, `HttpOnly`/`Secure`/`__Host-`/`SameSite=Lax` cookies.
- **OIDC:** state+nonce+PKCE S256, signature/iss/aud/exp verification, anti open-redirect post-login.
- **Secret encryption:** AES-256-GCM with per-setting AAD, no default key, LLM key
  never returned by the API, IdP tokens never persisted in cleartext, `secret.key` created `O_EXCL` 0600 and
  never overwritten.
- **SSRF/netguard:** check on the resolved IP at every connect (metadata and link-local always blocked),
  resistant to DNS rebinding, redirects limited and not followed server-side, all ~HTTP plugins use
  netguard, error hygiene (URLs/credentials obscured).
- **API/console:** SQL injection closed (gorm placeholders, whitelisted sort), no command injection
  (exec with a slice, never `sh -c`), no path traversal in upload/install-repo/serving, CSRF/anti-rebinding,
  no permissive CORS, XSS auth-page escape, body limit.
- **Policy (after the first load):** fail-closed, deterministic decision precedence, no
  auto-approval, solid signed links, agent with no suspension bypass and with enforced scopes.
- **Deploy:** non-privileged container with minimal caps, port on loopback by default, fail-closed on
  auth, `<VAR>_FILE`/docker secrets support, tool supply chain with pinned sha256 and verified trivy
  signature, DB pool with a cap, `.dockerignore` for git/env/key.

### Missing / to decide (tracked in the findings)
- **HIGH:** (resolved) fail-open of the DB policies in the startup window: there is now
  `POLICY_FAIL_CLOSED` (opt-in) to make a first failed load fatal; the application default
  for TLS to the DB is now secure by default (`sslmode=require`/`tls=true` on non-loopback hosts, with
  explicit override for the old behavior).
- **MEDIUM-HIGH:** production defaults that confine nothing (target mode off + private block off).
- **MEDIUM:** (resolved) rate limiting / concurrency on the endpoints that launch scans or call
  the LLM: global semaphore `MAX_ESECUZIONI_CONCORRENTI` and per-principal rate limiter
  (`RATE_LIMIT_AVVII_PER_MINUTO`/`_BURST`, `429` + `Retry-After`) — see §5; the http→private restriction
  on the LLM endpoint is now enforced; triage/comments on common findings now require `acc.Gestisce` on
  write, like asset/trigger/approvals (scope + `TriageBulkPer`); `secret.key` on the CWD with
  MySQL/Postgres — startup outside Docker now stops instead of regenerating the key silently;
  `DB_PASSWORD` validation for POSTGRES/MYSQL in the entrypoint; resource caps in the compose.
- **LOW:** (all resolved) OIDC client now behind netguard; OIDC `code`/`state` no longer in the gin
  logs (logger without query on `/auth/*`); HSTS emitted by the server on direct-TLS requests;
  `ExecutePlugin` responds with a generic error (detail only in the log). (Already resolved earlier:
  log rotation in the compose; `test/.env` excluded from the build context.)
- **Minor notes:** `Oscura` does not redact the `base64("utente:segreto")` form of Basic auth; inconsistency
  between `MaxUploadBody` (256 MiB) and `maxPluginSize` (512 MiB); RawNetwork confinement only preventive and only
  in registra/applica (intrinsic limit).

The HIGH/MEDIUM-HIGH items and the MEDIUM ones related to secrets/DB/network are all **mitigable at deploy time** with the
variables indicated in sections 1-6; the definitive fix in code is still recommended.
