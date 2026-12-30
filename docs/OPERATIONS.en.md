# Operations

How to keep a checkmate instance running: metrics for
monitoring, the API's OpenAPI specification, and database backups.
Installation with Docker is in [DOCKER.md](DOCKER.md).

- [Prometheus metrics](#metriche-prometheus)
- [OpenAPI specification](#specifica-openapi)
- [Backup and restore](#backup-e-ripristino)

## Prometheus metrics

`GET /metrics` exposes metrics in Prometheus's text format
(exposition format 0.0.4). It sits outside `/api`, where Prometheus looks for them
by default; the same metrics are also available on `GET /api/metrics`, under the
access rules of the rest of the API.

### Access

`/metrics` is not public. Send a request carrying an
`Authorization: Bearer`:

- `METRICS_TOKEN`, the token meant for scraping: it opens **only** `/metrics`,
  and is worth nothing on `/api`. This keeps a token that manages workflows and plugins
  out of the Prometheus configuration. It must differ from `API_TOKEN` and
  `ADMIN_TOKEN`, otherwise the server won't start;
- `API_TOKEN` or `ADMIN_TOKEN`;
- or the cookie of an SSO session, of any role.

Without credentials, `/metrics` responds only if the API itself is open (bound to
loopback with no `API_TOKEN` and no SSO) **and** `METRICS_TOKEN` is not set:
setting it closes `/metrics` even in development. The `Host` header
check applies here as elsewhere: Prometheus must call with a name that is in
`ALLOWED_HOSTS`.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: checkmate
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/checkmate-metrics-token
    static_configs:
      - targets: ["checkmate.example.org"]
```

### Exposed metrics

Process metrics: they live in memory and restart from zero at every server startup,
as Prometheus expects of a counter after a restart.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `checkmate_runs_finished_total` | counter | `status` (`SUCCESS`, `FAILED`, `WAITING`), `trigger` (`manual`, `cron`, `resume`, `approval`) | Finished workflow runs. A run stopped at an approval gate counts as `WAITING`; when the decision lets it proceed, the following stretch counts with `trigger=approval` |
| `checkmate_run_duration_seconds` | histogram | `status` | Run duration, buckets from 1 second to 1 hour |
| `checkmate_node_executions_total` | counter | `plugin` (`name@runtime`), `status` (`SUCCESS`, `FAILED`, `WAITING`) | Plugin executions within runs. Skipped nodes and those reused from a resume do not count |
| `checkmate_plugin_sandbox_failures_total` | counter | `plugin` (manifest name), `reason` | Failures of the isolated process of subprocess plugins (see below) |
| `checkmate_http_requests_total` | counter | `method`, `route`, `status` | HTTP requests, including rejected ones (401, 403, 415) |
| `checkmate_http_request_duration_seconds` | histogram | `method`, `route` | Request duration, buckets from 5 ms to 5 minutes (`POST /api/workflows/:id/run` is synchronous) |

Read from the database, cached for 30 seconds (a frequent scrape doesn't
turn into a query on every scrape):

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `checkmate_workflow_runs_total` | counter | `status` | Saved runs. It drops if a workflow is deleted along with its history: to Prometheus that is a reset |
| `checkmate_findings_open` | gauge | `severity` | Open findings by severity; every severity appears, even at zero |
| `checkmate_plugins_loaded` | gauge | — | Plugins in the registry (read on every scrape, not from the database) |

The reasons for `checkmate_plugin_sandbox_failures_total`:

| `reason` | When |
|---|---|
| `start` | The plugin restart fails: missing rootfs or privileges, expired handshake, binary changed underneath |
| `backoff` | After repeated terminations the restart is deferred, and the call fails immediately |
| `exit` | The process died between one call and the next (crash, `RLIMIT_CPU`, memory) |
| `timeout` | The call timed out or was canceled, and the process was killed |
| `message_too_large` | The plugin's response exceeds the size limit |
| `protocol` | Unreadable response or stdio closed mid-call |

### Cardinality

Labels take values from closed or small sets. `route` is the template
registered in the router (`/api/workflows/:id`), never the request's
path: with the raw path, every ID and every crawler scan
would become a new series. Requests without a route (404s, console
pages served by the SPA fallback) have `route="unmatched"`. HTTP
methods outside the standard become `OTHER`. As a final safety net, each
metric keeps at most 2000 series: beyond that, new observations go into the
series with all labels set to `other`.

### Example alerts

```yaml
groups:
  - name: checkmate
    rules:
      - alert: CheckmateRunFalliti
        expr: increase(checkmate_runs_finished_total{status="FAILED"}[1h]) > 3
        annotations:
          summary: "Più di tre run falliti nell'ultima ora"
      - alert: CheckmateSandboxInstabile
        expr: increase(checkmate_plugin_sandbox_failures_total[15m]) > 5
        annotations:
          summary: "Il plugin {{ $labels.plugin }} si guasta ({{ $labels.reason }})"
      - alert: CheckmateFindingCritici
        expr: checkmate_findings_open{severity="critical"} > 0
        for: 30m
```

## OpenAPI specification

The OpenAPI 3.1 specification of the REST API is in
[docs/openapi.yaml](openapi.yaml) and is embedded in the binary: the server
serves it at `GET /api/openapi.yaml`, under the access rules of `/api`. The
paths are complete (`/api/hosts`, `/health`, `/metrics`, `/auth/login`),
with a single server, `/`.

```sh
curl -H "Authorization: Bearer $API_TOKEN" http://localhost:8080/api/openapi.yaml > checkmate.yaml
```

It cannot fall behind the code: `test/openapi_test.go` builds
the full router and compares the registered routes with those in the
specification, in both directions (a new route without a spec fails the test,
as does a documented route that no longer exists), and checks that every `$ref`
points to an existing component. The console (`/`,
`/assets/*`) and the Swagger UI (`/docs/*`) are excluded. A new route must therefore be
added to `docs/openapi.yaml` in the same commit.

## Backup and restore

A backup is a portable export of the database: JSON Lines compressed with
gzip, one line per record, with the models' columns and timestamps in RFC 3339.
It does not depend on the dialect: a backup made on SQLite restores onto MySQL or
Postgres and vice versa, and it is also the way to migrate from one database to another.

### From the command line

The server binary has two subcommands, which use the same
database configuration (`DB_TYPE`, `DB_NAME`, `DB_HOST`…, also from
`.env`) and exit without starting the server:

```sh
./bin/scanner backup  --out checkmate.jsonl.gz [--runs] [--audit]
./bin/scanner restore --in  checkmate.jsonl.gz [--force]
```

| Option | Meaning |
|---|---|
| `--out FILE` | Where to write the backup; `-` for standard output. The file is created with `0600` permissions and appears under its name only on a successful export (before that it is a temporary file in the same directory) |
| `--runs` | Includes the run history (`workflow_runs`, `node_runs`), usually the largest part |
| `--audit` | Includes the audit log |
| `--in FILE` | The backup to restore; `-` for standard input. Compressed or not, it is recognized from the content |
| `--force` | Restores even into a database that already has data, replacing it |

Exit codes: `0` success, `1` error, `2` invalid arguments, `3`
destination database not empty (without `--force`). Logs go to standard
error, so `--out -` can be sent into a pipe:

```sh
./bin/scanner backup --out - --runs | ssh backup@nas 'cat > checkmate-$(date +%F).jsonl.gz'
```

To move an instance from SQLite to Postgres:

```sh
DB_TYPE= DB_NAME=checkmate.db ./bin/scanner backup --out mig.jsonl.gz --runs --audit
DB_TYPE=POSTGRES DB_HOST=db DB_PORT=5432 DB_USER=checkmate DB_PASSWORD=… DB_NAME=checkmate \
  ./bin/scanner restore --in mig.jsonl.gz
```

### From the API

`GET /api/admin/backup?runs=true&audit=true` downloads the same file
(`checkmate-backup-YYYYMMDDTHHMMSSZ.jsonl.gz`). It is reserved
for the administrator (role `admin` with SSO, `ADMIN_TOKEN` with tokens, or
`API_TOKEN` if `ADMIN_TOKEN` is not set) and ends up in the audit log even
though it is a GET: whoever downloads the whole database must leave a trace. Only one
backup at a time (`409` for a second). The file starts streaming right away, without going
through memory; if the export is interrupted midway the file is left without the closing
line, and the restore rejects it. Restoring is done only from the command
line.

```sh
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://checkmate.example.org/api/admin/backup?runs=true" -o checkmate.jsonl.gz
```

### What it contains

| Tables | Always | With `--runs` | With `--audit` |
|---|---|---|---|
| `services`, `hosts`, `port_enables` (inventory) | ✓ | | |
| `workflows`, `nodes`, `edges`, `triggers` | ✓ | | |
| `plugin_state` (the nodes' persistent state, in cleartext) | ✓ | | |
| `relations` (the nodes' materialized relations, for the exposure graph) | ✓ | | |
| `installed_plugins` (the registry, not the binaries) | ✓ | | |
| `findings`, `finding_events`, `asset_meta` (owner, tags, and criticality of hosts) | ✓ | | |
| `users`, `settings` | ✓ | | |
| `workflow_runs`, `node_runs`, `approvals` (approval-gate requests, without the signed links) | | ✓ | |
| `audit_events` | | | ✓ |

Soft-deleted rows (`deleted_at`) are included: the backup is the
database as it is. Without `--runs`, findings and events remain but their
`last_run_id` and `run_id` point to runs that aren't there. The findings'
lifecycle is unaffected: on the next run they are compared against what the
node finds, as always.

What is not there, and never will be:

- **SSO sessions** (`sessions`): they are credentials. After a restore the
  users log in again;
- **the binaries of the installed plugins**: the backup has the registry rows
  (path, checksum, signature), not the files. They must be copied separately:
  `PLUGIN_INSTALL_DIR` (or the MinIO/S3 bucket), `PLUGIN_KEYS_DIR` and
  `PLUGIN_DEPS_DIR`; a plugin whose binary is missing at startup is not
  loaded and the log says so;
- **the secrets encryption key**. Settings pass through exactly as
  they are in the database: the agent's API key stays **encrypted** with
  `CHECKMATE_SECRET_KEY` or with `secret.key`. To use it after the restore the
  server must have the same key; otherwise the console shows
  the setting but the key does not decrypt, and it has to be re-entered. Keep the
  key separate from the backup: whoever has both has the API key in cleartext.

The file still contains the inventory, findings (with their evidence), and the list
of users: treat it as confidential data, like the database.

### The format

```text
{"format":"checkmate-backup","version":1,"created_at":"2026-11-26T10:15:00Z","dialect":"sqlite","runs":true,"audit":false,"tables":["services","hosts",…]}
{"table":"services","row":{"id":1,"name":"SSH","regex":"(?i)^SSH-\\d",…}}
…
{"end":true,"rows":{"services":8,"hosts":12,…}}
```

The first line is the header with the format version; the tables
follow in dependency order (a table after those its foreign
keys point to); the last line counts the rows of each table. The restore
accepts versions up to the one it knows and rejects:

- a file from a later version, coming from a newer checkmate;
- a table or a column this version doesn't know (ignoring it
  would silently lose data);
- a file without the closing line, or with counts that differ from the rows read
  (an interrupted download, a full disk);
- any data after the closing line.

A column the file doesn't have (a backup from an earlier version)
takes the database default.

### The restore

1. creates the missing tables, as the server startup does;
2. checks that the database is empty. The services catalog doesn't count,
   since the server startup fills it on its own, nor does the audit log if the backup doesn't
   contain it: a database just created on a first startup restores without
   `--force`, unless that startup installed the development plugins
   from `PLUGIN_DIR` (rows in `installed_plugins`). Otherwise it stops with
   the list of non-empty tables and exit code `3`;
3. in **a single transaction**: it closes the SSO sessions, empties the tables it
   replaces (all of them, except the audit log when the backup doesn't carry it: a
   restore does not erase the trace of who did what, unless it
   replaces it), writes the rows in batches of 200 with their IDs and verifies the
   closing line;
4. on Postgres it realigns the ID sequences past the highest one restored;
   MySQL and SQLite do it on their own.

If something goes wrong (corrupt file, truncated, a row the database
rejects) the transaction rolls back and the database stays as it was.

**The server must be stopped** during the restore: it writes to the same tables
(cron runs, sessions) and keeps the registry and triggers in memory, which it rereads
only at startup.

### With Docker

In the image (see [DOCKER.md](DOCKER.md)) the same subcommands go
through the entrypoint, which reads secrets as the server does (`DB_PASSWORD_FILE`,
`/run/secrets/...`) and doesn't ask for the sandbox privileges. `docker compose
exec` doesn't go through the entrypoint: call it explicitly, otherwise a
password given as a file won't reach the command.

```sh
# backup of the database in use, in the data volume, with the server running
docker compose exec checkmate docker-entrypoint.sh checkmate backup --out /data/checkmate.jsonl.gz --runs --audit
docker compose cp checkmate:/data/checkmate.jsonl.gz ./checkmate-$(date +%F).jsonl.gz

# restore into an empty database: the server must be stopped
docker compose stop checkmate
docker compose run --rm --no-deps checkmate restore --in /data/checkmate.jsonl.gz
docker compose start checkmate
```

Together with the backup file you should keep the encryption key
(`/data/secret.key` in the volume, or `CHECKMATE_SECRET_KEY`).

### From SQLite to Postgres or MySQL

The move from SQLite (the image default) to Postgres or MySQL, with the
profiles in `docker-compose.yml`:

```sh
# 1. backup from SQLite, with the server stopped for a consistent snapshot
docker compose stop checkmate
docker compose run --rm --no-deps checkmate backup --out /data/mig.jsonl.gz --runs --audit

# 2. in .env: DB_TYPE=POSTGRES, DB_HOST=postgres, DB_NAME=checkmate, DB_PASSWORD=...
#    (MySQL: DB_TYPE=MYSQL, DB_HOST=mysql). Then the empty database:
docker compose --profile postgres up -d postgres

# 3. restore into the new database, and start the server on it
docker compose --profile postgres run --rm --no-deps checkmate restore --in /data/mig.jsonl.gz
docker compose --profile postgres up -d
```

The restore prints the rows per table; for a full check, redo
the backup from the new database and compare the closing lines of the two
files (`gzip -dc FILE | tail -n 1`): they must have the same counts.

`scripts/docker-backup-roundtrip.sh` (`make docker-roundtrip`, and CI) does
all of this on its own: it populates an instance on SQLite (a run, findings, an asset,
the settings, and a node with an output larger than 64 KiB), restores it into an empty
Postgres and MySQL, compares the counts of each table, then starts the
server on each and verifies that the plugins reload from the database and that
a new run and host are saved (on Postgres the sequences must be realigned
by the restore, below).

Differences between dialects that the round trip brings to light:

- **Timestamp precision.** SQLite keeps nanoseconds, Postgres
  microseconds, MySQL milliseconds (`datetime(3)`): moving from SQLite to
  MySQL the timestamps lose the sub-millisecond part. It changes nothing
  for the findings' lifecycle.
- **Long text.** Up to this version the long-text fields (node
  output, finding evidence, plugin manifest) were
  `type:text`, which on MySQL is a 64 KiB `TEXT`: the run of a scanner with
  a larger output wasn't saved, and a backup made on SQLite or
  Postgres wouldn't restore onto MySQL (`Error 1406: Data too long for
  column 'output'`). Now GORM chooses `longtext` on MySQL and `text` on the
  others; at startup the migration converts the columns of an existing MySQL.
  `TestTestoSenzaLimiteSuMySQL` prevents a new field from falling back into
  `TEXT`.

### Backup consistency with the server running

On MySQL and Postgres the export reads everything in a read-only transaction
with `REPEATABLE READ` isolation: it is a consistent snapshot even with the server
working. On SQLite a long transaction would block the server's writes,
so the export reads table by table: a run that finishes during
the backup can show up half-complete (the run without all its nodes, or findings of
an absent run). For an exactly consistent backup on SQLite, stop the
server, or copy the database file with the server stopped.

### A new table

The list of tables is in `services/backup` (`tabelle` and `escluse`).
`TestTabelleComeLaMigrazione` compares that list with the models migrated
at startup (`services/startup`): a new model that appears in neither
of the two fails the test, instead of silently disappearing from every backup.

## Runs awaiting approval

A run stopped at an [approval gate](plugins/approval-gate.md) is `WAITING`: it occupies
nothing (no goroutine, no timeout running) and stays that way
even after a restart. Every minute, and immediately at startup, the server:

- closes as `expired` the requests past their deadline, and the run proceeds
  as the node's `on_timeout` says;
- lets proceed the runs whose decision arrived while the server was
  down, or while the run was finishing stopping.

What to know:

- `CHECKMATE_PUBLIC_URL` composes the links in notifications; without it, the links to the
  console are relative and nodes with `signed_links` fail with an error
  that says so;
- signed links are verified with a key derived from the secrets
  key (`CHECKMATE_SECRET_KEY` or `secret.key`): changing it invalidates the links
  of requests still open, which can be decided from the console anyway;
- a workflow modified while one of its runs is waiting no longer lets
  that run proceed: on the decision the run becomes `FAILED` and says so;
- a `WAITING` run cannot be resumed by hand (`409`); a `FAILED` run with a
  request still open can, and the resume becomes the run that the decision
  lets proceed;
- decisions live in the request (who, from where, when, comment) and,
  like every POST, in the audit log: including the rejected ones (403, 409) and those
  with a signed link (`POST /api/approval-links/decide`, without a user: the
  request records it as "signed link").

## Plugin capabilities

A plugin that declares `capabilities` in the manifest (e.g. `CAP_NET_BIND_SERVICE`
to listen on 137) is installed without them: the log says so ("requests
capabilities …, awaiting an administrator's approval"). They are granted by the
administrator, from the Plugins page or with
`PUT /api/plugins/:id/capabilities`; the grant ends up in the log and
in the audit, and holds until the binary changes. The container must have the
capability (`cap_add` in compose, commented out by default: see
[DOCKER.md](DOCKER.md#privilegi)). Details in
[05-sandbox](plugin-dev/05-sandbox.md#capability-per-plugin).
