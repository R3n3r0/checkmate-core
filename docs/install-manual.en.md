# Install from source

Build and run checkmate directly on your machine. For a batteries-included
setup that bundles every plugin and its external tools (nmap, nuclei, trivy,
ZAP…), use the [Docker image](DOCKER.md) instead.

## Requirements

- **Go 1.26+** (the repository pins `toolchain go1.26.12`).
- **make** and **git**.
- **Linux or macOS**. CGO is not required — the server and the subprocess
  plugins build with `CGO_ENABLED=0`.
- **SQLite** works out of the box (a single file, no server). PostgreSQL and
  MySQL are optional — see [Database](#database).

The web console is already built and embedded in the binary, so you do **not**
need Node.js or a frontend build to run the server.

!!! note "External tools"
    A few plugins shell out to external programs (`nmap-scan` → nmap,
    `nuclei-scan` → nuclei, `container-scan` → trivy, `zap-baseline` → OWASP
    ZAP, and so on). The core scan and all the native checks work without them;
    install only the tools for the plugins you use, or run the
    [Docker image](DOCKER.md), which ships them all.

## Build and run

```sh
git clone https://github.com/R3n3r0/checkmate-core.git checkmate
cd checkmate
make plugins                 # build the plugin binaries into plugins/bin
go build -o bin/scanner .    # build the server (web console embedded)
./bin/scanner                # starts on http://127.0.0.1:8080
```

Open <http://127.0.0.1:8080> in a browser. On loopback no authentication token
is required, so you can start creating and running workflows straight away — see
the [usage examples](examples.md).

## Configuration

checkmate is configured through environment variables, or a `.env` file in the
working directory. Start from the example:

```sh
cp .env.example .env
```

The variables that matter most:

| Variable | Default | Meaning |
|---|---|---|
| `API_TOKEN` | — | Bearer token for the **operator** role (run scans, manage workflows). |
| `ADMIN_TOKEN` | — | Bearer token for the **admin** role (settings, backup, audit). Must differ from `API_TOKEN`. |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated host names the server will answer on. |
| `DB_TYPE` | `SQLITE` | `SQLITE`, `POSTGRES` or `MYSQL`. |
| `DB_NAME` | `/data/checkmate.db` | SQLite file path, or the database name for PostgreSQL/MySQL. |

Generate the two tokens with different random values:

```sh
openssl rand -hex 32   # API_TOKEN
openssl rand -hex 32   # ADMIN_TOKEN (must be different)
```

Once set, the API expects `Authorization: Bearer $API_TOKEN` for operator calls
and `Authorization: Bearer $ADMIN_TOKEN` for admin calls.

## Database

SQLite is the default and needs no setup: one file, created on first start. To
use a server database, set `DB_TYPE` and the connection variables:

```sh
DB_TYPE=POSTGRES     # or MYSQL
DB_HOST=localhost
DB_NAME=checkmate
DB_USER=checkmate
DB_PASSWORD=change-me
```

The tables are created and migrated automatically at startup. The same backup
file restores across all three dialects — see the
[Docker guide](DOCKER.md#postgres-and-mysql) and
[Operations](OPERATIONS.md) for details.

## Exposing the server

By default the server binds to loopback only. To reach it from other hosts, set
a bind address and **always** set the tokens first:

```sh
CHECKMATE_BIND=0.0.0.0
API_TOKEN=...
ADMIN_TOKEN=...
ALLOWED_HOSTS=scanner.example.com
```

Put it behind a reverse proxy that terminates TLS. The server emits
`Strict-Transport-Security` only on requests it serves directly over TLS; if the
proxy terminates TLS, set HSTS on the proxy. See the
[production checklist](MESSA-IN-PRODUZIONE.md) before exposing it.

## Next steps

- **[Usage examples](examples.md)** — create and run your first workflow.
- **[Install with Docker](DOCKER.md)** — the batteries-included alternative.
- **[Developer guide](plugin-dev/README.md)** — write your own plugin.
