# checkmate with Docker

The image contains the server with the console, **all** the subprocess plugins
(69), each in its own rootfs, and the external tools of the plugins that need
them: nmap for `nmap-scan`, nuclei with its templates for
`nuclei-scan`, trivy for `container-scan`, `iac-scan` and `sbom-generate`,
cosign for `image-trust`, Betterleaks (and opengrep, optional) for
`repo-scan`, OWASP ZAP with a JRE for `zap-baseline` (with
`ZAP=1`, the default). The plugins run in the full
sandbox (chroot, namespaces, `nobody`, seccomp, rlimit, cgroup v2), without
`PLUGIN_ALLOW_UNSANDBOXED` and without `--privileged`.

- [Quick start](#avvio-rapido)
- [What's in the image](#cosa-cè-nellimmagine)
- [Volumes](#volumi)
- [Environment variables](#variabili-dambiente)
- [Privileges](#privilegi)
- [Postgres and MySQL](#postgres-e-mysql)
- [nuclei templates and trivy database](#template-di-nuclei-e-database-di-trivy)
- [Upgrading](#aggiornamento)
- [Testing the image](#test-dellimmagine)
- [Common problems](#problemi-frequenti)

## Quick start

```sh
cp .env.example .env
# in .env: API_TOKEN and ADMIN_TOKEN (openssl rand -hex 32, different from each other)
#          ALLOWED_HOSTS with the names the server is reached by
docker compose up -d
docker compose ps          # checkmate must become "healthy"
```

The console is at <http://localhost:8080/>; the API wants
`Authorization: Bearer $API_TOKEN` (operator) or `$ADMIN_TOKEN` (admin). By
default the port is published only on `127.0.0.1`: to expose it set
`CHECKMATE_BIND=0.0.0.0` in `.env`, preferably behind a reverse proxy with TLS. The
server emits `Strict-Transport-Security` only on requests served
directly over TLS; if TLS is terminated by the reverse proxy (plaintext
connection to the app) HSTS must be set on the proxy.

For a trial without configuring anything:

```sh
CHECKMATE_DEMO=1 docker compose up -d
docker compose exec checkmate cat /data/demo-tokens.env
```

In demo mode the entrypoint generates the missing tokens and saves them in the volume.
It is not a production configuration.

Without compose, with the same privileges:

```sh
docker build -t checkmate .
docker run -d --name checkmate -p 127.0.0.1:8080:8080 \
  --env-file .env -v checkmate-data:/data \
  --cap-drop ALL --cap-add SYS_ADMIN --cap-add SYS_CHROOT \
  --cap-add SETUID --cap-add SETGID --cap-add KILL \
  --security-opt no-new-privileges --security-opt apparmor=unconfined \
  --cgroupns=private \
  checkmate
```

## What's in the image

The `Dockerfile` has four stages:

| Stage | Base | What it does |
|---|---|---|
| `ui` | `node:22.23.2-alpine` | `npm ci` and `npm run build` of `web/ui` into `web/dist` |
| `build` | `golang:1.26.11-trixie` | `make plugins` (static subprocess plugins, `CGO_ENABLED=0`, `-trimpath -s -w`) and the host (`CGO` for SQLite) |
| `tools` | `debian:trixie-20261123-slim` | nmap from the distribution; nuclei and trivy from the official releases, with the sha256 of the official checksum files pinned in the `ARG`s, and trivy's sigstore signature verified with cosign (also with sha256, then in the `image-trust` rootfs); Betterleaks with the sha256 of the release `checksums.txt` and, with `OPENGREP=1`, opengrep with the asset's sha256; the nuclei templates of the pinned release; with `ZAP=1` ZAP and the Temurin 21 JRE, with pinned sha256, without the attacking add-ons (active scan, fuzzer, OAST, AJAX spider, ...); a per-plugin rootfs with `scripts/plugin-rootfs.sh` |
| final | `debian:trixie-20261123-slim` | host, plugins, rootfs, entrypoint. Only `ca-certificates` added |

The final image is Debian slim and not distroless because the host is dynamic
(glibc, for SQLite) and the sandbox trampoline is the host itself; the entrypoint
uses `sh`, `mount` and coreutils. nmap, nuclei, trivy, cosign, Betterleaks, opengrep, ZAP and java are **not** installed
in the image: they live only in the rootfs of their respective plugins.

| Version | `ARG` |
|---|---|
| nuclei 3.11.1 | `NUCLEI_VERSION`, `NUCLEI_SHA256_AMD64`, `NUCLEI_SHA256_ARM64` |
| nuclei templates 10.5.2 | `NUCLEI_TEMPLATES_VERSION`, `NUCLEI_TEMPLATES_SHA256` (optional) |
| trivy 0.76.2 | `TRIVY_VERSION`, `TRIVY_SHA256_AMD64`, `TRIVY_SHA256_ARM64` |
| cosign 3.1.4 (build and `image-trust` rootfs) | `COSIGN_VERSION`, `COSIGN_SHA256_AMD64`, `COSIGN_SHA256_ARM64`; `TRIVY_COSIGN=0` skips verifying trivy's signature |
| Betterleaks 1.10.1 (`repo-scan` rootfs) | `BETTERLEAKS_VERSION`, `BETTERLEAKS_SHA256_AMD64`, `BETTERLEAKS_SHA256_ARM64` |
| opengrep 1.33.1 (optional, `repo-scan` rootfs) | `OPENGREP=1` to include it (about +45 MB), `OPENGREP_VERSION`, `OPENGREP_SHA256_AMD64`, `OPENGREP_SHA256_ARM64` |
| OWASP ZAP 2.17.0 (`zap-baseline` rootfs) | `ZAP` (1 = included, 0 = image without ZAP or `zap-baseline`, about 400 MB less), `ZAP_VERSION`, `ZAP_SHA256` (the one from `ZapVersions.xml`) |
| JRE Eclipse Temurin 21 (only for ZAP) | `TEMURIN_RELEASE`, `TEMURIN_FILE_VERSION`, `TEMURIN_SHA256_AMD64`, `TEMURIN_SHA256_ARM64` |
| nmap 7.95 | the one from Debian trixie |
| chrome-headless-shell 158.0.8127.88 (only with `WEB_SCREENSHOT=1`, `web-screenshot` rootfs) | `WEB_SCREENSHOT`, `CHROME_HEADLESS_VERSION`, `CHROME_HEADLESS_SHA256_AMD64`, `CHROME_HEADLESS_SHA256_ARM64` |

Architectures: `linux/amd64` and `linux/arm64`.

Size: about 870 MB (arm64), of which 100 MB is the Debian base, 60 MB
the host, 295 MB the 69 plugins, 430 MB the rootfs (nuclei and its 14,000
templates, trivy, nmap with its data). On each plugin startup the host copies
its binary into `/plugin.bin` of its rootfs (the kernel resolves
the executable after the chroot): in the container's writable layer this
takes up about another 300 MB.

### One rootfs per plugin

Each binary in `PLUGIN_DIR` (`/opt/checkmate/plugins`) has a rootfs with the
same name in `PLUGIN_DEPS_DIR` (`/opt/checkmate/deps`), which the seed assigns
to it itself. Each one has its own, not a shared one, because the host copies the
plugin into `/plugin.bin` of the rootfs on each startup: two plugins in the same
rootfs would swap their binary. This way **no** plugin runs outside the
sandbox, not even those that declare no dependencies.

Each rootfs has `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`,
`/tmp` (1777), the CA bundle (`/etc/ssl/certs/ca-certificates.crt`, for the
plugins that speak HTTPS) and `resolv.conf`/`hosts`, which the entrypoint refreshes
on each startup with the container's own (with compose the resolver is
`127.0.0.11`, reachable because the plugins share the container's
network). In addition:

- `nmap-scan`: nmap, its libraries and `/usr/share/nmap`;
- `nuclei-scan`: nuclei and the templates in `/usr/share/nuclei-templates`;
- `container-scan`: trivy and the cache in `/var/lib/trivy`, owned by `nobody`;
- `iac-scan`: the same trivy, without a database (the configuration checks
  are embedded in the binary); the cache goes in a per-run folder under `/tmp`.
- `sbom-generate`: the same trivy, without the vulnerability database (an
  SBOM format does not look them up); the cache goes in a per-run folder, or in
  `/var/lib/trivy` (owned by `nobody`) with `"cache_dir": "/var/lib/trivy"`;
- `image-trust`: cosign, with the sigstore TUF root in a per-run folder
  under `/tmp` (downloaded through the netguard proxy on each verification);
- `repo-scan`: Betterleaks and, with `OPENGREP=1`, opengrep. Neither of them
  does networking (the clone is done by the plugin, via netguard). No rule from the
  Semgrep Registry: a rules pack with a suitable license is mounted into the
  rootfs (for example in `/opt/checkmate/deps/repo-scan/opt/rules`) and
  pointed to in `sast_rules_dir` (`/opt/rules`).
- `zap-baseline` (only with `ZAP=1`): ZAP in `/opt/zap` (`zap.jar` and the
  add-ons in `plugin/`), the JRE in `/opt/zap/jre`, `java` in `/usr/bin` with a
  relative link and the system libraries it needs. ZAP runs only
  behind the netguard proxy and asks for the image's `PLUGIN_MEMORY_MB=2048`,
  `PLUGIN_CPU_SECONDS=600` profile.
- `web-screenshot`, only with `WEB_SCREENSHOT=1`: chrome-headless-shell in
  `/opt/chrome-headless-shell`, its libraries, the NSS ones and the fonts
  (see [below](#web-screenshot-chromium)). Without it, the plugin binary is
  not in the image.

There is also an empty `base` rootfs, for the static plugins installed via API
(`"rootfs": "base"`).

The `.so` plugins (in-process, no sandbox) are not in the image: the
`hello-scan` and `port-report` examples are present in subprocess form.
`install-repo` requires the Go toolchain, which the image does not have: plugins are
installed by uploading the binary (`POST /api/plugins/install`).

## Volumes

| Path | Compose volume | Content |
|---|---|---|
| `/data` | `checkmate-data` | `checkmate.db` (SQLite), `secret.key`, `storage/` (files and binaries installed via repository), `plugins/installed/` (plugins installed via API), `plugins/keys/` (trusted keys for signing), `tmp/`, `demo-tokens.env` in demo mode |
| `/opt/checkmate/deps/container-scan/var/lib/trivy` | `trivy-cache` | trivy database and cache: survives image upgrades |
| `/var/lib/postgresql/data` (`postgres` service) | `postgres-data` | `postgres` profile |
| `/var/lib/mysql` (`mysql` service) | `mysql-data` | `mysql` profile |

The backup of an instance is the backup of the database (see
[OPERATIONS.md](OPERATIONS.md#backup-e-ripristino)) plus `secret.key` and
`plugins/` from `/data`.

## Environment variables

All of the server's (list in the [README](../README.md#configurazione)) and
in [.env.example](../.env.example), with these defaults in the image:

| Variable | Default in the image |
|---|---|
| `BIND_ADDR` | `0.0.0.0` |
| `PORT` | `8080` |
| `DB_TYPE`, `DB_NAME` | `SQLITE`, `/data/checkmate.db` |
| `CHECKMATE_SECRET_KEY_FILE` | `/data/secret.key` |
| `FILE_STORAGE_TYPE`, `LOCAL_PATH_STORAGE` | `LOCAL`, `/data/storage` |
| `PLUGIN_DIR`, `PLUGIN_DEPS_DIR` | `/opt/checkmate/plugins`, `/opt/checkmate/deps` |
| `PLUGIN_INSTALL_DIR`, `PLUGIN_KEYS_DIR`, `PLUGIN_CLONE_DIR` | `/data/plugins/installed`, `/data/plugins/keys`, `/data/tmp` |
| `PLUGIN_MEMORY_MB`, `PLUGIN_CPU_SECONDS`, `PLUGIN_FILE_SIZE_MB` | `2048`, `600`, `4096` (below) |
| `TRIVY_CACHE_DIR`, `PLUGIN_ENV_ALLOW` | `/var/lib/trivy`, `TRIVY_CACHE_DIR` |

The plugin limits are wider than the server defaults (512 MiB, 60 s,
1 GiB): nuclei loads the template catalog and with 512 MiB it dies with
`out of memory` before starting (it wants about 1 GiB); the trivy database
exceeds 1 GiB and downloading it fails with `file too large`; a long scan
exceeds 60 s of CPU. They apply to all plugins; for an overall cap
limit the container.

The `checkmate` service in `docker-compose.yml` already has **log
rotation** (`logging: json-file` with `max-size: 10m`, `max-file: 5`), which keeps
the logs from growing until they fill the disk. The container's **resource caps**
(`mem_limit`, `cpus`, `pids_limit`) are present but **commented out**, with
reasonable starting values: a cap that is too low stops nuclei/trivy, so they must be
chosen based on the host's RAM/CPU and on `FLOW_MAX_PARALLEL` (with 4 heavy
nodes in parallel you need about `PLUGIN_MEMORY_MB` × 4 plus the server) and then
uncommented. The compose limits apply to everything, plugins included.

Besides the container caps, two application-level limits reduce the risk that
the scanner becomes a DoS amplifier or that a single principal saturates
host and network (defaults designed not to hinder normal use): a **global
semaphore** `MAX_ESECUZIONI_CONCORRENTI` (default 8, 0 = unlimited) on
simultaneous plugin/node executions, and a **per-principal rate limiter**
on the endpoints that start executions and on the LLM test,
`RATE_LIMIT_AVVII_PER_MINUTO` (default 120, 0 = disabled) with burst
`RATE_LIMIT_AVVII_BURST`, which beyond the threshold replies `429` with `Retry-After`.
Both in [.env.example](../.env.example).

`PLUGIN_ENV_ALLOW` includes `TRIVY_CACHE_DIR`, so trivy uses the volume's cache
without `cache_dir` in the node config: whoever changes the list must
keep it.

The secrets that plugins send to a host chosen in the workflow (Jira or
DefectDojo tokens, registry credentials, SSH and WinRM passwords, Kubernetes
tokens) go out only to the hosts they are bound to in
`PLUGIN_SECRET_HOSTS`, in the `.env`: for example
`PLUGIN_SECRET_HOSTS=JIRA_TOKEN@jira.example.com,SSH_PW@*.corp.example.com`.
It does not go in `PLUGIN_ENV_ALLOW`. The allowed forms are in
[SECURITY](SECURITY.md#legame-segreto-host).

Entrypoint variables:

| Variable | Default | Effect |
|---|---|---|
| `CHECKMATE_DEMO` | `0` | `1` generates the missing tokens in `/data/demo-tokens.env` and skips the token checks |
| `CHECKMATE_CGROUP` | `auto` | `auto` sets up the plugin cgroup and, if it cannot, warns and continues; `required` does not start without a cgroup; `off` does not try |
| `<VAR>_FILE` | — | For `API_TOKEN`, `ADMIN_TOKEN`, `METRICS_TOKEN`, `DB_PASSWORD`, `OIDC_CLIENT_SECRET`, `MINIO_SECRET_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`: the value is read from the file. Without `_FILE` the docker secret `/run/secrets/<lowercase var>` also applies |

The entrypoint, before starting the server:

1. reads the secrets from the files;
2. uses `CHECKMATE_SECRET_KEY` (also from `/run/secrets/checkmate_secret_key`)
   or, without it, generates `/data/secret.key` (0600) on first startup, and never
   overwrites it;
3. **refuses to start** without `API_TOKEN` or SSO (`OIDC_ISSUER`), with a
   sample token (`cambiami`, `changeme`, ...) or one shorter than 24
   characters, unless `CHECKMATE_DEMO=1`; with `DB_TYPE=POSTGRES`/`MYSQL` also
   without `DB_PASSWORD` or with a trivial password (this check applies
   to `backup`/`restore` too); it adds `localhost` to `ALLOWED_HOSTS` for
   the healthcheck;
4. checks the sandbox capabilities (below) and, if any are missing, stops with
   the list instead of letting all 69 plugins fail one by one;
5. prepares the plugins' cgroup v2 and exports `PLUGIN_CGROUP_PARENT`;
6. refreshes `resolv.conf` and `hosts` in the rootfs.

`backup` and `restore` as a command (`docker compose run --rm checkmate
backup ...`) do only steps 1 and 2.

## Privileges

The server runs as **root in the container**, but with five capabilities instead
of docker's fourteen defaults, and without `--privileged`. The plugins
run as `nobody` (65534), without capabilities, with `no_new_privs` and their
own seccomp filter. Each privilege serves a precise step of the
trampoline ([plugin-dev/05-sandbox.md](plugin-dev/05-sandbox.md)):

| Setting | Why |
|---|---|
| `cap_add: SYS_ADMIN` | Create the plugin's mount, PID, IPC and UTS namespaces (`clone` with `CLONE_NEW*`), make mount propagation private and mount `/proc` in the rootfs; at startup, remount `/sys/fs/cgroup` writable for the plugins' cgroup |
| `cap_add: SYS_CHROOT` | The `chroot` into the plugin's rootfs |
| `cap_add: SETUID`, `SETGID` | Switch to `PLUGIN_UID`/`PLUGIN_GID` (nobody) and drop the supplementary groups |
| `cap_add: KILL` | Terminate the plugins, which run with a different uid (timeout, shutdown) |
| `cap_drop: ALL` | All the other default capabilities (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `MKNOD`, `NET_RAW`, ...) are not needed: the server does not read other users' files nor create devices |
| `cap_add: NET_BIND_SERVICE`, `NET_RAW` (commented out) | Only if an administrator grants that capability to a plugin ([05-sandbox.md](plugin-dev/05-sandbox.md#capability-per-plugin)): the server can give a plugin only what it has, and a plugin with a capability the container does not have will not start. The other plugins remain without |
| `cap_add: NET_ADMIN` (commented out) | Only with `PLUGIN_NETNS=on` ([per-execution network namespace](DESIGN-SANDBOX-RETE.md)): the **host** needs it to bring up `lo` (and in the future veth/nft) in the netns dedicated to the plugin. No plugin receives it. It does not widen the surface beyond `SYS_ADMIN`, which the container already has and which is strictly more powerful. Without it, the entrypoint downgrades `PLUGIN_NETNS` to `off` with a warning (`required` instead fails the startup) |
| `security_opt: apparmor:unconfined` | The `docker-default` AppArmor profile forbids `mount`: without this, the trampoline does not mount `/proc` and no plugin starts. It is needed on hosts with AppArmor (Ubuntu, Debian); on Docker Desktop and on hosts without AppArmor it has no effect. Alternatively, a profile derived from `docker-default` that allows `mount fstype=proc` and the remount of `/sys/fs/cgroup` |
| `security_opt: no-new-privileges:true` | No container process can gain privileges via a setuid binary. It does not get in the sandbox's way, which already starts with the capabilities it needs |
| seccomp | The docker default profile stays: with `CAP_SYS_ADMIN` it allows `unshare`, `mount`, `clone` with the namespace flags and `clone3` (used for `CLONE_INTO_CGROUP`) on its own. No custom profile |
| `cgroup: private` | The container sees its own cgroup as the root of `/sys/fs/cgroup` (docker's default on cgroup v2, made explicit for hosts configured differently) |

The cgroup: the entrypoint remounts `/sys/fs/cgroup` writable (only in the
container's mount namespace: with `cgroupns=private` it is the container's
subtree and nothing else), moves its own processes into `host/`, enables the
`pids` controller and creates `plugins/`. Each plugin is born in a
`plugins/plugin-*` cgroup with `pids.max` = `PLUGIN_MAX_PIDS` (256). The
container's cgroup stays under docker's control: the compose limits
(`mem_limit`, `pids_limit`, `cpus`) apply to everything, plugins included.

Why root in the container cannot be done without: chroot and namespaces
must be created in the user namespace where the rootfs lives, and a non-root
process does not have `CAP_SYS_ADMIN` there. The sandbox does not use `CLONE_NEWUSER`
(it would make the chroot impossible for an unprivileged host). With
`userns-remap` or rootless docker the container's "root" is already an
unprivileged host user: it is the most restrictive configuration, but it has not
been verified with this image (mounting `/proc` in a non-initial user
namespace has additional constraints).

What is not needed: `--privileged`, `CAP_NET_RAW` (nmap uses
`-sT`, connect scan; `-O` would require `PLUGIN_UID=0` and `NET_RAW`; a plugin
that needs it receives it on its own, with the grant and the commented-out
`cap_add`), access
to the docker socket (trivy analyzes images from the registry,
`image_source: remote`).

`CAP_NET_ADMIN` is not needed in the default configuration: the host requires it
**only** if the per-execution network namespace is enabled
([`PLUGIN_NETNS=on`](DESIGN-SANDBOX-RETE.md)), to bring up `lo` in the plugin's
netns. It must be added to `cap_add` (the commented-out line) together with the flag; it
does not widen privileges beyond `SYS_ADMIN`, already present and strictly more
powerful. Without the capability, with `PLUGIN_NETNS=on` the entrypoint falls back to the
current behavior (shared netns) and reports it in the logs.

What remains open: the plugins' network is the container's (no
`CLONE_NEWNET`, a scanner must reach the network). A plugin therefore reaches
the other services on the compose network, including the database: for
this reason Postgres and MySQL have a password, and the calls toward destinations
chosen by the user go through netguard ([05-sandbox.md](plugin-dev/05-sandbox.md#rete-in-uscita-netguard)).

## Postgres and MySQL

The default database is SQLite in the volume. With Postgres, in `.env`:

```sh
DB_TYPE=POSTGRES
DB_HOST=postgres
DB_NAME=checkmate
DB_PASSWORD=...        # openssl rand -hex 24
```

and then `docker compose --profile postgres up -d`. With MySQL `DB_TYPE=MYSQL`,
`DB_HOST=mysql` and `--profile mysql`. The server waits for the database to be
healthy. On the compose network the database has no TLS: compose sets
`DB_SSLMODE=disable` and `DB_TLS=false`; with an external, non-loopback database
they must be set to `verify-full` / `true`. If you leave them **empty** and `DB_HOST` is not
loopback, the server picks a safe default on its own (`sslmode=require` /
`tls=true`) and writes it in the logs; for the old opportunistic behavior
set `DB_SSLMODE=prefer` / `DB_TLS=preferred`. `DB_PORT` defaults to 5432
or 3306.

With `DB_TYPE=POSTGRES` or `MYSQL` the entrypoint **refuses to start** without
`DB_PASSWORD` or with a trivial value (`password`, `postgres`, ...): the plugins
run on the same compose network and reach the database directly
(see [Privileges](#privilegi)), so a weak password bypasses the
API/Guard layer, and an empty one sends the Postgres image into a crash loop. The password
can also be passed with `DB_PASSWORD_FILE` or a docker secret. SQLite has no
password and is not affected by the check.

Moving an instance from SQLite to Postgres or MySQL:
[OPERATIONS.md](OPERATIONS.md#da-sqlite-a-postgres-o-mysql).

## nuclei templates and trivy database

**nuclei templates.** They are those of the release pinned by
`NUCLEI_TEMPLATES_VERSION`, taken at build time: the plugin passes
`-disable-update-check` and does not update them on its own. To update them you
rebuild the image:

```sh
docker build -t checkmate --build-arg NUCLEI_TEMPLATES_VERSION=10.6.0 .
```

(the release is at <https://github.com/projectdiscovery/nuclei-templates/releases>;
with `NUCLEI_TEMPLATES_SHA256` you also pin the archive's content).
Without rebuilding, a templates directory can be mounted over the image's one,
read-only and readable by `nobody`:

```yaml
    volumes:
      - ./nuclei-templates:/opt/checkmate/deps/nuclei-scan/usr/share/nuclei-templates:ro
```

**trivy database.** By default the image does not contain it: on the first
scan trivy downloads it (about 1.8 GB from `mirror.gcr.io`/`ghcr.io`) into the
`trivy-cache` volume and then updates it on its own when it is old. For
installations without Internet access:

```sh
docker build -t checkmate --build-arg TRIVY_DB=1 .                    # vulnerability database
docker build -t checkmate --build-arg TRIVY_DB=1 --build-arg TRIVY_JAVA_DB=1 .   # the jar one too
```

For the SAST of [repo-scan](plugins/repo-scan.md):

```sh
docker build -t checkmate --build-arg OPENGREP=1 .
```

and in the `container-scan` nodes `"skip_db_update": true` (with `"offline_scan":
true` if there is not even Maven Central). The `trivy-cache` volume is
initialized from the image only when it is empty: after rebuilding with a
more recent database it must be removed (`docker compose down`, `docker volume rm
checkmate_trivy-cache`). To update the database without rebuilding,
with the server running:

```sh
docker compose exec checkmate sh -c 'chroot --userspec=65534:65534 /opt/checkmate/deps/container-scan \
  /usr/local/bin/trivy image --download-db-only --no-progress --cache-dir /var/lib/trivy'
```

**nuclei and trivy versions.** Change the `Dockerfile`'s `ARG`s with
the checksum from the new release's `*_checksums.txt` file:

```sh
v=3.12.0
curl -sL https://github.com/projectdiscovery/nuclei/releases/download/v$v/nuclei_${v}_checksums.txt | grep linux_
```

For trivy, besides the checksum, the build verifies with cosign the
`trivy_<v>_<arch>.tar.gz.sigstore.json` bundle of the release: the certificate must
be that of the `reusable-release.yaml` workflow of `aquasecurity/trivy` at the
`v<v>` tag, issued for GitHub Actions. A release signed elsewhere, or an
archive replaced after signing, stop the build. The verification downloads the
Sigstore root of trust: a build without access to Sigstore is done with
`--build-arg TRIVY_COSIGN=0`, and only the checksum remains. cosign is needed only
in the `tools` stage and does not reach the image.

## web-screenshot (Chromium)

[web-screenshot](plugins/web-screenshot.md) photographs pages with
chrome-headless-shell (Chrome for Testing), about 300 MB across binary,
libraries and fonts: most installations do not want it, and
the default image does not contain it (nor does it contain the plugin). The profile
with Chromium is chosen at build time:

```sh
docker build -t checkmate --build-arg WEB_SCREENSHOT=1 .
# or, with compose: WEB_SCREENSHOT=1 in .env, then
docker compose build && docker compose up -d
```

The zip of the release pinned in the `ARG`s is verified with its sha256
(Google does not publish a checksum file: the value is the one on the
Chrome for Testing page) and goes only in the `web-screenshot` rootfs; a missing
library fails the build, not the plugin. At runtime it needs:

- the netguard proxy (`PLUGIN_NETGUARD_PROXY`, on by default): without it, the
  plugin does not start, because Chromium would open the connections on its own;
- `PLUGIN_MEMORY_MB` ≥ 1536 (the image uses 2048) and a few dozen
  processes and threads (`PLUGIN_MAX_PIDS`, 256).

To update it, change `CHROME_HEADLESS_VERSION` and the two sha256s with
those of the new release:

```sh
v=158.0.8127.88
for a in linux64 linux-arm64; do curl -sL "https://storage.googleapis.com/chrome-for-testing-public/$v/$a/chrome-headless-shell-$a.zip" | sha256sum; done
```

## Upgrading

```sh
git pull
docker compose build
docker compose up -d
```

- The database migrates itself on startup. Before an upgrade it is worth
  a backup ([OPERATIONS.md](OPERATIONS.md#con-docker)).
- The image's plugins realign themselves: the record of a plugin whose
  binary has changed does not pass the integrity check, it is
  disabled (in the log a line `SICUREZZA: plugin ... NON caricato e
  disabilitato`) and immediately reinstalled from the seed with the new checksum. After
  an upgrade that line is expected for the changed plugins; outside of an
  upgrade it is not, and it should be investigated.
- The plugins installed via API are in `/data/plugins/installed` and
  remain. If they used an image rootfs, they find it again.
- `secret.key` stays in the volume: the encrypted settings remain readable.
- On MySQL the first startup after this version converts the long-text
  columns from `TEXT` to `LONGTEXT` (see
  [OPERATIONS.md](OPERATIONS.md#da-sqlite-a-postgres-o-mysql)): on a
  large database the `ALTER TABLE` takes a while.

## Testing the image

```sh
make docker-build       # docker build -t checkmate:dev .
make docker-smoke       # scripts/docker-smoke.sh
make docker-roundtrip   # scripts/docker-backup-roundtrip.sh
```

`scripts/docker-smoke.sh` starts the stack with the `test` profile (an nginx as
target) in a separate compose project, which does not read the repository's
`.env`, and verifies that: the server becomes healthy; all 69 plugins
are loaded, including `nmap-scan`, `nuclei-scan` and `container-scan`; the
plugins' cgroup is active (`CHECKMATE_CGROUP=required`); each plugin
has a rootfs; a port-scan + http-headers + nuclei-scan (only the
`tech` tag) + nmap-scan workflow against `http://web` ends with `SUCCESS` and finds
port 80; with an image built with `WEB_SCREENSHOT=1`, also that
web-screenshot is loaded and photographs `http://web`. Then it tears everything down, volumes included (`SMOKE_KEEP=1` leaves it
running). CI runs both of them, without pushing the image.

## Common problems

**`entrypoint: ERRORE: mancano le capability del sandbox dei plugin`.** The
container started without `cap_add`: it must be started with `docker-compose.yml` or
with the [Quick start](#avvio-rapido) flags.

**`trampolino plugin: mount di /proc ...: permission denied`** in the log, and the
plugins do not load. AppArmor: `apparmor:unconfined` (or the custom
profile) is missing. On a host with SELinux in enforcing mode (not verified) you may
also need `label:disable`.

**`ATTENZIONE: cgroup per i plugin non disponibile`.** Without the cgroup the
plugins start, but with no limit on processes and threads. Causes: cgroup v1 on
the host (`stat -fc %T /sys/fs/cgroup` must say `cgroup2fs`), `cgroup: host`,
the `pids` controller not delegated to the container. `CHECKMATE_CGROUP=required`
fails the startup instead of warning.

**`API_TOKEN è un valore d'esempio` / `è troppo corto`.** Generate the tokens
with `openssl rand -hex 32`. `ADMIN_TOKEN` and `METRICS_TOKEN` must be
different from `API_TOKEN`.

**`403 host non consentito`.** The name used in the browser (or by the proxy, `Host`
header) must be added to `ALLOWED_HOSTS`.

**nuclei-scan: `fatal error: runtime: out of memory`.** `PLUGIN_MEMORY_MB`
has been lowered below the roughly 1024 MiB that nuclei asks for the templates, or
overridden by an empty `PLUGIN_MEMORY_MB=` in `.env` (an empty variable in
`env_file` means the empty string, not the image default).

**container-scan: `write /var/lib/trivy/db/trivy.db: file too large`.** The
same for `PLUGIN_FILE_SIZE_MB`: the trivy database exceeds 1 GiB.

**container-scan: `failed to download vulnerability DB`** in an environment
without Internet. Build the image with `TRIVY_DB=1` and use
`skip_db_update` in the nodes.

**A plugin does not resolve names.** The rootfs receive the container's
`resolv.conf` on each startup: after changing the container's DNS it is enough to
restart it.

**`handshake ... EOF` for a plugin installed via API.** The binary is
dynamic and there is no libc in the rootfs: it must be compiled with `CGO_ENABLED=0`
([05-sandbox.md](plugin-dev/05-sandbox.md#binari-statici)).

**Disk space.** The build uses the BuildKit caches (Go modules, build
cache, npm): `docker builder prune` frees them. The rebuilt images
remain as `<none>`: `docker image prune`.
