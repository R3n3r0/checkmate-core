<div align="center">

# checkmate

### Continuous vulnerability scanning you extend yourself.

An open-core platform for continuous security scanning: composable workflows,
plugins you can write in any language, and a governance layer — built in Go.

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-backend-00ADD8)
![Status](https://img.shields.io/badge/status-beta-orange)
[![Docs](https://img.shields.io/badge/docs-r3n3r0.github.io-teal)](https://r3n3r0.github.io/checkmate-core/)
[![Discord](https://img.shields.io/badge/Discord-join%20chat-5865F2?logo=discord&logoColor=white)](https://discord.gg/zRRWkYaQx)
[![Telegram](https://img.shields.io/badge/Telegram-announcements-26A5E4?logo=telegram&logoColor=white)](https://t.me/+e_T7joVfWFkwZDU0)

### 📖 [Read the documentation →](https://r3n3r0.github.io/checkmate-core/)

<img src="docs/images/hub-demo.gif" alt="Workflow Hub: pick a ready-made playbook and it becomes a runnable workflow" width="100%">

<sub>Pick a ready-made playbook from the Workflow Hub — it becomes a workflow you can run, schedule and edit.</sub>

</div>

---

## What is checkmate?

Most scanners give you a snapshot. checkmate gives you a **process**: scheduled
checks, history per host, findings correlated run over run, and a governance
layer deciding what runs and who can run it. It ships with a native detection
engine — a Go-native replacement for the short tail of nuclei-style checks — and
a plugin system you extend without limits.

It is **not** the next scanner you throw away after one report. It is the engine
a team configures once and reuses.

## Highlights

- **Continuous, not one-shot** — a cron scheduler, finding history per host, and
  run-over-run correlation (new / changed / reopened / resolved).
- **Composable workflows** — a typed DAG of plugins; data crosses edges by named
  ports, validated before a run starts.
- **Plugins in any language, sandboxed** — three runtimes: in-process `.so`
  (trusted, hot paths), isolated `subprocess` (the default), and **WebAssembly**
  via [wazero](https://wazero.io) for effect-free plugins with no network or disk.
- **Governance built in** — a policy layer, per-plugin declared *effects*,
  risk-based SLAs, an approval gate, and an audit log.
- **80+ plugins out of the box** — fetchers, a declarative detection engine,
  recon, correlation, scoring, reporting, and more.

## See it

A single run of `http-headers → detect → collect` against a deliberately
vulnerable local target, end to end:

![A workflow running in checkmate: fetch, detect, collect](docs/images/run-demo.gif)

| Dashboard | Findings |
|---|---|
| ![Dashboard](docs/images/dashboard.jpg) | ![Findings grouped by host](docs/images/findings.jpg) |

The current exposure at a glance, and findings grouped by host with a risk-based
SLA on each. The workflow itself is a DAG with typed input/output ports:

![Workflow DAG with typed ports](docs/images/workflow-dag-zoom.png)

Every plugin declares its typed input/output ports and its effects — browse the
catalog and compose them into workflows:

![Plugin catalog](docs/images/plugins.jpg)

## Quick start

Requires Go (1.26+) and `make`.

```sh
git clone https://github.com/R3n3r0/checkmate-core.git checkmate && cd checkmate
make plugins                 # build the plugin binaries into plugins/bin
go build -o bin/scanner .    # build the server (UI is embedded)
./bin/scanner                # http://127.0.0.1:8080  (SQLite by default, loopback-only)
```

Open `http://127.0.0.1:8080`, create a workflow in the console (or via the API),
and run it. On loopback no auth token is required; for anything exposed, set
`API_TOKEN` or configure SSO (see [the overview](https://r3n3r0.github.io/checkmate-core/OVERVIEW.it/)).

### Or run with Docker

A prebuilt image is published to GHCR on every release — no build step:

```sh
docker run -d --name checkmate -p 127.0.0.1:8080:8080 \
  -v checkmate-data:/data \
  --cap-drop ALL --cap-add SYS_ADMIN --cap-add SYS_CHROOT \
  --cap-add SETUID --cap-add SETGID --cap-add KILL \
  --security-opt no-new-privileges --security-opt apparmor=unconfined \
  --cgroupns=private \
  ghcr.io/r3n3r0/checkmate-core:latest
# http://127.0.0.1:8080  (SQLite, loopback-only, no token)
```

The plugin sandbox needs those few Linux capabilities. For Compose, databases and
production settings, see [Install with Docker](https://r3n3r0.github.io/checkmate-core/DOCKER/).

## Write a plugin

Writing a plugin is the most useful thing you can contribute — the whole design
exists to be extended. A scaffolder gets you a working plugin in minutes:

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings   # -> plugins/my_check
go test ./plugins/my_check
CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
```

Then follow the **[developer guide](https://r3n3r0.github.io/checkmate-core/plugin-dev/)**:
the contract, findings, the three runtimes, the sandbox, testing, packaging,
plugins in other languages, and WebAssembly.

## Documentation

**📖 Full documentation site: <https://r3n3r0.github.io/checkmate-core/>** —
searchable, paginated, **available in English and Italian** (use the language
switcher in the header), rebuilt by CI on every push to `main`.

- **[Install from source](https://r3n3r0.github.io/checkmate-core/install-manual/)** or **[with Docker](https://r3n3r0.github.io/checkmate-core/DOCKER/)** — get it running.
- **[Usage examples](https://r3n3r0.github.io/checkmate-core/examples/)** — create and run your first workflow, with screenshots.
- **[Developer guide](https://r3n3r0.github.io/checkmate-core/plugin-dev/)** — build a plugin, step by step.
- **[Architecture overview](https://r3n3r0.github.io/checkmate-core/OVERVIEW/)** — engine, API, deployment, operations.
- **[Security model](https://r3n3r0.github.io/checkmate-core/SECURITY/)** — threat model and the sandbox design.
- **[Plugin reference](https://r3n3r0.github.io/checkmate-core/PLUGINS/)** — every bundled plugin, one page each.

> 🇮🇹 Documentazione in italiano: <https://r3n3r0.github.io/checkmate-core/it/>

## Open core

checkmate is developed as **open core**. This repository is the open edition
under AGPL-3.0: the scanning engine, the three plugin runtimes, the
governance/policy layer, workflow orchestration, the web console, and the native
plugins. Some enterprise capabilities (connectors to enterprise systems,
commercial threat-intel feeds, cloud/Kubernetes/identity audits) and the hosted
cloud service are part of a separate commercial edition. See [NOTICE](NOTICE).

## Community

- 💬 **[Discord](https://discord.gg/zRRWkYaQx)** — questions, help building plugins, and showing what you've built; the fastest way to reach the maintainers and other users.
- 📣 **[Telegram](https://t.me/+e_T7joVfWFkwZDU0)** — release announcements and project news.
- 🗂️ **[GitHub issues](https://github.com/R3n3r0/checkmate-core/issues)** — bugs and feature requests (use the templates).

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Contributing

Contributions are welcome — start with [CONTRIBUTING.md](CONTRIBUTING.md) and the
[developer guide](https://r3n3r0.github.io/checkmate-core/plugin-dev/). The project follows a
[Code of Conduct](CODE_OF_CONDUCT.md), and contributions are accepted under the
[CLA](CLA.md).

## Security

Please report vulnerabilities privately — see [.github/SECURITY.md](.github/SECURITY.md).
Do not open a public issue for a security problem.

## License

[GNU AGPL-3.0](LICENSE). See [NOTICE](NOTICE) for the open-core statement and
third-party components.
