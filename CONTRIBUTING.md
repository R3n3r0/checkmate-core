# Contributing to checkmate

Thanks for your interest in checkmate. The project is open-core: the scanning
engine, the plugin runtimes and a broad set of native plugins are open source
under **AGPL-3.0**; some enterprise capabilities live in a separate commercial
edition. Contributions to the open core are very welcome — **writing a new
plugin is the single most useful thing you can contribute**, because the whole
design exists to be extended.

This file covers *how to contribute*. The *how to build a plugin* material is
large and already written: start at **[`docs/plugin-dev/`](docs/plugin-dev/README.md)**.

> Most of the in-repo documentation is in Italian; the contributor-facing files
> (this one, the code of conduct, the templates) are in English for reach. Code
> comments should match the language of the file you are editing.

## Table of contents

- [Code of conduct](#code-of-conduct)
- [Ways to contribute](#ways-to-contribute)
- [Write a plugin in ten minutes](#write-a-plugin-in-ten-minutes)
- [Project conventions](#project-conventions)
- [The non-negotiable plugin rules](#the-non-negotiable-plugin-rules)
- [Testing](#testing)
- [Submitting a pull request](#submitting-a-pull-request)
- [The Contributor License Agreement (CLA)](#the-contributor-license-agreement-cla)
- [Reporting security issues](#reporting-security-issues)
- [License](#license)

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By taking
part you agree to uphold it. Report unacceptable behaviour to the address in
that document.

> 💬 **Questions or stuck?** Ask in the community **[Discord](https://discord.gg/zRRWkYaQx)** — it's the fastest way to reach the maintainers. Release news goes out on **[Telegram](https://t.me/+e_T7joVfWFkwZDU0)**.

## Ways to contribute

- **A new plugin** — a check, a fetcher, an enricher, a reporter, a connector.
  This is the headline contribution; see below.
- **Improving an existing plugin** — more rules, better validation, fewer false
  positives.
- **Detection rules** — the `detect` engine (`plugins/detectengine`) is a
  declarative ruleset; adding a rule needs no new plugin.
- **Documentation** — the per-plugin pages under [`docs/plugins/`](docs/plugins/)
  and the developer guide.
- **Bug reports and feature requests** — use the issue templates.

## Write a plugin in ten minutes

A plugin is a small program that speaks the checkmate contract. The scaffolder
generates a working skeleton:

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings   # -> plugins/my_check
go test ./plugins/my_check
CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
make run                                                          # it appears as my-check@subprocess
```

Then read, in order:

| # | Chapter | What it gives you |
|---|---------|-------------------|
| 1 | [Quickstart](docs/plugin-dev/01-quickstart.md) | first working plugin: skeleton, build, install, use in a workflow |
| 2 | [The contract](docs/plugin-dev/02-contract.md) | manifest, ports and types, `Input`/`Output`, result UI, iteration, errors |
| 3 | [Findings](docs/plugin-dev/03-findings.md) | identity, severity, lifecycle across runs |
| 4 | [Runtimes](docs/plugin-dev/04-runtimes.md) | subprocess and `.so`, the stdio protocol, timeouts |
| 5 | [The sandbox](docs/plugin-dev/05-sandbox.md) | what a plugin may and may not do |
| 6 | [Testing](docs/plugin-dev/06-testing.md) | unit tests, end-to-end protocol tests, network tests |
| 7 | [Packaging](docs/plugin-dev/07-packaging.md) | build, sign, trust levels, install |
| 8 | [Best practices](docs/plugin-dev/08-best-practices.md) | validation, caps, errors without secrets, idempotency |
| 9 | [Other languages](docs/plugin-dev/09-non-go.md) | Python, Rust or anything over the subprocess protocol |
| 10 | [WebAssembly](docs/plugin-dev/10-wasm.md) | effect-free plugins in any language, sandboxed via wazero |

The reference is always the code: `plugincontract/` (contract), `pluginhost/`
(runtime and sandbox), `services/plugins/` (install), `services/flow/`
(workflow execution). Where this guide and the code disagree, the code wins —
please flag it.

## Project conventions

- **One domain per file, and keep source files small** — the codebase keeps Go
  source files short (around 200 lines) and splits by responsibility rather than
  growing one big file. Match that when you add code.
- **`gofmt` / `go vet` clean** — run both before you push.
- **Match the surrounding code** — naming, comment density and idiom. Comments
  follow the language already used in the file.
- **Document what you add** — a new plugin gets a page under `docs/plugins/`; a
  new API route is documented in the same commit (see `docs/openapi.yaml`).

## The non-negotiable plugin rules

These come straight from the runtime contract — a plugin that breaks one will
misbehave or be rejected:

- `stdout` belongs to the protocol; **logs go to `stderr`**.
- `Manifest().APIVersion` must equal `plugincontract.APIVersion`.
- The host does **not** validate config against `ConfigSchema` — the plugin
  validates its own config.
- In the subprocess runtime the `Execute` `ctx` never expires on its own; on
  timeout the host kills the process. Respect `ctx` cancellation anyway.
- Build **statically** (`CGO_ENABLED=0`): there is no libc in the rootfs.
- An untrusted plugin installed via the API only runs inside a rootfs.
- Outbound HTTP to user-chosen destinations must go through `plugins/netguard`.
- **Declare your effects honestly** in the manifest (`net:public`, `net:private`,
  `intrusive`, `secrets`, …). A plugin that declares no effects defaults to the
  prudent set; a WebAssembly plugin must declare `effects: ["none"]`.

## Testing

```sh
make test        # go test ./...
go test ./plugins/my_check
```

- Unit-test `Execute` directly, and add an end-to-end protocol test where it
  matters (see [chapter 6](docs/plugin-dev/06-testing.md)).
- Network-dependent plugins test against `httptest`, never the live internet.
- Some sandbox tests require Linux and are skipped elsewhere; that is expected.
- CI (`.github/workflows/ci.yml`) runs `vet`, tests, the Linux sandbox tests as
  root, `govulncheck`, the console build and a Docker smoke test. Your PR should
  be green before review.

## Submitting a pull request

1. **Fork** and create a topic branch (`feature/…`, `fix/…`).
2. Keep the change focused; one logical change per PR.
3. Make sure `make test` and `go vet ./...` pass locally.
4. Fill in the pull-request template (there is a checklist).
5. **Sign the CLA** (see below) — the bot will ask once.
6. Open the PR against `main` and describe *what* and *why*.

A maintainer will review. Expect questions about effects, validation and tests
for anything that touches the network or runs external tools.

## The Contributor License Agreement (CLA)

Because checkmate is open-core, we ask each contributor to sign a one-time
**Contributor License Agreement** ([`CLA.md`](CLA.md)). It confirms you have the
right to contribute your work and lets the project use your contribution in both
the open-source and the commercial edition. You keep the copyright to your
contribution. You sign once; it covers all your future PRs.

## Reporting security issues

**Do not open a public issue for a vulnerability.** Follow the private
disclosure process in [`.github/SECURITY.md`](.github/SECURITY.md). The security
architecture and threat model are described in [`docs/SECURITY.md`](docs/SECURITY.md).

## License

By contributing, you agree that your contributions to the open core are licensed
under **GNU AGPL-3.0** (see [`LICENSE`](LICENSE)), under the terms of the CLA.
