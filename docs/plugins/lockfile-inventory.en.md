# lockfile-inventory

Category `inventory`, binary `lockfile-inventory` (`plugins/lockfileinventory`),
subprocess runtime. Requires no system commands. HTTPS access is needed only for
the lockfiles given by URL; those in configuration or in a mounted directory are
read without network.

## What it does

Reads the lockfiles and dependency manifests of an application and derives the
package inventory from them, with name, version, OSV ecosystem and purl, in the
same shape as [package-inventory](package-inventory.md) and
[sbom-import](sbom-import.md): wired to [osv-lookup](osv-lookup.md) it checks the
dependencies without installing or running anything.

| File | Ecosystem | What is read |
|---|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | npm | `packages` (v2, v3) or the `dependencies` tree (v1); `file:`/`git` links and versions not resolved |
| `yarn.lock` | npm | yarn 1 and yarn 2+ (Berry); `workspace:`, `link:`, `portal:` packages not resolved |
| `pnpm-lock.yaml` | npm | `packages`, v5 keys (`/nome/1.0.0`), v6 (`/nome@1.0.0(peer)`) and v9 (`nome@1.0.0`) |
| `go.mod` | Go | `require`, with the `replace` directives applied; a `replace` toward a local path not resolved |
| `requirements*.txt` | PyPI | only the requirements pinned with `==` (or `===`); the others not resolved. Options, `-r` and `--hash` ignored |
| `poetry.lock` | PyPI | `[[package]]`; `category = "dev"` is development; sources other than PyPI not resolved |
| `Pipfile.lock` | PyPI | `default` and `develop` (development); without `==` (git, path) not resolved |
| `Cargo.lock` | crates.io | the packages with a crates.io source; workspace crates (without `source`) are skipped, git not resolved |
| `composer.lock` | Packagist | `packages` and `packages-dev`; the leading `v` removed, `dev-*` not resolved |
| `Gemfile.lock` | RubyGems | the `GEM` section (GIT and PATH are their own sources); the platform suffix removed (`1.13.10-x86_64-linux` → `1.13.10`) |
| `pom.xml` | Maven | `dependencies`, with the versions from `dependencyManagement` and the `${...}` properties of the file; `scope: test` is development |
| `packages.lock.json` | NuGet | the `resolved` versions of each framework; `Project` references are skipped |
| `packages.config` | NuGet | `id` and `version`; `developmentDependency` is development |

The format is recognized from the file name (including the last segment of the
URL), then from the content; `format` forces it.

**Origin.** Each package says where it comes from (`origin`): `production` for a
file served by a running site, `repo` for the raw URL of a repository
(raw.githubusercontent.com, GitLab `/-/raw/`, Bitbucket, Codeberg) and for the
text in configuration, `mount` for a file of the mounted directory. `origin`
forces it. A lockfile exposed in production says what actually runs; the
repository's one, what will run at the next release.

**Unresolved versions.** A `${...}` property that the `pom.xml` does not define,
a version taken from the parent or from a BOM, an unpinned Python requirement, a
git reference: these are not versions to query. They do not go to osv-lookup and
are listed in `summary.unresolved` (up to 100) with the reason.

The parsers are written in the plugin, with the standard library,
`golang.org/x/mod/modfile`, `yaml.v3` and `go-toml`, already dependencies of the
module: the roadmap proposed [osv-scalibr](https://github.com/google/osv-scalibr)
(Apache-2.0) as a library, but it would bring dozens of modules into the binary
for extractors that are not needed here. No external commands, no package
manager scripts.

## Configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `urls` | list | — | Lockfile URLs, https. At most `max_files` |
| `mount_dir` | string | — | Directory mounted in the plugin's rootfs, absolute and clean path, not `/` |
| `paths` | list | — | Files relative to `mount_dir`; they cannot escape it |
| `text` | string | — | A lockfile written in configuration, at most 2 MiB |
| `filename` | string | — | The file name of `text` (e.g. `poetry.lock`), for the format |
| `format` | string | `auto` | `package-lock`, `yarn`, `pnpm`, `go.mod`, `requirements`, `poetry`, `pipfile`, `cargo`, `composer`, `gemfile`, `pom`, `nuget`, `packages-config` |
| `asset` | string | from the URL | The application, asset of osv-lookup's findings. Without it: `github.com/<owner>/<repo>` for GitHub, `<host>/<group>/<project>` for GitLab, the origin `schema://host[:port]` for the others. Required for the files of `mount_dir` and of the config |
| `origin` | string | `auto` | `production`, `repo`, `mount` |
| `include_dev` | boolean | true | With false the development dependencies are skipped (counted in `dev_skipped`) |
| `max_files` | integer | 20 | 1–100 |
| `max_file_bytes` | integer | 8 MiB | 1 byte–32 MiB per file; at most 128 MiB in all |
| `max_packages` | integer | 5000 | 1–10000. Beyond that, the node **fails** instead of passing a truncated inventory |
| `allow_insecure_http` | boolean | false | Allows `http://` URLs and redirects (lab only) |
| `timeout_ms` | integer | 120000 | At most 120000 |

Unknown fields and out-of-range values are an error.

## Inputs and outputs

| Port | Type | Content |
|---|---|---|
| `files` (input) | `any` | Optional. A URL or a list of URLs; `{url}`, `{path}` (relative to `mount_dir`), `{content|text|body, filename|name}` objects; `http-exposure` findings (`asset` + `key` with the name of a lockfile); the JSON body of a lockfile already decoded by the [http](http.md) node; a text |
| `packages` | `inventory` | `{"asset", "source": "lockfile", "packages": [...]}`; each package has `asset`, `name`, `version`, `ecosystem`, `purl`, `file` (URL without query, or the path), `origin`, `dev` if development. It is the input of osv-lookup, which takes the asset from each row |
| `summary` | `any` | `files` (per file: format, ecosystem, origin, asset, packages, entries), `packages`, `ecosystems`, `unresolved_count`, `unresolved`, `dev_skipped`, `warnings` |

The UI shows an `ecosystem`, `name`, `version`, `origin`, `file`, `dev` table.

A package present in several files with the same version appears once, as
runtime if it is so in at least one. For Go the version comes out without the
leading `v` (as in the OSV database), the purl keeps it.

**A file that cannot be read stops the node.** A URL that responds with a status
other than 200, an HTML page served with 200 in place of the file, a file that
is not interpreted: the node fails with the file name. An inventory missing a
file would make osv-lookup resolve the vulnerabilities of that file's packages as
if they were fixed.

## Findings

None: it is an inventory. The findings (`package-vuln`) are emitted by
osv-lookup.

## Examples

The same examples as the manifest: in the console, the plugin detail lets you
apply its config to the node.

### Dependencies of a repository from the raw URLs

```json
{"urls": ["https://raw.githubusercontent.com/example-org/shop/main/package-lock.json", "https://raw.githubusercontent.com/example-org/shop/main/go.mod"]}
```

```
lockfile-inventory ─packages─▶ osv-lookup ─findings─▶ vuln-priority-intel ─findings─▶ notify
```

Two files from the same repository: the asset becomes
`github.com/example-org/shop`, the origin `repo`. osv-lookup searches the
vulnerabilities of each package and [vuln-priority-intel](vuln-priority-intel.md)
decides the SSVC priority of those with a CVE. For a private repository the raw
URL requires a token: it must not be put in the URL (credentials in the URL are
rejected); use the [http](http.md) node with `bearer_token_env` and pass its body
on the `files` port.

### Lockfiles exposed on the production site

```json
{"origin": "production", "include_dev": false, "max_files": 10}
```

```
http-exposure ─findings─▶ extract ─out─▶ lockfile-inventory ─packages─▶ osv-lookup ─findings─▶ kev-check ─▶ notify
```

The URLs arrive from the upstream node: a `composer.lock` or a
`package-lock.json` served by the site say which versions actually run. The
`files` port also accepts findings with asset and path in the shape of
`http-exposure` (`asset` the origin, `key` the path), provided the path is that
of a lockfile: the catalog included in http-exposure does not check for any
today, and for a known site the URLs are written in `urls`. The development
dependencies, which in production usually are not there, are skipped.

### Sources mounted in the plugin's rootfs

```json
{"mount_dir": "/scan/app", "paths": ["pom.xml", "worker/poetry.lock"], "asset": "billing-api"}
```

```
lockfile-inventory ─packages─▶ osv-lookup ─findings─▶ markdown-report
```

The pipeline mounts the checkout in the plugin's rootfs (`/scan/app`, see
[05-sandbox.md](../plugin-dev/05-sandbox.md)). The `pom.xml` dependencies with a
`${...}` property not defined in the file, or with the version taken from the
parent, appear in `summary.unresolved`; the rest go to osv-lookup with the asset
`billing-api`.

## Limits

- It reads the files, it does not resolve the dependencies: a `pom.xml` with the
  versions in the parent or in a BOM, a `requirements.txt` with ranges, a
  `go.mod` without the full graph of `go.sum` give a partial inventory (the
  unresolved ones are listed). The true lockfiles (`package-lock.json`,
  `yarn.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`,
  `packages.lock.json`) are complete.
- The `pom.xml` is read on its own: no parent, profiles or system properties.
- The `go.mod` also lists the `// indirect` modules present; those selected only
  in the graph (not written) are missing.
- It does not recognize Gradle, SwiftPM, Conan, `mix.lock` or `uv.lock`.

## Security

- No external command, no package manager script: the files are interpreted as
  data, with caps on size, number of files and packages.
- The URLs pass through `netguard`: https only (http with
  `allow_insecure_http`), no credentials in the URL, at most 5 redirects and
  never toward http. The URL query does not appear in `file`, in the summary or
  in the errors.
- `mount_dir`: relative paths that do not escape it, no symbolic links, regular
  files only.
- The `pom.xml` and `packages.config` are read with `encoding/xml` in strict
  mode: no external entities.

## Related plugins

- [osv-lookup](osv-lookup.md): searches the packages' vulnerabilities.
- [vuln-priority-intel](vuln-priority-intel.md), [kev-check](kev-check.md),
  [epss-score](epss-score.md): prioritize the CVEs found.
- [sbom-import](sbom-import.md), [package-inventory](package-inventory.md): the
  other inventories in the same shape.
- [http-exposure](http-exposure.md), [http](http.md), [extract](extract.md):
  where the lockfiles come from.
