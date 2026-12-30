# 7. Packaging and installing

References: `services/plugins/service.go`, `services/plugins/source.go`,
`services/plugins/verify.go`, `cmd/plugin-sign`, `controller/plugin_controller.go`.

## Build

| Runtime | Command |
|---|---|
| subprocess | `CGO_ENABLED=0 go build -trimpath -o my_check ./plugins/my_check` |
| `.so` | `go build -buildmode=plugin -o my_check.so ./plugins/my_check` |

- `CGO_ENABLED=0`: the binary is static and starts in a rootfs without libc.
- `-trimpath`: does not embed the build machine's paths into the binary.
  `install-repo` uses it, together with `-buildvcs=false`.
- The binary runs on the host's architecture: for a Linux amd64 host from a
  Mac, `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ...`.
- A `.so` must be built with the same Go version, the same dependencies and
  the same flags as the host (with `-trimpath` only if the host uses it too;
  the Makefile does not). It cannot be cross-compiled.

## Trust levels

The level is chosen at install time (`trust`), together with the runtime.

| | `trusted` | `untrusted` |
|---|---|---|
| Allowed runtimes | `so`, `subprocess` | `subprocess` only |
| Signature via upload | Mandatory and valid, from a key in `PLUGIN_KEYS_DIR` | Optional; if present it must be valid |
| Rootfs via upload | Optional | Mandatory (unless `PLUGIN_ALLOW_UNSANDBOXED=1`) |
| `install-repo` | — | Always this way |
| Seed from `PLUGIN_DIR` | The `.so` files | The executables |

Rejected combinations: `runtime=so` with `trust=untrusted`, a `trust` other
than `trusted`/`untrusted`, `runtime=so` with a `rootfs`.

## Signing

The signature is ed25519 over the binary's bytes, in base64.

```sh
make plugin-sign                                        # compila bin/plugin-sign
bin/plugin-sign keygen -out miachiave                   # miachiave.key (privata, 0600) + miachiave.pub
cp miachiave.pub plugins/keys/                          # rende fidata la chiave sull'host
bin/plugin-sign sign -key miachiave.key -in my_check.so # stampa la firma base64
```

- `keygen` never overwrites existing files.
- The files in `PLUGIN_KEYS_DIR` (default `plugins/keys`) are all read,
  whatever the extension: each one holds a base64 public key (blank lines and
  lines starting with `#` are ignored). A file that is not a valid public key
  is ignored with a message in the logs.
- A key's ID is the first 16 hexadecimal characters of the sha256 of the
  public key: it appears in the plugin's record (`SignerKeyID`).
- `*.key` and `plugins/keys/` are excluded from git.
- At every startup the host rechecks the sha256 and signature of the
  installed plugins. Removing a key from `PLUGIN_KEYS_DIR` acts as a
  revocation: plugins signed only by it are disabled. A binary tampered with
  on disk is disabled (`enabled=false`) and does not come back on its own: it
  must be reinstalled.

## Installing via the API

Access rules:

- with `API_TOKEN`, every call wants `-H "Authorization: Bearer $API_TOKEN"`;
- with `ADMIN_TOKEN`, upload, `install-repo` and uninstall accept **only**
  `ADMIN_TOKEN` (which is also valid for the rest of the API). Without
  `ADMIN_TOKEN`, anyone with `API_TOKEN` can install plugins, that is, run
  code on the host.

### Binary upload

`POST /api/plugins/install`, `multipart/form-data`:

| Field | Values | |
|---|---|---|
| `file` | the binary | mandatory; at most 256 MiB (request body limit) |
| `runtime` | `so` \| `subprocess` | mandatory |
| `trust` | `trusted` \| `untrusted` | mandatory |
| `signature` | base64 signature | mandatory for `trusted` |
| `rootfs` | name of a rootfs under `PLUGIN_DEPS_DIR` | mandatory for `untrusted` |

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F file=@my_check.so -F runtime=so -F trust=trusted \
     -F signature="$(bin/plugin-sign sign -key miachiave.key -in my_check.so)" \
     http://localhost:8080/api/plugins/install

curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F file=@my_check -F runtime=subprocess -F trust=untrusted -F rootfs=base \
     http://localhost:8080/api/plugins/install
```

The file name does not matter: the binary is saved in `PLUGIN_INSTALL_DIR`
with its sha256 as the name, verified over the same bytes it then loads.
Installing it means **running it** (to read the manifest): that is why the
trust and rootfs checks happen first. The `201` response is the installed
record, with `entry_id` (`my-check@subprocess`), checksum and signature.

### From a git repository

`POST /api/plugins/install-repo`, JSON:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
     http://localhost:8080/api/plugins/install-repo \
     -d '{"repo_url":"https://github.com/org/my-check","tag":"v1.0.0","sub_path":"cmd/my-check","rootfs":"base"}'
```

| Field | |
|---|---|
| `repo_url` | Only `https://`, with no credentials in the URL. No `http://`, `ssh://`, `git@`, `file://`, local paths (the latter only with `PLUGIN_ALLOW_LOCAL_REPOS=1`, in development) |
| `tag` or `branch` | Exactly one of the two |
| `sub_path` | The package to build, relative to the repository; it cannot leave it. Empty = root |
| `rootfs` | Mandatory (the plugin is `untrusted`); verified **before** the clone |

The host clones (shallow, with a timeout, going through netguard), then:

- rejects the repository if it contains any **symbolic link**;
- looks for the `go.mod`: in `sub_path` if present (module in the
  subdirectory), otherwise at the root (monorepo). **A `go.mod` is required**:
  without it, the build fails;
- rejects a `go.mod` with a `replace` pointing to a **directory outside the
  clone** (absolute, or with `..` that escapes); a `replace` to a directory
  inside the clone or to another module is fine;
- builds with `go build -trimpath -buildvcs=false -modcacherw`, with
  `CGO_ENABLED=0`, `GOTOOLCHAIN=local` (a `toolchain` directive in the
  `go.mod` does not make it download another toolchain: the required Go
  version must be available on the host), `GOENV=off`, `GOWORK=off`, a
  dedicated `HOME` and cache, and only the module proxy and checksum
  variables from the host's environment;
- limits the build to 5 minutes and to 2 concurrent builds;
- installs the binary as `untrusted`/`subprocess`.

Compilation errors go to the server logs; the client only gets
`compilazione del plugin fallita: i dettagli sono nei log del server`. It is
therefore worth trying the build locally under the same conditions:

```sh
CGO_ENABLED=0 GOWORK=off GOENV=off GOTOOLCHAIN=local go build -trimpath -buildvcs=false ./cmd/my-check
```

### A plugin outside this repository

The host's module is named `go-va-continous-scanner`, a path the module proxy
cannot resolve: an external repository cannot `go get` `plugincontract`. The
route that `install-repo` accepts is to bring a copy of the contract
(standard library only) into the repository and point to it with an internal
`replace`:

```
my-check/
├── go.mod
├── main.go
├── main_test.go
└── third_party/checkmate/
    ├── go.mod                      # module go-va-continous-scanner
    └── plugincontract/
        ├── contract.go  wire.go  finding.go
        └── serve/serve.go
```

```
// go.mod
module example.com/my-check

go 1.26

require go-va-continous-scanner v0.0.0

replace go-va-continous-scanner => ./third_party/checkmate
```

```
// third_party/checkmate/go.mod
module go-va-continous-scanner

go 1.26
```

The skeleton is generated with `go run ./cmd/plugin-new -name my-check
-category scan -dir ../my-check` from the checkmate repository, then the
contract files are copied in. This structure was verified by building and
testing the skeleton with `GOPROXY=off`, `GOWORK=off`, `CGO_ENABLED=0`. If the
plugin uses `plugins/netguard` (also standard library only), copy its
directory into `third_party/checkmate/plugins/netguard`. The copy of the
contract must be updated when `APIVersion` changes.

### Uninstall

```sh
curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:8080/api/plugins/my-check@subprocess
```

Removes the plugin from the registry and from the database, and the binary if
the scanner manages it (install dir or `install-repo` storage); the
operator's files in `PLUGIN_DIR` stay.

### Development: PLUGIN_DIR

In development it is enough to copy the binary into `PLUGIN_DIR` (default
`plugins/bin`): at startup the host installs the executables as
`untrusted`/`subprocess` and the `.so` files as `trusted`, without a signature
and without a mandatory rootfs. A rootfs with the same name as the binary in
`PLUGIN_DEPS_DIR` is assigned to it automatically.

## Versions and compatibility

- **`APIVersion`** (`plugincontract.APIVersion`, currently `1`) is the
  compatibility with the host. A plugin with another version does not load:
  `api_version incompatibile (plugin=2, host=1)`. The manifest declares it
  with `APIVersion: plugincontract.APIVersion`, so it takes it from the copy
  of the contract it is built with.
- **`Version`** is the plugin's version, free-form. Use semver and increment
  it on every release. The registry identifies the plugin by `name@runtime`,
  not by version: **installing a new version of an already loaded plugin has
  no effect** (the host returns the existing record). To update: uninstall,
  then install the new version.
- Workflows reference `name@runtime`: a new version must stay compatible with
  the saved configs. Adding a config field with a default is fine; renaming
  or removing one breaks existing nodes (which, with `DisallowUnknownFields`,
  as in the skeleton, fail with a clear error instead of ignoring the field).
  The same goes for ports: an edge to a port that no longer exists makes the
  workflow be rejected on the next save.
- An incompatible change is done with a **new name** (`my-check-v2`), which
  can coexist with the old one.
- The manifest is re-read on every process restart: name and version must
  stay the ones that were registered, so the binary of an installed plugin
  must not be replaced in place.
