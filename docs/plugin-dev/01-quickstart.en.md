# 1. Quickstart

Goal: a `my-check` plugin that checks whether a host accepts connections
on 443/tcp, compiled, loaded by the host, and used in a workflow.

Requirements: Go 1.26, the cloned repository, `curl`. All commands are run
from the repository root.

## 1. The scaffold

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings
```

```
creato plugins/my_check/main.go
creato plugins/my_check/main_test.go
creato plugins/my_check/README.md

Prossimi passi:
  1. scrivi la logica in plugins/my_check/main.go (cerca TODO)
  2. go test ./plugins/my_check
  3. CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
  4. make run: il plugin compare in GET /api/plugins come my-check@subprocess
  5. per installarlo su un altro host: docs/plugin-dev/07-packaging.md
```

Generator options:

| Flag | Default | Meaning |
|---|---|---|
| `-name` | — | Plugin name in kebab-case (`my-check`), at most 64 characters. Becomes `Manifest.Name` |
| `-category` | — | One of the categories in [02-contract.md](02-contract.md#category) |
| `-dir` | `plugins/<name with _>` | Directory to create |
| `-findings` | off | Adds the `findings` output and a sample finding |
| `-module` | `go-va-continous-scanner` | Module that contains `plugincontract`, for plugins outside this repository |

The generator never overwrites anything: if one of the files already exists it stops
before writing.

What's in `main.go`:

- `config` and `configSchema`: the node configuration and the JSON Schema from
  which the console generates the form (`target`, `timeout_ms`);
- `Manifest()`: name, version, category, ports (`target` as input,
  `result` and `findings` as outputs), table UI;
- `Execute()`: reads and validates the config, takes the target from the config or
  from the `target` port, applies a timeout, calls `check`, and composes the output;
- `check()`: the actual check, to be written;
- `findingsFor()`: translates the outcome into findings;
- `var Plugin` and `main()`: the two entry points, `.so` and subprocess.

## 2. The logic

Replace `check` in `plugins/my_check/main.go` and add `errors` and `net`
to the imports:

```go
func check(ctx context.Context, target string) (checkResult, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(target, "443"))
	switch {
	case err == nil:
		conn.Close()
		return checkResult{Status: "open", Detail: "443/tcp accetta connessioni"}, nil
	case errors.Is(ctx.Err(), context.Canceled):
		return checkResult{}, ctx.Err() // run annullato: non è un esito
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return checkResult{Status: "filtered", Detail: "443/tcp non risponde entro il timeout"}, nil
	default:
		return checkResult{Status: "closed", Detail: "443/tcp rifiuta la connessione"}, nil
	}
}
```

In `findingsFor`, emit a finding only when there is something worth recording. For
example, if the port is open:

```go
if res.Status != "open" {
	return nil
}
f := plugincontract.Finding{
	Asset: target, Kind: "open-port", Key: "tcp/443",
	Severity: plugincontract.SeverityInfo,
	Title:    "443/tcp aperta", Port: 443, Protocol: "tcp",
}
```

`Kind` and `Key` are the finding's identity: see [03-findings.md](03-findings.md).

## 3. Test

```sh
go test ./plugins/my_check
```

The generated tests exercise the manifest, config, input port, invalid
inputs, and `ctx` cancellation. Now that `check` opens real connections,
`TestExecuteDaIngresso` waits for the default timeout (5 s) on `10.0.0.1`:
add `"timeout_ms": 500` to the test config, or use a local listener
(see [06-testing.md](06-testing.md)).

## 4. Build and load in development

```sh
CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
make run
```

At startup the host installs every executable in `PLUGIN_DIR` (default
`plugins/bin`) as an untrusted subprocess, and every `.so` as trusted. Plugins
placed there by the operator don't need a rootfs. In the logs:

```
plugin installato: my-check@subprocess (runtime=subprocess, trust=untrusted)
```

`make run` recompiles the Makefile's plugins but doesn't touch the other files in
`plugins/bin`: after a change, recompile yours and restart the host.

Verification and a direct test run:

```sh
curl -s http://localhost:8080/api/plugins | jq '.[] | select(.id=="my-check@subprocess") | .manifest.outputs'

curl -s -H 'Content-Type: application/json' http://localhost:8080/api/plugins/execute \
     -d '{"id":"my-check@subprocess","config":{"target":"example.com"},"timeout_ms":10000}'
```

`/api/plugins/execute` accepts `{id, config, data, timeout_ms}`; without
`timeout_ms` the limit is 30 s, at most 10 minutes. With `API_TOKEN`
set, add `-H "Authorization: Bearer $API_TOKEN"`.

## 5. In a workflow

A node is an instance of the plugin with its own config; an edge connects an output
port to an input port of a compatible type. Here `split` sends the hosts
one at a time to `my-check`, and `collect` gathers the results into a list:

```sh
curl -s -H 'Content-Type: application/json' http://localhost:8080/api/workflows -d '{
  "name": "443 su tre host",
  "nodes": [
    {"key": "hosts", "name": "Host",    "plugin_id": "constant@subprocess",
     "config": {"value": "example.com,example.org,127.0.0.1"}},
    {"key": "split", "name": "Uno alla volta", "plugin_id": "split@subprocess",
     "config": {"separator": ","}},
    {"key": "check", "name": "443",     "plugin_id": "my-check@subprocess",
     "config": {"timeout_ms": 2000}},
    {"key": "coll",  "name": "Raccolta", "plugin_id": "collect@subprocess"}
  ],
  "edges": [
    {"from_key": "hosts", "from_port": "out",    "to_key": "split", "to_port": "in"},
    {"from_key": "split", "from_port": "out",    "to_key": "check", "to_port": "target"},
    {"from_key": "check", "from_port": "result", "to_key": "coll",  "to_port": "in"}
  ]
}'

curl -s -X POST http://localhost:8080/api/workflows/<id>/run
```

The ports and fields of `constant` are read from `GET /api/plugins`, as for
every plugin. The run response contains the run status and one `node_runs`
entry for each node execution: `my-check` appears three times, with `iteration`
`0`, `1`, `2`, and `collect` just once with the list of the three `result`s. How
iterations and collects work: [02-contract.md](02-contract.md#iterazioni-items-itemsport-e-collects).

The same workflow can be drawn in the web console at <http://localhost:8080/>:
the `my-check` node's form is generated from `configSchema`.

## 6. Installation on another host

On a production host the plugin is installed via the API, not by copying it into
`PLUGIN_DIR`. An untrusted plugin must run in a rootfs: for a static binary
the base rootfs is enough, prepared once (as root, to create
`/dev/null`):

```sh
make rootfs NAME=base
CGO_ENABLED=0 go build -trimpath -o my_check ./plugins/my_check
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F file=@my_check -F runtime=subprocess -F trust=untrusted -F rootfs=base \
     http://localhost:8080/api/plugins/install
```

The chroot requires the host to run as root. In development, on a machine
where that isn't the case, `PLUGIN_ALLOW_UNSANDBOXED=1` allows the upload without a rootfs.
Signing, `install-repo`, and versions: [07-packaging.md](07-packaging.md).
