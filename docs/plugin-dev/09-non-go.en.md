# 9. Plugins in other languages

The subprocess runtime doesn't know what language the plugin is written in: it
launches an executable and talks JSON to it over stdio. Any program that
honors the protocol in [04-runtimes.md](04-runtimes.md#il-protocollo-su-stdio)
is a plugin. The `.so` runtime, on the other hand, is Go-only.

## The protocol in one page

One JSON message per line, terminated by `\n`, on stdout, flushed after every
write.

1. At startup, the **first line** on stdout:
   `{"magic":"go-va-plugin/v1","api_version":1}`. Nothing before it, not even a
   banner: the host reads the first line and expects exactly this. Within 10
   seconds.
2. Then, in a loop, one request per line on stdin and one response per line on
   stdout:

   | Request | Response |
   |---|---|
   | `{"method":"manifest"}` | `{"ok":true,"manifest":{...}}` |
   | `{"method":"execute","input":{"config":{...},"data":{...}}}` | `{"ok":true,"output":{"data":{...},"render":{...}}}` |
   | any error | `{"ok":false,"error":"message"}` |

3. EOF on stdin: exit.

Field names, all lowercase with `_`, as in the JSON tags of
`plugincontract`:

- manifest: `name`, `version`, `api_version`, `category`, `description`,
  `config_schema` (a JSON Schema object), `inputs` and `outputs` (lists of
  `{name, type, description, required}`), `ui` (`{type, columns}`),
  `requires`, `capabilities`, `collects`;
- input: `config` (object, may be absent or `null`), `data` (object
  port → value, may be absent);
- output: `data`, `render`, `items`, `items_port`.

Constraints: a response is at most 32 MiB, stdout is for the protocol only, logs
go to stderr, one request at a time. The process serves many requests: don't
exit after the first.

## Full example in Python

[`examples/python/py_resolve.py`](examples/python/py_resolve.py) resolves a
hostname to its addresses. Standard library only.

```python
#!/usr/bin/env python3
"""py-resolve: resolve a hostname to its addresses.

Example checkmate plugin written in Python, with no external dependencies. It
speaks the protocol of plugincontract/wire.go: one JSON line per message on
stdin/stdout, handshake as the first line, "manifest" and "execute" methods.

stdout is reserved for the protocol: logs go to stderr (they end up in the
host's logs). Guide: docs/plugin-dev/09-non-go.md.
"""
import json
import re
import socket
import sys

# plugincontract.HandshakeMagic and plugincontract.APIVersion.
HANDSHAKE_MAGIC = "go-va-plugin/v1"
API_VERSION = 1

MAX_HOST_LEN = 253
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
MAX_ADDRESSES = 64

# Same fields and same JSON names as plugincontract.Manifest.
MANIFEST = {
    "name": "py-resolve",
    "version": "0.1.0",
    "api_version": API_VERSION,
    "category": "healthcheck",
    "description": "Risolve un hostname nei suoi indirizzi IPv4 e IPv6 (esempio in Python).",
    "config_schema": {
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "title": "Host",
                "description": "Hostname da risolvere. Vuoto = preso dal nodo a monte",
            }
        },
    },
    "inputs": [
        {"name": "host", "type": "any", "description": "Hostname, se non e' in configurazione"}
    ],
    "outputs": [
        {"name": "addresses", "type": "any", "description": "Lista degli indirizzi trovati"}
    ],
    "ui": {"type": "table", "columns": ["family", "address"]},
}


class PluginError(Exception):
    """Application error: the message reaches the user."""


def log(msg):
    print(f"py-resolve: {msg}", file=sys.stderr, flush=True)


def send(obj):
    # A single line: json.dumps produces no newline, and every message must be
    # terminated by "\n" and flushed immediately, otherwise the host keeps
    # waiting.
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def execute(inp):
    # Input.Config is a JSON object (or absent), Input.Data a map
    # port -> value.
    config = inp.get("config") or {}
    data = inp.get("data") or {}
    if not isinstance(config, dict):
        raise PluginError("config non valida: atteso un oggetto")

    host = config.get("host") or data.get("host") or ""
    if not isinstance(host, str):
        raise PluginError("host deve essere una stringa")
    host = host.strip()
    if not host or len(host) > MAX_HOST_LEN or not HOST_RE.match(host):
        raise PluginError("host mancante o non valido: atteso un hostname")

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise PluginError(f"risoluzione di {host} fallita: {e.strerror}") from None

    seen, rows = set(), []
    for family, _, _, _, sockaddr in infos:
        addr = sockaddr[0]
        if addr in seen:
            continue
        seen.add(addr)
        rows.append({"family": "ipv6" if family == socket.AF_INET6 else "ipv4", "address": addr})
        if len(rows) >= MAX_ADDRESSES:
            break

    # Same fields as plugincontract.Output: data, render, items, items_port.
    return {
        "data": {"addresses": [r["address"] for r in rows]},
        "render": {"rows": rows},
    }


def handle(req):
    method = req.get("method")
    if method == "manifest":
        return {"ok": True, "manifest": MANIFEST}
    if method == "execute":
        try:
            return {"ok": True, "output": execute(req.get("input") or {})}
        except PluginError as e:
            return {"ok": False, "error": str(e)}
    return {"ok": False, "error": f"metodo sconosciuto: {method!r}"}


def main():
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")

    # Handshake: the first line on stdout, before any request.
    send({"magic": HANDSHAKE_MAGIC, "api_version": API_VERSION})
    log("avviato")

    # The process serves multiple requests, one at a time, until the host
    # closes stdin.
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError as e:
            send({"ok": False, "error": f"richiesta non valida: {e}"})
            continue
        try:
            resp = handle(req)
        except Exception as e:  # an exception must not leave the host without a response
            log(f"errore interno: {e!r}")
            resp = {"ok": False, "error": f"errore interno del plugin: {type(e).__name__}"}
        send(resp)


if __name__ == "__main__":
    main()
```

Things not to get wrong in Python:

- `flush()` after every line: stdout on a pipe is block-buffered, and without
  the flush the host waits for a response that stays in the buffer until the
  timeout;
- a debug `print()` to stdout breaks the protocol: use `log()` (stderr);
- an unhandled exception kills the process, and the call fails: `handle` must
  be protected, as above;
- integer JSON numbers arrive as `int`, those with decimals as `float`;
  the ones produced by an upstream Go plugin are often `3` (integer) even
  though in Go they were `float64`.

### How it was verified

The example was loaded and run with the host's real runtime
(`pluginhost.LoadSubprocessWithLimits` with `DefaultLimits()`, without a rootfs,
on macOS with Python 3.14), with these outcomes:

| Input | Outcome |
|---|---|
| `config: {"host":"localhost"}` | `data.addresses = ["::1","127.0.0.1"]`, `render.rows` with `family` and `address` |
| `config: {"target":"localhost"}` | error `host mancante o non valido: atteso un hostname` |
| `data: {"host":"-oN /etc/passwd"}` | same error |

The stderr (`py-resolve: avviato`) appeared in the host's logs as
`[plugin .../py_resolve.py] py-resolve: avviato`. It was not verified
inside a Linux rootfs (see below).

To repeat it, the end-to-end test in [06-testing.md](06-testing.md#a-mano-senza-pluginhost)
works as-is by replacing `buildSelf(t)` with the path to the script;
inside this repository also `TestViaHost` with
`pluginhost.LoadSubprocessWithLimits("docs/plugin-dev/examples/python/py_resolve.py", ...)`.

## Trying it in development

```sh
chmod +x docs/plugin-dev/examples/python/py_resolve.py
cp docs/plugin-dev/examples/python/py_resolve.py plugins/bin/py_resolve
make run                                  # caricato come py-resolve@subprocess

curl -s -H 'Content-Type: application/json' http://localhost:8080/api/plugins/execute \
     -d '{"id":"py-resolve@subprocess","config":{"host":"example.com"}}'
```

## In a rootfs

To the host the "binary" is the script: it's copied to `/plugin.bin` inside the
rootfs and executed, and the kernel looks for the interpreter named on the `#!`
line **inside** the rootfs. So you need the interpreter, its libraries, its
standard library and, with `#!/usr/bin/env python3`, `env` too:

```sh
make rootfs NAME=python CMDS="env python3" DATA=/usr/lib/python3.12
```

(the path to the standard library depends on the distribution:
`python3 -c 'import sys; print(sys.prefix)'`). Declaring the interpreter in
`Requires` (`"requires": ["python3"]`) causes the plugin to be rejected with a
clear error if the rootfs doesn't contain it. This configuration has not been
verified: before using it in production, try it on Linux as root.

An interpreter counts against the memory limit (512 MiB) and the CPU limit (60 s
cumulative) like any other process.

## Rust and compiled languages

A compiled language has the advantage of a single binary: compiled statically
(for Rust the `x86_64-unknown-linux-musl` target), it runs in the base rootfs
like a Go plugin. The structure is the same as the Python script:

1. write the handshake and flush;
2. read stdin line by line (with a cap: `serve.Serve` accepts lines up to
   16 MiB);
3. for each line, decode `method` and `input`, respond with one line;
4. exit on EOF.

With `serde_json`, the Rust types mirror those of `plugincontract/wire.go`
with `#[serde(rename_all = "snake_case")]` and `skip_serializing_if` on the
optional fields. There is no verified Rust example in this repository.
