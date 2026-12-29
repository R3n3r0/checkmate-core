# 9. Plugin in altri linguaggi

Il runtime subprocess non sa in che linguaggio è scritto il plugin: avvia un
eseguibile e gli parla JSON su stdio. Qualunque programma che rispetti il
protocollo di [04-runtimes.md](04-runtimes.md#il-protocollo-su-stdio) è un
plugin. Il runtime `.so` invece è solo Go.

## Il protocollo in una pagina

Un messaggio JSON per riga, terminato da `\n`, su stdout dopo ogni scrittura
scaricato (flush).

1. All'avvio, **prima riga** su stdout:
   `{"magic":"go-va-plugin/v1","api_version":1}`. Niente prima, nemmeno un
   banner: l'host legge la prima riga e la vuole così. Entro 10 secondi.
2. Poi, in un ciclo, una richiesta per riga su stdin e una risposta per riga
   su stdout:

   | Richiesta | Risposta |
   |---|---|
   | `{"method":"manifest"}` | `{"ok":true,"manifest":{...}}` |
   | `{"method":"execute","input":{"config":{...},"data":{...}}}` | `{"ok":true,"output":{"data":{...},"render":{...}}}` |
   | qualunque errore | `{"ok":false,"error":"messaggio"}` |

3. EOF su stdin: uscire.

Nomi dei campi, tutti in minuscolo con `_`, come nei tag JSON di
`plugincontract`:

- manifest: `name`, `version`, `api_version`, `category`, `description`,
  `config_schema` (un oggetto JSON Schema), `inputs` e `outputs` (liste di
  `{name, type, description, required}`), `ui` (`{type, columns}`),
  `requires`, `capabilities`, `collects`;
- input: `config` (oggetto, può mancare o essere `null`), `data` (oggetto
  porta → valore, può mancare);
- output: `data`, `render`, `items`, `items_port`.

Vincoli: una risposta al massimo 32 MiB, stdout solo per il protocollo, log
su stderr, una richiesta alla volta. Il processo serve molte richieste: non
uscire dopo la prima.

## Esempio completo in Python

[`examples/python/py_resolve.py`](examples/python/py_resolve.py) risolve un
hostname nei suoi indirizzi. Solo standard library.

```python
#!/usr/bin/env python3
"""py-resolve: risolve un hostname nei suoi indirizzi.

Esempio di plugin checkmate scritto in Python, senza dipendenze esterne. Parla
il protocollo di plugincontract/wire.go: una riga JSON per messaggio su
stdin/stdout, handshake come prima riga, metodi "manifest" ed "execute".

stdout e' riservato al protocollo: i log vanno su stderr (finiscono nei log
dell'host). Guida: docs/plugin-dev/09-non-go.md.
"""
import json
import re
import socket
import sys

# plugincontract.HandshakeMagic e plugincontract.APIVersion.
HANDSHAKE_MAGIC = "go-va-plugin/v1"
API_VERSION = 1

MAX_HOST_LEN = 253
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
MAX_ADDRESSES = 64

# Stessi campi e stessi nomi JSON di plugincontract.Manifest.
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
    """Errore applicativo: il messaggio arriva all'utente."""


def log(msg):
    print(f"py-resolve: {msg}", file=sys.stderr, flush=True)


def send(obj):
    # Una riga sola: json.dumps non produce a capo, e ogni messaggio va
    # chiuso da "\n" e scaricato subito, altrimenti l'host resta in attesa.
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def execute(inp):
    # Input.Config e' un oggetto JSON (o assente), Input.Data una mappa
    # porta -> valore.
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

    # Stessi campi di plugincontract.Output: data, render, items, items_port.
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

    # Handshake: la prima riga su stdout, prima di qualsiasi richiesta.
    send({"magic": HANDSHAKE_MAGIC, "api_version": API_VERSION})
    log("avviato")

    # Il processo serve piu' richieste, una alla volta, finche' l'host non
    # chiude stdin.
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
        except Exception as e:  # un'eccezione non deve lasciare l'host senza risposta
            log(f"errore interno: {e!r}")
            resp = {"ok": False, "error": f"errore interno del plugin: {type(e).__name__}"}
        send(resp)


if __name__ == "__main__":
    main()
```

Punti da non sbagliare in Python:

- `flush()` dopo ogni riga: stdout su una pipe è bufferizzato a blocchi, e
  senza flush l'host aspetta una risposta che resta nel buffer fino al
  timeout;
- `print()` di debug su stdout rompe il protocollo: usare `log()` (stderr);
- un'eccezione non gestita fa morire il processo, e la chiamata fallisce:
  `handle` va protetto, come sopra;
- i numeri JSON interi arrivano come `int`, quelli con decimali come `float`;
  quelli prodotti da un plugin Go a monte sono spesso `3` (intero) anche se
  in Go erano `float64`.

### Come è stato verificato

L'esempio è stato caricato ed eseguito con il runtime vero dell'host
(`pluginhost.LoadSubprocessWithLimits` con `DefaultLimits()`, senza rootfs,
su macOS con Python 3.14), con questi esiti:

| Input | Esito |
|---|---|
| `config: {"host":"localhost"}` | `data.addresses = ["::1","127.0.0.1"]`, `render.rows` con `family` e `address` |
| `config: {"target":"localhost"}` | errore `host mancante o non valido: atteso un hostname` |
| `data: {"host":"-oN /etc/passwd"}` | stesso errore |

Lo stderr (`py-resolve: avviato`) è comparso nei log dell'host come
`[plugin .../py_resolve.py] py-resolve: avviato`. Non è stato verificato
dentro un rootfs Linux (vedi sotto).

Per ripeterlo, il test end-to-end di [06-testing.md](06-testing.md#a-mano-senza-pluginhost)
funziona così com'è sostituendo `buildSelf(t)` con il percorso dello script;
dentro questo repository anche `TestViaHost` con
`pluginhost.LoadSubprocessWithLimits("docs/plugin-dev/examples/python/py_resolve.py", ...)`.

## Provarlo in sviluppo

```sh
chmod +x docs/plugin-dev/examples/python/py_resolve.py
cp docs/plugin-dev/examples/python/py_resolve.py plugins/bin/py_resolve
make run                                  # caricato come py-resolve@subprocess

curl -s -H 'Content-Type: application/json' http://localhost:8080/api/plugins/execute \
     -d '{"id":"py-resolve@subprocess","config":{"host":"example.com"}}'
```

## In un rootfs

Per l'host il "binario" è lo script: viene copiato in `/plugin.bin` dentro il
rootfs ed eseguito, e il kernel cerca l'interprete della riga `#!` **dentro**
il rootfs. Servono quindi l'interprete, le sue librerie, la sua libreria
standard e, con `#!/usr/bin/env python3`, anche `env`:

```sh
make rootfs NAME=python CMDS="env python3" DATA=/usr/lib/python3.12
```

(il percorso della libreria standard dipende dalla distribuzione:
`python3 -c 'import sys; print(sys.prefix)'`). Dichiarare l'interprete in
`Requires` (`"requires": ["python3"]`) fa rifiutare il plugin con un errore
chiaro se il rootfs non lo contiene. Questa configurazione non è stata
verificata: prima di usarla in produzione, provarla su Linux come root.

Un interprete pesa sul limite di memoria (512 MiB) e di CPU (60 s cumulativi)
come qualunque altro processo.

## Rust e linguaggi compilati

Un linguaggio compilato ha il vantaggio di un binario unico: compilato statico
(per Rust il target `x86_64-unknown-linux-musl`), gira nel rootfs base come
un plugin Go. La struttura è quella dello script Python:

1. scrivere l'handshake e fare flush;
2. leggere stdin riga per riga (con un tetto: `serve.Serve` accetta righe
   fino a 16 MiB);
3. per ogni riga, decodificare `method` e `input`, rispondere con una riga;
4. uscire a EOF.

Con `serde_json`, i tipi Rust ricalcano quelli di `plugincontract/wire.go`
con `#[serde(rename_all = "snake_case")]` e `skip_serializing_if` sui campi
facoltativi. Non c'è un esempio Rust verificato in questo repository.
