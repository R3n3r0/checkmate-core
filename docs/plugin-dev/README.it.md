# Guida allo sviluppo dei plugin

Questa guida è per chi scrive un plugin per checkmate: come è fatto, come si
prova, come si impacchetta e come si installa. Il riferimento normativo resta
il codice: `plugincontract/` (contratto e protocollo), `pluginhost/` (runtime e
sandbox), `services/plugins/` (installazione), `services/flow/` (esecuzione
dei workflow). Dove la guida e il codice divergono, ha ragione il codice: va
segnalato e corretto qui.

Per una panoramica dei plugin inclusi vedi [../PLUGINS.md](../PLUGINS.md).

## Percorso consigliato

| # | Capitolo | Quando serve |
|---|---|---|
| 1 | [Avvio rapido](01-quickstart.md) | Primo plugin funzionante in dieci minuti: scheletro, build, installazione, uso in un workflow |
| 2 | [Il contratto](02-contract.md) | Manifest campo per campo, porte e tipi, `Input`/`Output`, UI dei risultati, iterazioni (`Items`, `Collects`), errori |
| 3 | [I finding](03-findings.md) | Plugin che trovano problemi da ricordare fra un run e l'altro: identità, gravità, ciclo di vita, kind in uso |
| 4 | [I runtime](04-runtimes.md) | Subprocess e `.so`, protocollo su stdio, limiti dei messaggi, riavvii, timeout |
| 5 | [Il sandbox](05-sandbox.md) | Cosa un plugin può e non può fare: rootfs, namespace, utente, seccomp, rlimit, ambiente, rete |
| 6 | [Test](06-testing.md) | Test di `Execute`, test end-to-end del protocollo, test di rete con `httptest` e netguard |
| 7 | [Impacchettare e installare](07-packaging.md) | Build, firma, livelli di fiducia, upload, `install-repo`, versioni |
| 8 | [Buone pratiche](08-best-practices.md) | Validazione e tetti, niente argomenti liberi agli strumenti esterni, errori senza segreti, idempotenza, prestazioni |
| 9 | [Plugin in altri linguaggi](09-non-go.md) | Python, Rust o altro attraverso il protocollo subprocess, con un esempio Python completo |
| 10 | [WebAssembly](10-wasm.md) | Plugin senza effetti in qualunque linguaggio, isolati da wazero senza WASI |

## In breve

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings   # scheletro in plugins/my_check
go test ./plugins/my_check
CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
make run                                                          # il plugin è my-check@subprocess
```

Regole da non dimenticare:

- `stdout` è del protocollo: i log vanno su `stderr`;
- `Manifest().APIVersion` deve valere `plugincontract.APIVersion`;
- l'host non valida la config contro `ConfigSchema`: la valida il plugin;
- nel runtime subprocess il `ctx` di `Execute` non scade mai: allo scadere
  del timeout l'host uccide il processo;
- binario statico (`CGO_ENABLED=0`), perché nel rootfs non c'è libc;
- un plugin non fidato installato via API gira solo dentro un rootfs;
- le connessioni HTTP verso destinazioni scelte dall'utente passano da
  `plugins/netguard`.

## Esempi nel repository

| Plugin | Cosa mostra |
|---|---|
| `plugins/hello_scan` | Doppio runtime (`.so` e subprocess) dallo stesso sorgente |
| `plugins/portscan` | Config ricca, tetti alle risorse, parallelismo, `ui: table` |
| `plugins/nmapscan` | Strumento esterno in `Requires`, argomenti tipizzati e validati, output limitato |
| `plugins/httpcall` | Rete in uscita con netguard, errori senza URL, risposta limitata |
| `plugins/split` | Iterazione con `Items`/`ItemsPort` |
| `plugins/collect` | Chiusura di un'iterazione con `Collects` |
| [`examples/python/py_resolve.py`](examples/python/py_resolve.py) | Plugin in Python che parla il protocollo a mano |

Le schede dei singoli plugin sono in [../plugins/](../plugins/).
