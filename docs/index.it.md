# Documentazione checkmate

**Scansione continua delle vulnerabilità che estendi tu stesso.**

checkmate è una piattaforma open-core per la scansione di sicurezza continua:
workflow componibili, plugin che puoi scrivere in qualsiasi linguaggio e un
livello di governance — costruita in Go.

![Un workflow in esecuzione in checkmate](images/run-demo.gif)

## Da dove iniziare

- **[Guida per sviluppatori](plugin-dev/README.md)** — costruisci il tuo primo
  plugin in dieci minuti, poi il contratto, i runtime, il sandbox, i test e il
  packaging.
- **[Panoramica dell'architettura](OVERVIEW.md)** — il quadro completo:
  engine, API, deployment, operatività.
- **[Modello di sicurezza](SECURITY.md)** — il modello di minaccia e il design del sandbox.
- **[Riferimento dei plugin](PLUGINS.md)** — i plugin inclusi, una pagina ciascuno.

## Tre runtime per i plugin

| Runtime | Isolamento | Quando usarlo |
|---|---|---|
| `.so` (in-process) | fidato, condivide l'host | hot path, check nativi senza effetti |
| `subprocess` | sandbox del SO (default) | qualsiasi cosa che fa I/O |
| `wasm` (wazero) | niente WASI — niente rete, niente disco | plugin senza effetti in qualsiasi linguaggio |

## Avvio rapido

```sh
make plugins                 # compila i binari dei plugin
go build -o bin/scanner .    # compila il server (UI inclusa)
./bin/scanner                # http://127.0.0.1:8080
```

> Questo sito è costruito dal Markdown in `docs/` e pubblicato dalla CI a ogni
> push su `main`.
