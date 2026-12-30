# 4. I runtime

Riferimenti: `pluginhost/subprocess_runner.go`, `pluginhost/so_runner.go`,
`plugincontract/wire.go`, `plugincontract/serve/serve.go`.

Il runtime si sceglie all'installazione, non nel plugin. Lo stesso sorgente
può essere compilato per entrambi:

```go
package main

// Plugin è il simbolo esportato usato dal runtime .so.
var Plugin plugincontract.Plugin = mioPlugin{}

// main è usato dal runtime subprocess: avvia il loop stdio.
func main() { serve.Serve(Plugin) }
```

```sh
CGO_ENABLED=0 go build -o plugins/bin/mio ./plugins/mio                 # subprocess
go build -buildmode=plugin -o plugins/bin/mio.so ./plugins/mio          # .so
```

`plugins/hello_scan` è l'esempio completo.

| | subprocess | `.so` |
|---|---|---|
| Dove gira | Processo separato, process group proprio | Nel processo dell'host |
| Isolamento | rlimit, ambiente filtrato; con rootfs anche chroot, namespace, utente non privilegiato, seccomp | Nessuno: vede memoria, file, rete e **tutto l'ambiente** dell'host |
| Fiducia richiesta | Qualunque | Solo `trust=trusted`, con firma valida se installato via upload |
| Un crash | Uccide il plugin, che riparte alla chiamata dopo | Un panic in `Execute` viene recuperato; un segfault in cgo o un panic in una goroutine del plugin abbatte l'host |
| `ctx` in `Execute` | Non scade mai: allo scadere l'host uccide il processo | Porta il timeout del nodo e va rispettato |
| Chiamate contemporanee | Una alla volta per plugin: l'engine mette in coda le altre, prima del timeout del nodo | Più insieme (`FLOW_MAX_PARALLEL`): `Execute` deve essere sicura per l'uso concorrente |
| Build | Statico, `CGO_ENABLED=0` | Stessa versione di Go, stesse dipendenze e stessi flag di build dell'host, cgo attivo |
| Sistemi | Tutti; il sandbox completo solo su Linux | Linux e macOS |
| Linguaggi | Qualunque, se parla il protocollo ([09-non-go.md](09-non-go.md)) | Solo Go |

Il subprocess è il default ed è l'unico ammesso per un plugin non fidato. Il
`.so` evita il costo della serializzazione JSON, ma per un plugin che fa rete
quel costo è trascurabile: va riservato a plugin dell'operatore, revisionati.

## Il protocollo su stdio

JSON su stdin/stdout, **un messaggio per riga** terminato da `\n`. È tutto
qui: `plugincontract/wire.go` definisce i tipi, `serve.Serve` li implementa
per i plugin Go.

```mermaid
sequenceDiagram
    participant H as host
    participant P as plugin
    H->>P: avvio del processo
    P->>H: {"magic":"go-va-plugin/v1","api_version":1}
    H->>P: {"method":"manifest"}
    P->>H: {"ok":true,"manifest":{...}}
    Note over H: verifica api_version e Requires
    H->>P: {"method":"execute","input":{"config":{...},"data":{...}}}
    P->>H: {"ok":true,"output":{"data":{...},"render":{...}}}
    H->>P: {"method":"execute","input":{...}}
    P->>H: {"ok":false,"error":"host mancante"}
    H->>P: chiusura di stdin, SIGKILL al process group
```

### Handshake

Appena partito, prima di leggere stdin, il plugin scrive su stdout:

```json
{"magic":"go-va-plugin/v1","api_version":1}
```

(`plugincontract.Handshake`, con `HandshakeMagic` e `APIVersion`.) L'host
legge **la prima riga** di stdout e la vuole così: qualunque altra cosa scritta
prima (un banner, un log su stdout) fa fallire il caricamento con
`handshake non valido`. La riga può essere lunga al massimo 64 KiB e deve
arrivare entro lo `StartupTimeout`, 10 secondi di default.

Subito dopo, entro lo stesso timeout, l'host chiede il manifest:

```json
{"method":"manifest"}
```

e si aspetta:

```json
{"ok":true,"manifest":{"name":"my-check","version":"0.1.0","api_version":1,"category":"scan", "...": "..."}}
```

Poi verifica `manifest.api_version` e la presenza nel rootfs dei comandi in
`requires`. Se uno dei controlli fallisce il processo viene ucciso e il plugin
non viene caricato.

### Richieste e risposte

```go
type WireRequest struct {
    Method string `json:"method"`           // "manifest" | "execute"
    Input  *Input `json:"input,omitempty"`  // solo per execute
}

type WireResponse struct {
    OK       bool      `json:"ok"`
    Error    string    `json:"error,omitempty"`
    Manifest *Manifest `json:"manifest,omitempty"` // risposta a manifest
    Output   *Output   `json:"output,omitempty"`   // risposta a execute
}
```

- `execute` porta `input` con `config` (l'oggetto JSON della config del nodo)
  e `data` (porta → valore).
- Risposta di successo: `ok: true` e `output` (può mancare: vale un output
  vuoto). Risposta di errore: `ok: false` e `error`, che l'host riporta come
  `errore nel plugin "<nome>": <error>`.
- Un metodo sconosciuto, o una riga che non è JSON, va risposta con
  `ok: false`: `serve.Serve` fa così.
- Una sola richiesta alla volta per processo: l'host serializza le chiamate
  e ne invia una nuova solo dopo aver letto la risposta. Due rami di un
  workflow che usano lo stesso plugin si aspettano a vicenda.

### Limiti dei messaggi

| Direzione | Limite | Oltre il limite |
|---|---|---|
| plugin → host, handshake | 64 KiB | Caricamento fallito |
| plugin → host, ogni risposta | 32 MiB (`DefaultMaxMessageBytes`, a capo compreso) | `ErrMessageTooLarge`: processo ucciso, chiamata fallita |
| host → plugin, ogni richiesta | 16 MiB nel lato plugin di `serve.Serve` (`bufio.Scanner`) | `serve.Serve` esce, il processo termina, la chiamata fallisce con un errore di lettura; alla chiamata dopo il plugin riparte |

Il limite in ingresso pesa sui nodi che ricevono liste raccolte da un ciclo
(`collect` di mille risultati): un plugin che deve accettare input grandi e
non usa `serve.Serve` può alzarlo, quello in uscita no.

### stdout e stderr

- **stdout è riservato al protocollo.** Un `fmt.Println` di debug viene letto
  come risposta: `risposta non valida`, processo ucciso. Vale anche per i
  comandi esterni lanciati dal plugin: il loro stdout va catturato
  (`cmd.Stdout = &buf`), mai lasciato ereditare.
- **stderr va nei log dell'host**, riga per riga, come
  `[plugin <percorso>] <riga>`. I caratteri di controllo sono resi visibili
  come escape, le righe oltre 8 KiB troncate (`…[troncata]`). L'host legge
  stderr di continuo, quindi scriverci non blocca mai il plugin. Non scriverci
  segreti: i log non sono un canale riservato.

## Ciclo di vita del processo

- Il processo parte al caricamento del plugin (avvio dell'host o
  installazione) e vive quanto l'host, servendo tutte le chiamate.
- Se muore (crash, limite di CPU, ucciso per timeout o per un messaggio
  fuori misura) la **chiamata successiva** lo riavvia, con gli stessi
  controlli del primo avvio. Al riavvio nome e versione nel manifest devono
  essere quelli registrati, altrimenti il riavvio fallisce: il binario non va
  sostituito sotto un plugin installato.
- La chiamata in corso quando il processo muore non viene ripetuta: fallisce.
- Riavvii ravvicinati: il primo dopo una morte è immediato; se il processo
  muore di nuovo senza una risposta valida in mezzo, il riavvio successivo
  aspetta 1 s, poi 2 s, 4 s, fino a 30 s. Durante l'attesa le chiamate
  falliscono subito con `riavvio del plugin rimandato`. Una risposta valida,
  anche di errore applicativo, azzera il contatore.
- Alla disinstallazione e allo spegnimento l'host chiude stdin e manda
  SIGKILL all'intero process group: i processi figli muoiono con il plugin.
  Su Linux il plugin riceve SIGKILL anche se l'host muore (`Pdeathsig`);
  altrove termina quando vede EOF su stdin, come fa `serve.Serve`.
- Il plugin non deve contare su stato in memoria fra una chiamata e l'altra:
  il processo può essere stato riavviato.

## Timeout

| Dove | Default | Come cambiarlo |
|---|---|---|
| Avvio (handshake + manifest) | 10 s | `Limits.StartupTimeout` (non configurabile da ambiente) |
| Un nodo in un workflow | 10 min | `FLOW_NODE_TIMEOUT` (durata Go, `0` lo disattiva). Non si applica se il chiamante ha già una scadenza |
| Un run pianificato da cron | 1 h | — |
| `POST /api/plugins/execute` | 30 s | `timeout_ms` nella richiesta, al massimo 10 min |
| CPU del processo | 60 s **cumulativi** | `Limits.CPUSeconds` |

Cosa succede allo scadere:

- **subprocess**: l'host smette di aspettare, uccide il processo (lo stdio
  sarebbe desincronizzato) e la chiamata fallisce con `plugin ... interrotto,
  processo terminato`. Il `ctx` che `serve.Serve` passa a `Execute` è
  `context.Background()`: il plugin non vede la scadenza. Per rispondere con
  un errore leggibile prima di essere ucciso, il plugin si dà un timeout suo,
  dalla config (`timeout_ms`), più corto di quello del nodo.
- **`.so`**: `ctx` porta la scadenza. L'host chiama `Execute` direttamente e
  ne aspetta il ritorno: un `.so` che ignora `ctx` tiene fermo il run.

Il limite di CPU vale per la vita del processo, non per chiamata: un plugin
che usa molta CPU viene ucciso dopo 60 s di CPU totali (anche distribuiti su
molte chiamate) e riparte alla chiamata successiva con un budget nuovo. La
chiamata in corso in quel momento fallisce.

## Regole specifiche del `.so`

- Gira nel processo dell'host, senza isolamento e con tutto il suo
  ambiente: `os.Getenv` vede le credenziali del database e i token.
- Ammesso solo con `trust=trusted`; via upload serve una firma valida
  ([07-packaging.md](07-packaging.md)).
- Va compilato con la **stessa** versione di Go, le stesse versioni delle
  dipendenze in comune e gli stessi flag (per esempio `-trimpath` su
  entrambi o su nessuno) dell'host, altrimenti `plugin.Open` fallisce con
  `plugin was built with a different version of package ...`. Per questo
  `plugincontract` dipende solo dalla standard library.
- Deve esportare `var Plugin plugincontract.Plugin`: l'host cerca il simbolo
  `Plugin` (`pluginhost.PluginSymbol`).
- Un `.so` non si scarica: disinstallarlo lo toglie dal registry, ma il
  codice resta in memoria fino al riavvio dell'host.
- Non può avere un rootfs: `rootfs` con `runtime=so` è un errore.
