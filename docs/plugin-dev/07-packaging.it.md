# 7. Impacchettare e installare

Riferimenti: `services/plugins/service.go`, `services/plugins/source.go`,
`services/plugins/verify.go`, `cmd/plugin-sign`, `controller/plugin_controller.go`.

## Build

| Runtime | Comando |
|---|---|
| subprocess | `CGO_ENABLED=0 go build -trimpath -o my_check ./plugins/my_check` |
| `.so` | `go build -buildmode=plugin -o my_check.so ./plugins/my_check` |

- `CGO_ENABLED=0`: il binario è statico e parte in un rootfs senza libc.
- `-trimpath`: non incide nel binario i percorsi della macchina di build.
  `install-repo` lo usa, insieme a `-buildvcs=false`.
- Il binario gira sull'architettura dell'host: per un host Linux amd64 da un
  Mac, `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ...`.
- Un `.so` va compilato con la stessa versione di Go, le stesse dipendenze e
  gli stessi flag dell'host (con `-trimpath` solo se anche l'host lo usa; il
  Makefile non lo usa). Non si compila in modo incrociato.

## Livelli di fiducia

Il livello si sceglie all'installazione (`trust`), insieme al runtime.

| | `trusted` | `untrusted` |
|---|---|---|
| Runtime ammessi | `so`, `subprocess` | solo `subprocess` |
| Firma via upload | Obbligatoria e valida, da una chiave in `PLUGIN_KEYS_DIR` | Facoltativa; se presente deve essere valida |
| Rootfs via upload | Facoltativo | Obbligatorio (salvo `PLUGIN_ALLOW_UNSANDBOXED=1`) |
| `install-repo` | — | Sempre così |
| Seed da `PLUGIN_DIR` | I `.so` | Gli eseguibili |

Combinazioni rifiutate: `runtime=so` con `trust=untrusted`, un `trust`
diverso da `trusted`/`untrusted`, `runtime=so` con un `rootfs`.

## Firma

La firma è ed25519 sui byte del binario, in base64.

```sh
make plugin-sign                                        # compila bin/plugin-sign
bin/plugin-sign keygen -out miachiave                   # miachiave.key (privata, 0600) + miachiave.pub
cp miachiave.pub plugins/keys/                          # rende fidata la chiave sull'host
bin/plugin-sign sign -key miachiave.key -in my_check.so # stampa la firma base64
```

- `keygen` non sovrascrive mai file esistenti.
- I file in `PLUGIN_KEYS_DIR` (default `plugins/keys`) sono letti tutti,
  qualunque estensione: ognuno contiene una chiave pubblica in base64 (righe
  vuote e righe che iniziano con `#` ignorate). Un file che non è una chiave
  pubblica valida viene ignorato con un messaggio nei log.
- L'ID di una chiave sono i primi 16 caratteri esadecimali dello sha256
  della chiave pubblica: compare nel record del plugin (`SignerKeyID`).
- `*.key` e `plugins/keys/` sono esclusi da git.
- A ogni avvio l'host ricontrolla sha256 e firma dei plugin installati.
  Togliere una chiave da `PLUGIN_KEYS_DIR` vale come revoca: i plugin firmati
  solo da lei vengono disabilitati. Un binario alterato su disco viene
  disabilitato (`enabled=false`) e non torna da solo: va reinstallato.

## Installazione via API

Regole d'accesso:

- con `API_TOKEN`, ogni chiamata vuole `-H "Authorization: Bearer $API_TOKEN"`;
- con `ADMIN_TOKEN`, upload, `install-repo` e disinstallazione accettano
  **solo** `ADMIN_TOKEN` (che vale anche per il resto dell'API). Senza
  `ADMIN_TOKEN` chi ha `API_TOKEN` può installare plugin, cioè eseguire
  codice sull'host.

### Upload del binario

`POST /api/plugins/install`, `multipart/form-data`:

| Campo | Valori | |
|---|---|---|
| `file` | il binario | obbligatorio; al massimo 256 MiB (limite del corpo della richiesta) |
| `runtime` | `so` \| `subprocess` | obbligatorio |
| `trust` | `trusted` \| `untrusted` | obbligatorio |
| `signature` | firma base64 | obbligatoria per `trusted` |
| `rootfs` | nome di un rootfs sotto `PLUGIN_DEPS_DIR` | obbligatorio per `untrusted` |

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F file=@my_check.so -F runtime=so -F trust=trusted \
     -F signature="$(bin/plugin-sign sign -key miachiave.key -in my_check.so)" \
     http://localhost:8080/api/plugins/install

curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F file=@my_check -F runtime=subprocess -F trust=untrusted -F rootfs=base \
     http://localhost:8080/api/plugins/install
```

Il nome del file non conta: il binario viene salvato in `PLUGIN_INSTALL_DIR`
con il suo sha256 come nome, verificato sugli stessi byte che poi carica.
Installarlo vuol dire **eseguirlo** (per leggere il manifest): per questo i
controlli di fiducia e di rootfs avvengono prima. La risposta `201` è il
record installato, con `entry_id` (`my-check@subprocess`), checksum e firma.

### Da un repository git

`POST /api/plugins/install-repo`, JSON:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
     http://localhost:8080/api/plugins/install-repo \
     -d '{"repo_url":"https://github.com/org/my-check","tag":"v1.0.0","sub_path":"cmd/my-check","rootfs":"base"}'
```

| Campo | |
|---|---|
| `repo_url` | Solo `https://`, senza credenziali nell'URL. Niente `http://`, `ssh://`, `git@`, `file://`, percorsi locali (questi ultimi solo con `PLUGIN_ALLOW_LOCAL_REPOS=1`, in sviluppo) |
| `tag` o `branch` | Esattamente uno dei due |
| `sub_path` | Il package da compilare, relativo al repository; non può uscirne. Vuoto = radice |
| `rootfs` | Obbligatorio (il plugin è `untrusted`); verificato **prima** del clone |

L'host clona (superficiale, con timeout, passando da netguard), poi:

- rifiuta il repository se contiene un **link simbolico** qualsiasi;
- cerca il `go.mod`: in `sub_path` se c'è (modulo nel sottodirectory),
  altrimenti alla radice (monorepo). **Serve un `go.mod`**: senza, la build
  fallisce;
- rifiuta un `go.mod` con `replace` verso **directory fuori dal clone**
  (assolute o con `..` che esce); un `replace` verso una directory dentro il
  clone o verso un altro modulo va bene;
- compila con `go build -trimpath -buildvcs=false -modcacherw`, con
  `CGO_ENABLED=0`, `GOTOOLCHAIN=local` (una direttiva `toolchain` nel
  `go.mod` non fa scaricare un'altra toolchain: la versione di Go richiesta
  deve essere disponibile sull'host), `GOENV=off`, `GOWORK=off`, una `HOME`
  e una cache dedicate, e solo le variabili di proxy e checksum dei moduli
  dall'ambiente dell'host;
- limita la build a 5 minuti e a 2 build contemporanee;
- installa il binario come `untrusted`/`subprocess`.

Gli errori di compilazione vanno nei log del server; al client arriva solo
`compilazione del plugin fallita: i dettagli sono nei log del server`.
Conviene quindi provare la build in locale con le stesse condizioni:

```sh
CGO_ENABLED=0 GOWORK=off GOENV=off GOTOOLCHAIN=local go build -trimpath -buildvcs=false ./cmd/my-check
```

### Un plugin fuori da questo repository

Il modulo dell'host si chiama `go-va-continous-scanner`, un percorso che il
proxy dei moduli non sa risolvere: un repository esterno non può fare
`go get` di `plugincontract`. La via che `install-repo` accetta è portare
nel repository una copia del contratto (solo standard library) e puntarla
con un `replace` interno:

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

Lo scheletro si genera con `go run ./cmd/plugin-new -name my-check -category
scan -dir ../my-check` dal repository di checkmate, poi si copiano i file del
contratto. Questa struttura è stata verificata compilando e testando lo
scheletro con `GOPROXY=off`, `GOWORK=off`, `CGO_ENABLED=0`. Se il plugin usa
`plugins/netguard` (anch'esso solo standard library), se ne copia la
directory in `third_party/checkmate/plugins/netguard`. La copia del
contratto va aggiornata quando cambia `APIVersion`.

### Disinstallazione

```sh
curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:8080/api/plugins/my-check@subprocess
```

Rimuove il plugin dal registry e dal database, e il binario se lo gestisce
lo scanner (install dir o storage di `install-repo`); i file dell'operatore in
`PLUGIN_DIR` restano.

### Sviluppo: PLUGIN_DIR

In sviluppo basta copiare il binario in `PLUGIN_DIR` (default `plugins/bin`):
all'avvio l'host installa gli eseguibili come `untrusted`/`subprocess` e i
`.so` come `trusted`, senza firma e senza rootfs obbligatorio. Un rootfs con
lo stesso nome del binario in `PLUGIN_DEPS_DIR` gli viene assegnato da sé.

## Versioni e compatibilità

- **`APIVersion`** (`plugincontract.APIVersion`, oggi `1`) è la
  compatibilità con l'host. Un plugin con un'altra versione non si carica:
  `api_version incompatibile (plugin=2, host=1)`. Il manifest la dichiara con
  `APIVersion: plugincontract.APIVersion`, così la prende dalla copia del
  contratto con cui è compilato.
- **`Version`** è la versione del plugin, libera. Usare il semver e
  incrementarla a ogni rilascio. Il registry identifica il plugin per
  `nome@runtime`, non per versione: **installare una versione nuova di un
  plugin già caricato non ha effetto** (l'host ritorna il record esistente).
  Per aggiornare: disinstallare, poi installare la nuova versione.
- I workflow referenziano `nome@runtime`: una versione nuova deve restare
  compatibile con le config salvate. Aggiungere un campo di config con un
  default va bene; rinominarne o toglierne uno rompe i nodi esistenti (che
  con `DisallowUnknownFields`, come nello scheletro, falliscono con un
  errore chiaro invece di ignorare il campo). Lo stesso per le porte: un
  edge verso una porta che non esiste più fa rifiutare il workflow al
  prossimo salvataggio.
- Un cambiamento incompatibile si fa con un **nome nuovo** (`my-check-v2`),
  che può convivere con il vecchio.
- Il manifest viene riletto a ogni riavvio del processo: nome e versione
  devono restare quelli registrati, quindi il binario di un plugin installato
  non va sostituito sul posto.
