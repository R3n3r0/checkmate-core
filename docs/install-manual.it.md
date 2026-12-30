# Installazione da sorgente

Compila ed esegui checkmate direttamente sulla tua macchina. Per una
configurazione completa che include ogni plugin e i suoi tool esterni (nmap,
nuclei, trivy, ZAP…), usa invece l'[immagine Docker](DOCKER.md).

## Requisiti

- **Go 1.26+** (il repository fissa `toolchain go1.26.12`).
- **make** e **git**.
- **Linux o macOS**. CGO non serve — il server e i plugin subprocess si
  compilano con `CGO_ENABLED=0`.
- **SQLite** funziona senza setup (un file, nessun server). PostgreSQL e MySQL
  sono opzionali — vedi [Database](#database).

La console web è già compilata e inclusa nel binario, quindi **non** servono
Node.js né una build frontend per eseguire il server.

!!! note "Tool esterni"
    Alcuni plugin invocano programmi esterni (`nmap-scan` → nmap,
    `nuclei-scan` → nuclei, `container-scan` → trivy, `zap-baseline` → OWASP
    ZAP, e così via). Lo scan di base e tutti i check nativi funzionano senza;
    installa solo i tool dei plugin che usi, oppure usa l'[immagine
    Docker](DOCKER.md) che li include tutti.

## Build ed esecuzione

```sh
git clone https://github.com/R3n3r0/checkmate-core.git checkmate
cd checkmate
make plugins                 # compila i binari dei plugin in plugins/bin
go build -o bin/scanner .    # compila il server (console web inclusa)
./bin/scanner                # parte su http://127.0.0.1:8080
```

Apri <http://127.0.0.1:8080> nel browser. In loopback non serve alcun token,
quindi puoi iniziare subito a creare ed eseguire workflow — vedi gli
[esempi d'uso](examples.md).

## Configurazione

checkmate si configura con variabili d'ambiente, o un file `.env` nella
directory di lavoro. Parti dall'esempio:

```sh
cp .env.example .env
```

Le variabili più importanti:

| Variabile | Default | Significato |
|---|---|---|
| `API_TOKEN` | — | Token Bearer per il ruolo **operator** (esegue scan, gestisce i workflow). |
| `ADMIN_TOKEN` | — | Token Bearer per il ruolo **admin** (impostazioni, backup, audit). Deve essere diverso da `API_TOKEN`. |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Nomi host, separati da virgola, su cui il server risponde. |
| `DB_TYPE` | `SQLITE` | `SQLITE`, `POSTGRES` o `MYSQL`. |
| `DB_NAME` | `/data/checkmate.db` | Percorso del file SQLite, o nome del database per PostgreSQL/MySQL. |

Genera i due token con valori casuali diversi:

```sh
openssl rand -hex 32   # API_TOKEN
openssl rand -hex 32   # ADMIN_TOKEN (deve essere diverso)
```

Impostati, l'API richiede `Authorization: Bearer $API_TOKEN` per le chiamate
operator e `Authorization: Bearer $ADMIN_TOKEN` per quelle admin.

## Database

SQLite è il default e non richiede setup: un file, creato al primo avvio. Per
usare un database server, imposta `DB_TYPE` e le variabili di connessione:

```sh
DB_TYPE=POSTGRES     # oppure MYSQL
DB_HOST=localhost
DB_NAME=checkmate
DB_USER=checkmate
DB_PASSWORD=change-me
```

Le tabelle vengono create e migrate automaticamente all'avvio. Lo stesso file di
backup si ripristina su tutti e tre i dialetti — vedi la
[guida Docker](DOCKER.md#postgres-e-mysql) e
[Operatività](OPERATIONS.md) per i dettagli.

## Esporre il server

Di default il server ascolta solo in loopback. Per raggiungerlo da altri host,
imposta un indirizzo di bind e **sempre** i token prima:

```sh
CHECKMATE_BIND=0.0.0.0
API_TOKEN=...
ADMIN_TOKEN=...
ALLOWED_HOSTS=scanner.example.com
```

Mettilo dietro un reverse proxy che termina il TLS. Il server emette
`Strict-Transport-Security` solo sulle richieste servite direttamente in TLS; se
il proxy termina il TLS, imposta l'HSTS sul proxy. Vedi la
[checklist di produzione](MESSA-IN-PRODUZIONE.md) prima di esporlo.

## Prossimi passi

- **[Esempi d'uso](examples.md)** — crea ed esegui il tuo primo workflow.
- **[Installazione con Docker](DOCKER.md)** — l'alternativa completa.
- **[Guida sviluppatore](plugin-dev/README.md)** — scrivi il tuo plugin.
