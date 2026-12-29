# Operatività

Come si tiene in esercizio un'istanza di checkmate: metriche per il
monitoraggio, la specifica OpenAPI dell'API e il backup del database.
L'installazione con Docker è in [DOCKER.md](DOCKER.md).

- [Metriche Prometheus](#metriche-prometheus)
- [Specifica OpenAPI](#specifica-openapi)
- [Backup e ripristino](#backup-e-ripristino)

## Metriche Prometheus

`GET /metrics` espone le metriche nel formato testuale di Prometheus
(exposition format 0.0.4). Sta fuori da `/api`, dove Prometheus le cerca di
default; le stesse metriche restano anche su `GET /api/metrics`, con le
regole d'accesso del resto dell'API.

### Accesso

`/metrics` non è pubblica. Passa una richiesta che porta come
`Authorization: Bearer`:

- `METRICS_TOKEN`, il token pensato per lo scrape: apre **solo** `/metrics`,
  non vale nulla su `/api`. Così nella configurazione di Prometheus non finisce
  un token che gestisce workflow e plugin. Deve essere diverso da `API_TOKEN` e
  `ADMIN_TOKEN`, altrimenti il server non parte;
- `API_TOKEN` o `ADMIN_TOKEN`;
- oppure il cookie di una sessione SSO, di qualunque ruolo.

Senza credenziali `/metrics` risponde solo se l'API stessa è aperta (bind su
loopback senza `API_TOKEN` né SSO) **e** `METRICS_TOKEN` non è impostato:
impostarlo chiude `/metrics` anche in sviluppo. Il controllo dell'header
`Host` vale come per il resto: Prometheus deve chiamare con un nome che sta in
`ALLOWED_HOSTS`.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: checkmate
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/checkmate-metrics-token
    static_configs:
      - targets: ["checkmate.example.org"]
```

### Metriche esposte

Di processo: vivono in memoria e ripartono da zero a ogni avvio del server,
come Prometheus si aspetta da un contatore dopo un riavvio.

| Metrica | Tipo | Label | Significato |
|---|---|---|---|
| `checkmate_runs_finished_total` | counter | `status` (`SUCCESS`, `FAILED`, `WAITING`), `trigger` (`manual`, `cron`, `resume`, `approval`) | Run di workflow conclusi. Un run fermo su approval-gate conta come `WAITING`; quando la decisione lo fa proseguire, il tratto successivo conta con `trigger=approval` |
| `checkmate_run_duration_seconds` | histogram | `status` | Durata dei run, bucket da 1 secondo a 1 ora |
| `checkmate_node_executions_total` | counter | `plugin` (`nome@runtime`), `status` (`SUCCESS`, `FAILED`, `WAITING`) | Esecuzioni di plugin dentro i run. I nodi saltati e quelli riusati da una ripresa non contano |
| `checkmate_plugin_sandbox_failures_total` | counter | `plugin` (nome del manifest), `reason` | Guasti del processo isolato dei plugin subprocess (vedi sotto) |
| `checkmate_http_requests_total` | counter | `method`, `route`, `status` | Richieste HTTP, comprese quelle rifiutate (401, 403, 415) |
| `checkmate_http_request_duration_seconds` | histogram | `method`, `route` | Durata delle richieste, bucket da 5 ms a 5 minuti (`POST /api/workflows/:id/run` è sincrona) |

Lette dal database, in cache per 30 secondi (uno scrape frequente non
diventa una query a ogni scrape):

| Metrica | Tipo | Label | Significato |
|---|---|---|---|
| `checkmate_workflow_runs_total` | counter | `status` | Run salvati. Scende se si cancella un workflow col suo storico: per Prometheus è un reset |
| `checkmate_findings_open` | gauge | `severity` | Finding aperti per gravità; tutte le gravità compaiono, anche a zero |
| `checkmate_plugins_loaded` | gauge | — | Plugin nel registry (letto a ogni scrape, non dal database) |

I motivi di `checkmate_plugin_sandbox_failures_total`:

| `reason` | Quando |
|---|---|
| `start` | Il riavvio del plugin fallisce: rootfs o privilegi mancanti, handshake scaduto, binario cambiato sotto i piedi |
| `backoff` | Dopo terminazioni ripetute il riavvio è rimandato, e la chiamata fallisce subito |
| `exit` | Il processo è morto fra una chiamata e l'altra (crash, `RLIMIT_CPU`, memoria) |
| `timeout` | La chiamata è scaduta o è stata annullata, e il processo è stato ucciso |
| `message_too_large` | La risposta del plugin supera il limite di dimensione |
| `protocol` | Risposta illeggibile o stdio chiuso a metà chiamata |

### Cardinalità

Le label hanno valori da insiemi chiusi o piccoli. `route` è il template
registrato nel router (`/api/workflows/:id`), mai il percorso della
richiesta: con il percorso grezzo ogni ID e ogni scansione di un crawler
diventerebbe una serie nuova. Le richieste senza una route (i 404, le pagine
della console servite dal fallback della SPA) hanno `route="unmatched"`. I
metodi HTTP fuori dallo standard diventano `OTHER`. Come ultima rete, ogni
metrica tiene al più 2000 serie: oltre, le osservazioni nuove finiscono nella
serie con tutte le label a `other`.

### Allarmi d'esempio

```yaml
groups:
  - name: checkmate
    rules:
      - alert: CheckmateRunFalliti
        expr: increase(checkmate_runs_finished_total{status="FAILED"}[1h]) > 3
        annotations:
          summary: "Più di tre run falliti nell'ultima ora"
      - alert: CheckmateSandboxInstabile
        expr: increase(checkmate_plugin_sandbox_failures_total[15m]) > 5
        annotations:
          summary: "Il plugin {{ $labels.plugin }} si guasta ({{ $labels.reason }})"
      - alert: CheckmateFindingCritici
        expr: checkmate_findings_open{severity="critical"} > 0
        for: 30m
```

## Specifica OpenAPI

La specifica OpenAPI 3.1 dell'API REST sta in
[docs/openapi.yaml](openapi.yaml) ed è incorporata nel binario: il server la
serve su `GET /api/openapi.yaml`, con le regole d'accesso di `/api`. I
percorsi sono completi (`/api/hosts`, `/health`, `/metrics`, `/auth/login`),
con un solo server, `/`.

```sh
curl -H "Authorization: Bearer $API_TOKEN" http://localhost:8080/api/openapi.yaml > checkmate.yaml
```

Non può restare indietro rispetto al codice: `test/openapi_test.go` costruisce
il router completo e confronta le route registrate con quelle della
specifica, nei due sensi (una route nuova senza specifica fa fallire il test,
come una route documentata che non esiste più), e verifica che ogni `$ref`
punti a un componente esistente. Restano fuori la console (`/`,
`/assets/*`) e l'interfaccia Swagger (`/docs/*`). Una route nuova va quindi
aggiunta a `docs/openapi.yaml` nello stesso commit.

## Backup e ripristino

Il backup è un'esportazione portabile del database: JSON Lines compresso con
gzip, una riga per record, con le colonne dei modelli e i tempi in RFC 3339.
Non dipende dal dialetto: un backup fatto su SQLite si ripristina su MySQL o
Postgres e viceversa, ed è anche il modo di migrare da un database all'altro.

### Da riga di comando

Il binario del server ha due sottocomandi, che usano la stessa
configurazione del database (`DB_TYPE`, `DB_NAME`, `DB_HOST`…, anche da
`.env`) ed escono senza avviare il server:

```sh
./bin/scanner backup  --out checkmate.jsonl.gz [--runs] [--audit]
./bin/scanner restore --in  checkmate.jsonl.gz [--force]
```

| Opzione | Significato |
|---|---|
| `--out FILE` | Dove scrivere il backup; `-` per lo standard output. Il file nasce con permessi `0600` e compare col suo nome solo a export riuscito (prima è un file temporaneo nella stessa directory) |
| `--runs` | Include lo storico dei run (`workflow_runs`, `node_runs`), che è di solito la parte più grande |
| `--audit` | Include l'audit log |
| `--in FILE` | Il backup da ripristinare; `-` per lo standard input. Compresso o no, lo si riconosce dal contenuto |
| `--force` | Ripristina anche in un database che ha già dei dati, sostituendoli |

Codici d'uscita: `0` riuscito, `1` errore, `2` argomenti non validi, `3`
database di destinazione non vuoto (senza `--force`). I log vanno sullo
standard error, così `--out -` si può mandare in una pipe:

```sh
./bin/scanner backup --out - --runs | ssh backup@nas 'cat > checkmate-$(date +%F).jsonl.gz'
```

Per spostare un'istanza da SQLite a Postgres:

```sh
DB_TYPE= DB_NAME=checkmate.db ./bin/scanner backup --out mig.jsonl.gz --runs --audit
DB_TYPE=POSTGRES DB_HOST=db DB_PORT=5432 DB_USER=checkmate DB_PASSWORD=… DB_NAME=checkmate \
  ./bin/scanner restore --in mig.jsonl.gz
```

### Dall'API

`GET /api/admin/backup?runs=true&audit=true` scarica lo stesso file
(`checkmate-backup-AAAAMMGGTHHMMSSZ.jsonl.gz`). È riservato
all'amministratore (ruolo `admin` con l'SSO, `ADMIN_TOKEN` con i token, o
`API_TOKEN` se `ADMIN_TOKEN` non è impostato) e finisce nell'audit log anche
se è una GET: chi scarica tutto il database deve lasciare traccia. Un solo
backup alla volta (`409` per il secondo). Il file parte subito, senza passare
dalla memoria; se l'export si interrompe a metà il file resta senza la riga
di chiusura, e il ripristino lo rifiuta. Il ripristino si fa solo da riga di
comando.

```sh
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://checkmate.example.org/api/admin/backup?runs=true" -o checkmate.jsonl.gz
```

### Cosa contiene

| Tabelle | Sempre | Con `--runs` | Con `--audit` |
|---|---|---|---|
| `services`, `hosts`, `port_enables` (inventario) | ✓ | | |
| `workflows`, `nodes`, `edges`, `triggers` | ✓ | | |
| `plugin_state` (lo stato persistente dei nodi, in chiaro) | ✓ | | |
| `relations` (le relazioni materializzate dei nodi, per exposure-graph) | ✓ | | |
| `installed_plugins` (il registry, non i binari) | ✓ | | |
| `findings`, `finding_events`, `asset_meta` (proprietario, tag e criticità degli host) | ✓ | | |
| `users`, `settings` | ✓ | | |
| `workflow_runs`, `node_runs`, `approvals` (le richieste di approval-gate, senza i link firmati) | | ✓ | |
| `audit_events` | | | ✓ |

Le righe cancellate in modo logico (`deleted_at`) ci sono: il backup è il
database com'è. Senza `--runs`, finding ed eventi restano ma i loro
`last_run_id` e `run_id` puntano a run che non ci sono. Il ciclo di vita dei
finding non ne risente: al run successivo si confrontano con quello che il
nodo trova, come sempre.

Non c'è, e non ci sarà mai:

- **le sessioni SSO** (`sessions`): sono credenziali. Dopo un ripristino gli
  utenti rifanno il login;
- **i binari dei plugin installati**: il backup ha le righe del registry
  (percorso, checksum, firma), non i file. Vanno copiati a parte
  `PLUGIN_INSTALL_DIR` (o il bucket MinIO/S3), `PLUGIN_KEYS_DIR` e
  `PLUGIN_DEPS_DIR`; un plugin il cui binario manca all'avvio non viene
  caricato e lo dice il log;
- **la chiave di cifratura dei segreti**. Le impostazioni passano così come
  sono nel database: la chiave API dell'agente resta **cifrata** con
  `CHECKMATE_SECRET_KEY` o con `secret.key`. Per usarla dopo il ripristino il
  server deve avere la stessa chiave; altrimenti la console mostra
  l'impostazione ma la chiave non si decifra, e va reinserita. Conserva la
  chiave separata dal backup: chi ha entrambi ha la chiave API in chiaro.

Il file contiene comunque inventario, finding (con le evidenze) e l'elenco
degli utenti: trattalo come dato riservato, come il database.

### Il formato

```text
{"format":"checkmate-backup","version":1,"created_at":"2026-11-26T10:15:00Z","dialect":"sqlite","runs":true,"audit":false,"tables":["services","hosts",…]}
{"table":"services","row":{"id":1,"name":"SSH","regex":"(?i)^SSH-\\d",…}}
…
{"end":true,"rows":{"services":8,"hosts":12,…}}
```

La prima riga è l'intestazione con la versione del formato; le tabelle
seguono in ordine di dipendenza (una tabella dopo quelle a cui puntano le sue
chiavi esterne); l'ultima riga conta le righe di ogni tabella. Il ripristino
accetta le versioni fino a quella che conosce e rifiuta:

- un file di una versione successiva, che viene da un checkmate più nuovo;
- una tabella o una colonna che questa versione non conosce (ignorarla
  perderebbe dati in silenzio);
- un file senza la riga di chiusura, o con conti diversi dalle righe lette
  (un download interrotto, un disco pieno);
- qualunque dato dopo la riga di chiusura.

Una colonna che il file non ha (un backup di una versione precedente)
prende il default del database.

### Il ripristino

1. crea le tabelle che mancano, come fa l'avvio del server;
2. controlla che il database sia vuoto. Non contano il catalogo dei servizi,
   che l'avvio del server riempie da sé, e l'audit log se il backup non lo
   contiene: un database appena creato da un primo avvio si ripristina senza
   `--force`, a meno che quell'avvio abbia installato i plugin di sviluppo
   da `PLUGIN_DIR` (righe in `installed_plugins`). Altrimenti si ferma con
   l'elenco delle tabelle piene e il codice d'uscita `3`;
3. in **una sola transazione**: chiude le sessioni SSO, svuota le tabelle che
   sostituisce (tutte, tranne l'audit log quando il backup non lo porta: un
   ripristino non cancella la traccia di chi ha fatto cosa, se non la
   rimpiazza), scrive le righe a lotti di 200 con i loro ID e verifica la
   chiusura;
4. su Postgres riallinea le sequenze degli ID dopo il più alto ripristinato;
   MySQL e SQLite lo fanno da sé.

Se qualcosa va storto (file corrotto, troncato, una riga che il database
rifiuta) la transazione si annulla e il database resta com'era.

**Il server va fermato** durante il ripristino: scrive nelle stesse tabelle
(run del cron, sessioni) e tiene in memoria registry e trigger, che rilegge
solo all'avvio.

### Con Docker

Nell'immagine (vedi [DOCKER.md](DOCKER.md)) gli stessi sottocomandi passano
dall'entrypoint, che legge i segreti come per il server (`DB_PASSWORD_FILE`,
`/run/secrets/...`) e non chiede i privilegi del sandbox. `docker compose
exec` non passa dall'entrypoint: lo si chiama esplicitamente, altrimenti una
password data come file non arriva al comando.

```sh
# backup del database in uso, nel volume dei dati, a server acceso
docker compose exec checkmate docker-entrypoint.sh checkmate backup --out /data/checkmate.jsonl.gz --runs --audit
docker compose cp checkmate:/data/checkmate.jsonl.gz ./checkmate-$(date +%F).jsonl.gz

# ripristino in un database vuoto: il server va fermato
docker compose stop checkmate
docker compose run --rm --no-deps checkmate restore --in /data/checkmate.jsonl.gz
docker compose start checkmate
```

Insieme al file del backup va conservata la chiave di cifratura
(`/data/secret.key` nel volume, o `CHECKMATE_SECRET_KEY`).

### Da SQLite a Postgres o MySQL

Il passaggio da SQLite (il default dell'immagine) a Postgres o MySQL, con i
profili di `docker-compose.yml`:

```sh
# 1. backup da SQLite, a server fermo per una fotografia coerente
docker compose stop checkmate
docker compose run --rm --no-deps checkmate backup --out /data/mig.jsonl.gz --runs --audit

# 2. in .env: DB_TYPE=POSTGRES, DB_HOST=postgres, DB_NAME=checkmate, DB_PASSWORD=...
#    (MySQL: DB_TYPE=MYSQL, DB_HOST=mysql). Poi il database vuoto:
docker compose --profile postgres up -d postgres

# 3. ripristino nel database nuovo, e avvio del server su di esso
docker compose --profile postgres run --rm --no-deps checkmate restore --in /data/mig.jsonl.gz
docker compose --profile postgres up -d
```

Il ripristino stampa le righe per tabella; per un controllo completo si rifà
il backup dal database nuovo e si confrontano le righe di chiusura dei due
file (`gzip -dc FILE | tail -n 1`): devono avere gli stessi conti.

`scripts/docker-backup-roundtrip.sh` (`make docker-roundtrip`, e la CI) fa
tutto questo da sé: popola un'istanza su SQLite (un run, finding, un asset,
le impostazioni e un nodo con un output oltre i 64 KiB), la ripristina in un
Postgres e in un MySQL vuoti, confronta i conti di ogni tabella, poi avvia il
server su ciascuno e verifica che i plugin si ricarichino dal database e che
un run e un host nuovi si salvino (su Postgres le sequenze vanno riallineate
dal ripristino, sotto).

Differenze fra i dialetti che il round trip mette in luce:

- **Precisione dei tempi.** SQLite conserva i nanosecondi, Postgres i
  microsecondi, MySQL i millisecondi (`datetime(3)`): passando da SQLite a
  MySQL i tempi perdono la parte sotto il millisecondo. Non cambia nulla
  per il ciclo di vita dei finding.
- **Testo lungo.** Fino a questa versione i campi di testo lungo (l'output
  dei nodi, le evidenze dei finding, il manifest dei plugin) erano
  `type:text`, che su MySQL è un `TEXT` da 64 KiB: il run di uno scanner con
  un output più grande non si salvava, e un backup fatto su SQLite o
  Postgres non si ripristinava su MySQL (`Error 1406: Data too long for
  column 'output'`). Ora GORM sceglie `longtext` su MySQL e `text` sugli
  altri; all'avvio la migrazione converte le colonne di un MySQL esistente.
  `TestTestoSenzaLimiteSuMySQL` impedisce che un campo nuovo ricada nel
  `TEXT`.

### Coerenza del backup a server acceso

Su MySQL e Postgres l'export legge tutto in una transazione in sola lettura
con isolamento `REPEATABLE READ`: è una fotografia coerente anche col server
che lavora. Su SQLite una transazione lunga bloccherebbe le scritture del
server, quindi l'export legge tabella per tabella: un run che finisce durante
il backup può comparire a metà (il run senza tutti i suoi nodi, o finding di
un run assente). Per un backup esattamente coerente su SQLite si ferma il
server, oppure si copia il file del database a server fermo.

### Una tabella nuova

L'elenco delle tabelle è in `services/backup` (`tabelle` ed `escluse`).
`TestTabelleComeLaMigrazione` confronta quell'elenco con i modelli migrati
all'avvio (`services/startup`): un modello nuovo che non compare in nessuno
dei due fa fallire il test, invece di sparire in silenzio da ogni backup.

## Run in attesa di approvazione

Un run fermo su [approval-gate](plugins/approval-gate.md) è `WAITING`: non
occupa nulla (nessuna goroutine, nessun timeout che corre) e resta così
anche dopo un riavvio. Il server ogni minuto, e subito all'avvio:

- chiude come `expired` le richieste oltre la scadenza, e il run prosegue
  come dice `on_timeout` del nodo;
- fa proseguire i run la cui decisione è arrivata mentre il server era
  spento, o mentre il run finiva di fermarsi.

Cosa sapere:

- `CHECKMATE_PUBLIC_URL` compone i link delle notifiche; senza, i link alla
  console sono relativi e i nodi con `signed_links` falliscono con un errore
  che lo dice;
- i link firmati si verificano con una chiave derivata dalla chiave dei
  segreti (`CHECKMATE_SECRET_KEY` o `secret.key`): cambiarla invalida i link
  delle richieste ancora aperte, che si decidono comunque dalla console;
- un workflow modificato mentre un suo run aspetta non fa più proseguire
  quel run: alla decisione il run diventa `FAILED` e lo dice;
- un run `WAITING` non si riprende a mano (`409`); un run `FAILED` con una
  richiesta ancora aperta sì, e la ripresa diventa il run che la decisione
  fa proseguire;
- le decisioni stanno nella richiesta (chi, da dove, quando, commento) e,
  come ogni POST, nell'audit log: anche quelle rifiutate (403, 409) e quelle
  con un link firmato (`POST /api/approval-links/decide`, senza utente: la
  richiesta lo registra come «link firmato»).

## Capability dei plugin

Un plugin che dichiara `capabilities` nel manifest (es. `CAP_NET_BIND_SERVICE`
per ascoltare sulla 137) si installa senza: il log lo dice («chiede le
capability …, in attesa dell'approvazione di un amministratore»). Le concede
l'amministratore, dalla pagina Plugin o con
`PUT /api/plugins/:id/capabilities`; la concessione finisce nel log e
nell'audit, e vale finché il binario non cambia. Il container deve avere la
capability (`cap_add` in compose, commentato di default: vedi
[DOCKER.md](DOCKER.md#privilegi)). Dettagli in
[05-sandbox](plugin-dev/05-sandbox.md#capability-per-plugin).
