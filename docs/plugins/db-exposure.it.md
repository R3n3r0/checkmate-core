# db-exposure

Categoria `scan`, binario `db-exposure` (`plugins/dbexposure`), runtime
subprocess. Non richiede comandi di sistema né librerie client: i protocolli
sono implementati nel plugin, quanto basta per le sonde. Basta un rootfs base.

Serve a sapere se un database, una cache o un pannello di controllo
dell'infrastruttura accetta richieste da chiunque lo raggiunga, senza
password: è uno degli errori di configurazione più gravi e più comuni.

## Cosa verifica

Per ogni servizio apre una connessione verso l'host e manda solo comandi di
**lettura** innocui, senza credenziali. Non legge dati applicativi (al massimo
nomi di database, namespace e conteggi) e non tenta mai scritture.

| Servizio | Porta | Sonda | Esposto se |
|---|---|---|---|
| `redis` | 6379 | RESP: `PING`, poi `INFO server` | `PING` risponde `+PONG` |
| `memcached` | 11211 | protocollo testuale: `stats` | arrivano le righe `STAT` |
| `elasticsearch` | 9200 | HTTP `GET /` | 200 con `cluster_name`, `version.number` e la tagline di Elasticsearch o `distribution: opensearch` |
| `mongodb` | 27017 | `OP_MSG`: `hello` (o `isMaster`), `buildInfo`, `listDatabases` con `nameOnly` | `listDatabases` riesce |
| `couchdb` | 5984 | HTTP `GET /`, poi `GET /_all_dbs` | `/_all_dbs` riesce |
| `etcd` | 2379 | HTTP `GET /version`, poi `POST /v3/kv/range` con `count_only` (o `GET /v2/keys/`) | la range (o la lista v2) riesce |
| `docker` | 2375 | HTTP `GET /version` | 200 con `Version` e `ApiVersion` |
| `kubelet` | 10250 | HTTPS `GET /pods` | 200 con una `PodList` |

Note sulle sonde:

- **MongoDB.** `hello` e `buildInfo` sono ammessi anche senza autenticazione
  quando l'autenticazione è attiva: dicono che il servizio c'è e la versione.
  Ciò che distingue un MongoDB aperto è `listDatabases`: con
  `nameOnly: true` restituisce solo i nomi, e con l'autenticazione attiva
  fallisce con `Unauthorized` (codice 13). Sui server che non conoscono
  `hello` (prima della 4.4.2) si ripete con `isMaster`. Server più vecchi della
  3.6, che non parlano `OP_MSG`, risultano `not-detected`.
- **etcd.** La range ha `key` = `range_end` = `\0`, cioè tutte le chiavi, e
  `count_only: true`: etcd risponde solo con il numero. È una `POST`
  perché il gateway gRPC dell'API v3 accetta solo quella, ma è una lettura.
  Se il gateway v3 non c'è si prova `GET /v2/keys/` (solo la radice).
- **kubelet.** La sonda usa https **senza verificare il certificato**
  (`InsecureSkipVerify`): il kubelet presenta quasi sempre un certificato
  autofirmato, e qui interessa se risponde senza credenziali, non la sua
  identità. È l'unica sonda che lo fa; tutte le altre sono in chiaro.
- **Elasticsearch/OpenSearch** si prova solo in http. Un cluster con TLS
  (default da Elasticsearch 8) risulta `not-detected`: con TLS attivo, di
  solito è attiva anche l'autenticazione.

Le sonde girano in parallelo, al massimo 4 alla volta, ciascuna entro
`timeout_ms`. L'intera esecuzione non supera 2 minuti. Le connessioni passano
da `netguard`: gli endpoint di metadata cloud e il link-local sono bloccati.

Tetti sulle risposte: righe di al massimo 1024 byte e 500 righe (Redis,
Memcached), `INFO` di al massimo 64 KiB, messaggi MongoDB di al massimo 1 MiB
con documenti BSON annidati al massimo 16 livelli, corpi HTTP di al massimo
1 MiB, header HTTP di al massimo 64 KiB. I redirect HTTP non si seguono.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = preso dalla porta `host` |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `services` | lista di stringhe | tutti | Sottoinsieme di `redis`, `memcached`, `elasticsearch`, `mongodb`, `couchdb`, `etcd`, `docker`, `kubelet` |
| `ports` | oggetto | — | Porta diversa dal default per un servizio, es. `{"redis": 6380}`. Una porta per servizio |
| `timeout_ms` | intero | 5000 | Per sonda (connessione e dialogo), massimo 60000 |

Campi sconosciuti, servizi sconosciuti, porte fuori da 1–65535 e host non
validi vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da verificare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `dbexposure` | `host`, `reachable`, `services` (per ognuno `service`, `port`, `status`, `version`, `detail`), `findings`, `error` |
| uscita `findings` | `findings` | Finding `db-exposure` |

`status` vale:

| Stato | Significato | Finding |
|---|---|---|
| `exposed` | Risponde senza autenticazione | sì, gravità del servizio |
| `auth` | Il servizio c'è e chiede di autenticarsi (anche Redis in protected mode) | sì, `info` |
| `detected` | Il servizio c'è, ma l'accesso ai dati non si è potuto verificare (es. `listDatabases` rifiutato per un motivo diverso dall'autenticazione) | sì, `info` |
| `closed` | Connessione rifiutata | no |
| `filtered` | Nessuna risposta alla connessione entro il timeout | no |
| `not-detected` | La porta è aperta ma non parla quel protocollo | no |
| `error` | Altro errore, compreso il blocco di netguard | no |

**Quando l'uscita `findings` non c'è.** Se nessuna sonda ha avuto una
risposta certa dall'host (connessione stabilita o rifiutata) — host spento,
tutto filtrato, DNS in errore, blocco di netguard — `reachable` è `false`,
`result` riporta `error` e `findings` non viene emessa: i finding del run
precedente restano aperti. Se invece l'host risponde anche su una sola porta,
le porte filtrate valgono come "non esposte".

La UI è una tabella con le colonne `service`, `port`, `status`, `severity`,
`version`, `detail`.

## Finding

Kind sempre `db-exposure`. Asset: l'host. Key: `<servizio>/<porta>`
(`redis/6379`, `mongodb/27018`). `port` e `protocol` = `tcp`. La versione
sta nel titolo e in `evidence.version`, non nella Key: un aggiornamento rende
il finding "cambiato", non nuovo.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `db-exposure` | `redis/<porta>` | `critical` | `PING` senza password. Con `CONFIG SET` un Redis aperto porta spesso all'esecuzione di codice. Evidence: `mode`, `os` |
| `db-exposure` | `mongodb/<porta>` | `critical` | `listDatabases` senza credenziali. Evidence: `databases` (fino a 20 nomi), `databases_total`, `replica_set`, `max_wire_version` |
| `db-exposure` | `couchdb/<porta>` | `critical` | `/_all_dbs` senza credenziali: da CouchDB 3 è riservato agli amministratori, quindi il server è in "admin party". Evidence: `databases`, `databases_total` |
| `db-exposure` | `etcd/<porta>` | `critical` | Chiavi leggibili senza credenziali: in Kubernetes, tutti i Secret. Evidence: `keys_total` (v3) o `root_entries` (v2), `api`, `cluster_version` |
| `db-exposure` | `docker/<porta>` | `critical` | API di Docker aperta: equivale a root sull'host. Evidence: `api_version`, `os`, `arch` |
| `db-exposure` | `kubelet/<porta>` | `critical` | `/pods` anonimo: il kubelet permette anche di eseguire comandi nei container. Evidence: `pods_total`, `namespaces` (fino a 20) |
| `db-exposure` | `memcached/<porta>` | `high` | `stats` senza autenticazione. Evidence: `items` |
| `db-exposure` | `elasticsearch/<porta>` | `high` | `GET /` senza credenziali. Evidence: `cluster_name`, `distribution` |
| `db-exposure` | qualunque | `info` | Stato `auth` o `detected`: il servizio è raggiungibile e chiede credenziali, o l'accesso non è stato verificato |

Quando un servizio aperto viene protetto il finding resta lo stesso e passa a
`info` (cambiato); quando la porta viene chiusa o filtrata, si risolve.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Tutti i servizi di un server applicativo

```json
{"host": "192.0.2.20"}
```

Le otto sonde sulle porte di default di un solo host. La tabella ha una riga
per servizio con lo stato (`exposed`, `auth`, `closed`, `filtered`…); i
servizi aperti diventano finding `critical` o `high`, quelli che chiedono
credenziali `info`. [finding-filter](finding-filter.md) lascia passare solo
ciò che merita un avviso, `notify` lo consegna.

```
db-exposure ──findings──▶ finding-filter ──kept──▶ notify
```

### Nodo Kubernetes: kubelet, etcd e Docker

```json
{"host": "198.51.100.15", "services": ["kubelet", "etcd", "docker"], "timeout_ms": 8000}
```

Su un nodo del cluster contano il kubelet (10250, in https), etcd (2379, con
tutti i Secret) e l'API di Docker (2375): un accesso anonimo a uno dei tre
equivale a prendere il controllo del nodo. Il timeout più lungo dà margine
all'handshake TLS del kubelet. [risk-score](risk-score.md) mette i finding
in cima, [remediation-advisor](remediation-advisor.md) propone i passi di
correzione.

```
db-exposure ──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Redis e MongoDB su porte non standard

```json
{"host": "db.example.com", "services": ["redis", "mongodb"], "ports": {"redis": 6380, "mongodb": 27018}}
```

`ports` sostituisce la porta di default, una per servizio; con `services`
le altre sonde non partono. La Key dei finding porta il numero di porta
(`redis/6380`), quindi resta distinta da un eventuale Redis sulla 6379
controllato da un altro nodo.

```
db-exposure ──findings──▶ markdown-report
```

### Cache e motori di ricerca esposti sui sottodomini

```json
{"services": ["redis", "memcached", "elasticsearch"], "timeout_ms": 3000}
```

[subdomain-enum](subdomain-enum.md) manda i sottodomini uno alla volta
(porta `subdomain`, stringa): `host` vuoto, quindi `db-exposure` prende
l'host dal nodo a monte. Il timeout breve tiene rapido il giro sui nomi che
non rispondono; `collect` raccoglie i finding e
[markdown-report](markdown-report.md) ne fa un report unico.

```
subdomain-enum ──subdomain──▶ db-exposure ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- Una porta per servizio: un Redis su 6379 e uno su 6380 richiedono due nodi.
- Solo le porte e i protocolli in chiaro della tabella, tranne il kubelet.
  Redis con TLS, MongoDB con TLS obbligatorio, Elasticsearch con TLS e
  l'API di Docker su 2376 (TLS) risultano `not-detected`.
- Memcached solo in TCP e protocollo testuale: l'esposizione UDP (usata per
  l'amplificazione) non viene verificata. Con SASL attivo il protocollo
  testuale risponde con un errore di autenticazione, riportato come `auth`.
- MongoDB prima della 3.6 (senza `OP_MSG`) non viene riconosciuto.
- La sonda di Redis considera esposto il server se `PING` riesce: con gli ACL
  l'utente di default può avere pochi comandi; `INFO` negato non cambia
  l'esito.
- "Host raggiungibile" è un'euristica: se anche una sola porta rifiuta la
  connessione, una porta che va in timeout per un problema temporaneo vale
  come chiusa, e il suo finding si risolve.

## Sicurezza

- Solo comandi di lettura, senza credenziali: nessuna scrittura, nessun
  `CONFIG`, `FLUSH`, `exec` o `POST` che modifichi qualcosa (la `POST` di
  etcd è una range in sola lettura con `count_only`).
- Dai servizi si riportano solo versioni, nomi (al massimo 20, troncati a 100
  caratteri) e conteggi, mai dati applicativi.
- Le risposte sono trattate come ostili: tetti su righe, byte, profondità
  BSON e header; i redirect HTTP non si seguono.
- Le connessioni passano da `netguard`: metadata cloud e link-local sono
  sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1` (da
  elencare in `PLUGIN_ENV_ALLOW`). Nessun'altra variabile d'ambiente.

## Plugin collegati

- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md): per scoprire prima
  quali porte sono aperte.
- [shodan-host](shodan-host.md): per vedere se gli stessi servizi risultano
  esposti su Internet.
- [http-exposure](http-exposure.md): pannelli e file esposti sui servizi web.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): per ordinare, filtrare e
  correggere i finding.
