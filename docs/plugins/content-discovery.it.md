# content-discovery

Categoria `webappscan`, binario `content-discovery` (`plugins/contentdiscovery`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base, con
i certificati CA se si scansionano siti https.

## Cosa fa

Ricerca a dizionario, alla dirbuster: prova sotto una URL di base ogni voce di
un dizionario e segnala i percorsi che rispondono in modo diverso da uno
inesistente. Trova ciò che nessuna pagina collega e che quindi spider e
[web-crawl](web-crawl.md) non vedono: pannelli di amministrazione, backup,
file di configurazione, repository, log, API e directory di upload.

Il dizionario è compilato nel plugin (`plugins/contentdiscovery/parole.txt`,
circa 330 voci scritte per checkmate) e ogni voce ha una categoria:

| Categoria | Esempi |
|---|---|
| `vcs` | `.git/`, `.svn/entries`, `.idea/`, `.DS_Store` |
| `backup` | `backup.zip`, `dump.sql`, `wp-config.php.bak`, `.env.old` |
| `config` | `.env`, `web.config`, `appsettings.json`, `docker-compose.yml` |
| `debug` | `server-status`, `phpinfo.php`, `actuator/`, `debug.log` |
| `admin` | `admin/`, `wp-admin/`, `phpmyadmin/`, `adminer.php`, `grafana/` |
| `auth` | `login`, `sso/`, `oauth/`, `register` |
| `api` | `api/`, `graphql`, `swagger.json`, `openapi.yaml`, `wp-json/` |
| `upload` | `uploads/`, `files/`, `export/`, `private/` |
| `docs` | `README.md`, `CHANGELOG.md`, `install/` |
| `generic` | `dev/`, `staging/`, `old-site/`, `cgi-bin/`, le voci di `words` |
| `public` | `robots.txt`, `sitemap.xml`, `favicon.ico`, `index.html`: in `found` e `urls`, mai un finding |

Una voce con la barra finale è una directory. Una voce senza estensione si
prova anche con ogni estensione di `extensions` (`report`, `report.php`,
`report.bak`).

**Soft-404.** Molti siti rispondono 200 a qualunque percorso, con una pagina
"non trovato" o con la home, oppure rimandano tutto al login. Prima di ogni
directory il plugin chiede dei percorsi casuali che certamente non esistono:
uno senza estensione, uno con la barra finale e uno per ogni estensione
presente fra le voci. Una risposta conta solo se è diversa da quella del
percorso casuale dello stesso tipo. Due risposte sono uguali se hanno lo
stesso status, la stessa `Location` e un corpo della stessa misura (entro il
2% o 20 byte) o con le stesse parole e righe. Prima del confronto il nome
richiesto si toglie dal corpo, perché molte pagine 404 lo ripetono.

**Directory.** Un redirect allo stesso percorso con la barra finale
(`/admin` → `/admin/`) vuol dire directory: si valuta la risposta di
`/admin/`. Con `recursion_depth` la ricerca si ripete dentro le directory
trovate, fino a 25 directory.

**Ritmo e blocchi.** Le richieste vanno al ritmo di `rate_limit` al secondo in
totale, con al massimo `concurrency` in parallelo. Sono risposte di blocco i
429, le challenge di Cloudflare (header `cf-mitigated` o la sua pagina), le
pagine di blocco di Incapsula, Sucuri o Akamai e i 503 con `Retry-After`.

- Un blocco su un singolo percorso è una regola del WAF (Cloudflare blocca
  per esempio `wp-config.php.bak`): il percorso si annota in
  `result.waf_blocked_paths` e la scansione prosegue. Se il WAF blocca anche
  la calibrazione di un'estensione (`.bak` su un nome casuale), le voci con
  quell'estensione si confrontano con la calibrazione senza estensione e
  l'estensione finisce in `result.waf_blocked_extensions`.
- 5 blocchi di fila vogliono dire che il WAF ha bloccato lo scanner: la
  scansione si ferma e i finding non si emettono.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | Base della ricerca. Senza schema si assume `https://`. Solo http e https. Vuoto = dal nodo a monte |
| `url_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `wordlist` | stringa | `builtin` | `builtin` il dizionario del plugin; `none` solo le voci di `words` |
| `categories` | lista | tutte | Solo queste categorie del dizionario |
| `words` | lista | — | Voci in più, relative alla directory (`old-admin/`, `export.csv`). Categoria `generic`. Massimo 5000 |
| `extensions` | lista | — | Estensioni da provare sulle voci senza estensione (`php`, `bak`, `zip`). Massimo 10 |
| `recursion_depth` | intero | 0 | Livelli di directory trovate da esplorare, 0-3. 0 = solo la base |
| `rate_limit` | intero | 10 | Richieste al secondo in totale, 1-100 |
| `concurrency` | intero | 4 | Richieste in parallelo, 1-16 |
| `max_requests` | intero | 3000 | Richieste massime, calibrazione compresa, fino a 20000 |
| `exclude` | lista | — | Prefissi di path da non provare (`/logout`). Massimo 50 |
| `timeout_ms` | intero | 300000 | Durata massima, fino a 540000 (9 minuti, sotto i 10 del nodo) |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi |

Il dizionario completo, senza estensioni, sono circa 330 richieste più una
quarantina di calibrazione: con il default di 10 al secondo meno di un
minuto. Ogni estensione aggiunge una richiesta per ogni voce senza
estensione; ogni directory esplorata con la ricorsione ripete tutto.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | Base della ricerca (stringa o oggetto, vedi `url_path`) |
| ingresso `known` | `any` | URL già note: stringhe, oggetti con `url` (le uscite `pages` o `endpoints` di [web-crawl](web-crawl.md)) o liste di questi. Un percorso noto resta nella tabella ma non diventa un finding |
| uscita `result` | `discoveryresult` | `url`, `requests`, `baseline_requests`, `directories`, `found`, `findings`, `known`, `words`, `duration_ms`, e se serve `blocked_responses`, `waf_blocked`, `waf_blocked_paths` (al massimo 50), `waf_blocked_extensions`, `blocked`, `truncated`, `errors`, `warnings`, `warning`, `error` |
| uscita `found` | `any` | Un oggetto per percorso trovato: `url`, `path`, `status`, `length`, `category`, `outcome`, `known`, `content_type`, `location` |
| uscita `urls` | `any` | Le URL trovate e non note, una lista di stringhe: per [http-exposure](http-exposure.md), [http-headers](http-headers.md) o [nuclei-scan](nuclei-scan.md) |
| uscita `findings` | `findings` | Finding `content-discovery`, uno per percorso trovato e non noto |

`outcome` è `ok` (2xx), `listing` (2xx con l'elenco dei file della
directory), `protected` (401 o 403), `redirect` (verso un'altra pagina) o
`server-error` (5xx).

Con due ingressi la URL si legge solo dalla porta `url`: un nodo collegato
solo a `known` non viene preso per la base.

La UI è una tabella con `path`, `status`, `length`, `category`, `outcome`,
`known`.

## Finding

Kind `content-discovery`. Asset: la base, `schema://host[:porta]` più il suo
path, senza barra finale né query. Key: il percorso trovato, relativo alla
base, con la barra finale per le directory (`/admin/`, `/.env`,
`/admin/backup.zip`).

| Esito | Categoria | Severità |
|---|---|---|
| `listing` | qualunque | `medium` |
| `ok` | `vcs`, `backup`, `config`, `debug` | `medium` |
| `ok` | `admin`, `auth`, `api`, `upload` | `low` |
| `ok` | `docs`, `generic` | `info` |
| qualunque | `public` | nessun finding |
| `server-error` | `vcs`, `backup`, `config`, `debug` | `low` |
| `protected`, `redirect`, altri `server-error` | qualunque | `info` |

Il plugin guarda la risposta, non il contenuto: un `.env` che risponde 200
con un corpo diverso dai soft-404 è `medium`, non `high`.
[http-exposure](http-exposure.md) riconosce il contenuto dei file sensibili
più comuni e ne dà la gravità vera.

`evidence`: `status`, `length`, `category`, `outcome`, `method`, `depth` (il
livello di ricorsione), `content_type`, `location` per i redirect (senza
query né credenziali), `title` per le pagine HTML.

L'uscita `findings` c'è solo se ogni voce ha avuto una risposta valutabile:
niente blocco dello scanner (i percorsi bloccati da una regola del WAF non
contano), nessun tetto di `max_requests`, nessun errore di rete dopo il
ritentativo, nessun timeout. Altrimenti `result.warning` dice perché, e i
finding del run precedente restano aperti invece di risultare risolti.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Percorsi nascosti di un sito, senza disturbarlo

```json
{"url": "https://www.example.com", "rate_limit": 5, "concurrency": 2}
```

Il dizionario del plugin a 5 richieste al secondo. [web-crawl](web-crawl.md),
con `iterate` spento, passa le pagine che il sito collega sulla porta
`known`: restano finding solo i percorsi che nessuna pagina collega.
[risk-score](risk-score.md) li ordina e [markdown-report](markdown-report.md)
ne fa un rapporto.

```
web-crawl ──pages──▶ content-discovery(known) ──findings──▶ risk-score ──▶ markdown-report
```

### Applicazione PHP, con estensioni e un livello di ricorsione

```json
{"url": "https://app.example.com", "extensions": ["php", "bak", "old"],
 "recursion_depth": 1, "max_requests": 8000, "timeout_ms": 480000}
```

Le voci senza estensione si provano anche come `.php`, `.bak` e `.old`, e
nelle directory trovate (`admin/`, `backup/`...) si ripete la ricerca.
`urls` va a [http-exposure](http-exposure.md), che ne verifica il contenuto.

```
content-discovery ──urls──▶ http-exposure ──findings──▶ notify
```

### Solo backup, configurazioni e repository

```json
{"url": "https://shop.example.com", "categories": ["vcs", "backup", "config"],
 "words": ["export/ordini.csv", "db-old/"]}
```

Le categorie più gravi del dizionario, più due voci proprie
dell'applicazione. Pochi minuti anche su un sito lento;
[jira-ticket](jira-ticket.md) apre un ticket per ogni file trovato.

```
content-discovery ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

## Limiti

- **Siti dietro un WAF.** Cloudflare, Akamai e simili bloccano i percorsi
  che sembrano un attacco e a volte lo scanner intero. Un percorso bloccato
  non si valuta: se lì c'è davvero un file, il plugin non lo vede. Se il WAF
  blocca lo scanner il plugin si ferma; abbassa `rate_limit` o metti l'IP
  dello scanner fra le eccezioni del WAF.
- **Solo GET, nessun redirect seguito.** Un percorso protetto da un redirect
  al login risulta `redirect`, non quello che c'è dietro.
- **Confronto sintattico.** Una pagina dinamica che cambia molto a ogni
  richiesta (pubblicità, contatori) può sembrare diversa dal soft-404 e dare
  falsi positivi; una pagina vera della stessa misura del soft-404 non si
  vede. I falsi positivi tipici sono `info` o `low`.
- **Il dizionario è piccolo.** 330 voci curate, non le centinaia di migliaia
  delle liste di SecLists: trovano gli errori comuni, non un percorso con un
  nome scelto a caso. Per un'applicazione nota aggiungi le sue voci con
  `words`.
- Di ogni risposta si leggono al massimo 64 KiB.
- Le voci tengono le maiuscole: su un server case-insensitive (IIS)
  `README.md` e `readme.md` sono la stessa cosa, ma si provano entrambe.

## Sicurezza

- Solo richieste GET, senza corpo né cookie, con `User-Agent`
  `checkmate-content-discovery/0.1`. I redirect non si seguono.
- Tutte le richieste passano da `netguard`: metadata cloud e link-local
  sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`.
- Le voci sono validate: relative, senza `..`, senza schema, con i soli
  caratteri di un path. Non si esce dalla base né dall'host.
- `rate_limit`, `concurrency`, `max_requests` e `timeout_ms` hanno un tetto:
  un workflow non può trasformare il plugin in un generatore di traffico.
- Nelle evidenze non finiscono corpi delle risposte: solo status, misure,
  tipo, titolo HTML (al massimo 120 caratteri) e la `Location` senza query.
- È una ricerca attiva e rumorosa: genera centinaia di 404 nei log del sito.
  Usala solo su siti che hai il diritto di verificare.

## Plugin collegati

- [web-crawl](web-crawl.md): ciò che il sito collega, da passare su `known`.
- [http-exposure](http-exposure.md): verifica il contenuto delle risorse
  sensibili più comuni.
- [web-misconfig](web-misconfig.md): CORS, metodi, TRACE e directory listing
  della pagina di partenza.
- [nuclei-scan](nuclei-scan.md), [http-headers](http-headers.md): da
  applicare alle URL trovate.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [jira-ticket](jira-ticket.md), [markdown-report](markdown-report.md),
  [notify](notify.md): per trattare i finding a valle.
