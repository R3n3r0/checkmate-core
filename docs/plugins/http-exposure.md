# http-exposure

Categoria `webappscan`, binario `http-exposure` (`plugins/httpexposure`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base, con
i certificati CA se si verificano siti https.

## Cosa verifica

Cerca, sotto una URL di base, le risorse sensibili che finiscono pubblicate
per errore. La lista è fissa e compilata nel plugin; la config può solo
sceglierne un sottoinsieme.

| Percorso | Metodo | Firma richiesta |
|---|---|---|
| `/.git/HEAD` | GET | `ref: refs/...` oppure un hash di 40 caratteri |
| `/.git/config` | GET | `[core]` e `repositoryformatversion =` |
| `/.env` | GET | almeno metà delle righe significative sono `CHIAVE=valore`, e non è HTML |
| `/.DS_Store` | GET | intestazione binaria `\0\0\0\1Bud1` |
| `/server-status` | GET | pagina di mod_status (Apache) o di stub_status (nginx) |
| `/server-info` | GET | `Apache Server Information` |
| `/phpinfo.php` | GET | `phpinfo()` e `PHP Version` |
| `/actuator` | GET | JSON con `_links.self` |
| `/actuator/env` | GET | JSON con `propertySources` |
| `/actuator/heapdump` | HEAD | 200, tipo binario, lunghezza non nulla. Mai scaricato |
| `/.svn/entries` | GET | numero di formato (svn ≥ 1.7) o voce `dir` (formati precedenti) |
| `/backup.zip` | HEAD | 200, `application/zip` o binario, lunghezza non nulla |
| `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql` | HEAD | 200, tipo SQL, testo o binario, lunghezza non nulla |
| `/wp-config.php.bak` | GET | `define('DB_NAME'...)` e `DB_USER` o `DB_PASSWORD` |
| `/config.json` | GET | un oggetto JSON |
| `/swagger.json`, `/openapi.json`, `/api-docs` | GET | JSON con `swagger`/`openapi` e `paths`/`info`; per `/api-docs` anche la pagina di Swagger UI |
| `/debug/pprof/` | GET | indice di `net/http/pprof` |
| `/metrics` | GET | formato testuale di Prometheus (`# HELP` e `# TYPE`) |
| `/.well-known/security.txt` | GET | campo `Contact:` (RFC 9116) |
| `/robots.txt` | GET | almeno una riga `User-agent:` |

**Contro i soft-404.** Lo status 200 non basta mai: ogni controllo verifica la
firma del contenuto. Prima dei controlli il plugin chiede, con GET e con HEAD,
un percorso casuale che certamente non esiste
(`/checkmate-<16 cifre esadecimali>-inesistente`). Se la firma di un controllo
compare anche lì, il server risponde così a tutto: l'esito è `inconclusive` e
non c'è finding. Lo stesso vale per le HEAD dei file binari, contro i
catch-all che rispondono 200 con lo stesso tipo a ogni percorso.

**Solo lettura.** Solo GET e HEAD, senza parametri. I file che possono essere
enormi (heap dump, archivi, dump SQL) si verificano con HEAD: status, tipo e
lunghezza, senza scaricarli. Di ogni risposta si leggono al massimo 64 KiB;
gli header della risposta sono limitati a 64 KiB. I redirect **non** si
seguono: un 302 verso la pagina di login non è la risorsa.

**Niente segreti nelle evidenze.** Di un `.env` si riportano solo i nomi delle
chiavi (al massimo 50), mai i valori. Di `.git/config` solo se c'è un remote,
non la sua URL (che può contenere un token). Di `config.json` i nomi delle
chiavi di primo livello e i percorsi delle chiavi dai nomi sensibili, senza
valori. Di `wp-config.php.bak` i nomi delle costanti trovate.

`/.well-known/security.txt` e `/robots.txt` si cercano sempre alla radice
dell'origine, anche se la URL di base ha un path. Gli altri percorsi si
aggiungono al path della base: con `https://example.com/app` si controlla
`https://example.com/app/.git/HEAD`.

Le richieste passano da `netguard`: gli endpoint di metadata cloud e il
link-local sono bloccati.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | URL di base. Senza schema si assume `https://`. Solo http e https. Credenziali, query e frammento si scartano. Vuoto = dal nodo a monte |
| `url_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `checks` | lista di stringhe | tutti | Sottoinsieme dei percorsi della tabella (es. `["/.git/HEAD", "/.env"]`). La barra iniziale si può omettere. Un percorso sconosciuto è un errore |
| `concurrency` | intero | 4 | Richieste in parallelo, 1–10 |
| `timeout_ms` | intero | 60000 | Dell'intera esecuzione, massimo 120000. Ogni richiesta ha comunque al massimo 15 secondi |
| `delay_ms` | intero | 0 | Pausa di ogni worker dopo ogni richiesta, 0–10000 |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi |

Campi sconosciuti, valori fuori scala e URL oltre 4096 caratteri vengono
rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL di base (stringa o oggetto, vedi `url_path`) |
| uscita `result` | `exposureresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `http-exposure` |
| uscita `responses` | `httpresponse` | Risposte scaricate dai controlli, solo con `emit_responses`; stessa porta di `web-crawl`, da dare a `detect` |

`result` contiene `url` (la base ripulita), `baseline` (`path`, `status`,
`length`, `head_status` del percorso inesistente), `checks` (per ogni
percorso `path`, `status`, `outcome`), `exposed` (quante risorse esposte),
`findings` (il numero), ed `errors`/`error` se qualcosa non ha risposto.

`outcome` vale `exposed`, `not-found`, `inconclusive` (la firma compare anche
sul percorso inesistente), `info` (security.txt, robots.txt) o `error`.

**Quando l'uscita `findings` non c'è.** Se la baseline non ha risposta (sito
irraggiungibile, TLS, blocco di netguard) il nodo non fallisce: `result`
riporta `error` e `findings` non viene emessa. Lo stesso se anche un solo
controllo non ha avuto risposta, o ha avuto un 429 o un 503: la lista
sarebbe incompleta e l'host chiuderebbe il finding di quel percorso. In quel
caso conviene aumentare `delay_ms` o ridurre `concurrency`.

La UI è una tabella con le colonne `path`, `status`, `outcome`, `severity`,
`detail`.

## Finding

Kind sempre `http-exposure`. Asset: la URL di base ridotta a schema, host e
path, senza barra finale (`https://example.com`, `https://example.com/app`).
Key: il percorso controllato, con la barra iniziale.

| Key | Severità | Significato |
|---|---|---|
| `/.git/HEAD`, `/.git/config` | `high` | Repository git scaricabile |
| `/.env` | `high` | File di ambiente con segreti. Evidence: `keys`, `keys_total`, `values_redacted` |
| `/actuator/env` | `high` | Proprietà e variabili d'ambiente di Spring Boot. Evidence: `property_sources`, `active_profiles` |
| `/actuator/heapdump` | `high` | Heap dump della JVM scaricabile |
| `/.svn/entries` | `high` | Working copy Subversion |
| `/backup.zip`, `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql` | `high` | Backup o dump scaricabile. Evidence: `content_type`, `content_length` |
| `/wp-config.php.bak` | `high` | Copia in chiaro della configurazione di WordPress |
| `/server-status`, `/server-info` | `medium` | Stato o configurazione del web server |
| `/phpinfo.php` | `medium` | phpinfo(). Evidence: `php_version` |
| `/debug/pprof/` | `medium` | Profiler Go |
| `/config.json` | `medium` | JSON con chiavi dai nomi sensibili (`password`, `secret`, `token`, `api_key`, `auth`...) |
| `/config.json` | `low` | JSON senza chiavi sensibili |
| `/actuator` | `low` | Indice degli endpoint actuator |
| `/.DS_Store` | `low` | Elenco dei file della directory |
| `/swagger.json`, `/openapi.json`, `/api-docs` | `low` | Specifica dell'API pubblica |
| `/metrics` | `low` | Metriche Prometheus pubbliche |
| `/.well-known/security.txt` | `info` | Sempre emesso: "presente" o "assente", così la comparsa o la sparizione risultano un cambiamento |
| `/.well-known/security.txt` | `low` | Presente ma con `Expires` nel passato |
| `/robots.txt` | `info` | Presente. Evidence: `disallow` (fino a 50 percorsi esclusi), `disallow_total` |

Ogni evidence riporta anche `status` (per le risorse esposte) e `method`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Controllo completo di un sito, senza fretta

```json
{"url": "https://www.example.com", "concurrency": 2, "delay_ms": 200}
```

Tutti i controlli della tabella su un sito in produzione, due richieste alla
volta con 200 ms di pausa: circa trenta richieste in tutto, distribuite nel
tempo. Ritmo lento vuol dire anche meno 429 e 503, che farebbero saltare
l'uscita `findings` del run. [risk-score](risk-score.md) mette in ordine i
finding e [markdown-report](markdown-report.md) ne fa un report.

```
http-exposure ──findings──▶ risk-score ──findings──▶ markdown-report
```

### Solo le esposizioni gravi di un'applicazione in sottocartella

```json
{"url": "https://example.com/app",
 "checks": ["/.git/HEAD", "/.git/config", "/.env", "/backup.sql", "/dump.sql", "/wp-config.php.bak"]}
```

Con un path nella URL i percorsi si aggiungono a quello
(`https://example.com/app/.git/HEAD`); `security.txt` e `robots.txt`, che
stanno sempre alla radice, qui non sono richiesti. `checks` limita la
verifica a repository, segreti e dump, tutti di gravità `high`.
[finding-filter](finding-filter.md) toglie le eventuali eccezioni accettate e
[jira-ticket](jira-ticket.md) apre un ticket per ogni risorsa esposta.

```
http-exposure ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Applicazione Spring Boot interna con certificato autofirmato

```json
{"url": "https://192.0.2.30:8443",
 "checks": ["/actuator", "/actuator/env", "/actuator/heapdump", "/metrics"],
 "insecure_tls": true}
```

Per un servizio Java raggiunto per IP con un certificato non valido: solo gli
endpoint actuator e le metriche. L'heap dump si verifica con una HEAD, senza
scaricarlo. [remediation-advisor](remediation-advisor.md) indica come
chiudere ciò che risulta esposto e `notify` invia il piano.

```
http-exposure ──findings──▶ remediation-advisor ──report──▶ notify
```

### Esposizioni note piu' il ruleset dichiarativo di detect

```json
{"url": "https://www.example.com", "emit_responses": true}
```

Con `emit_responses` il plugin espone la porta `responses` con le risposte
già scaricate dai controlli. [detect](detect.md) vi applica il suo ruleset
dichiarativo (versioni di server e framework, pagine di debug) senza rifare
richieste: i riconoscitori a mano di `http-exposure` e le regole-dati di
`detect` si sommano sulle stesse risposte. `collect` raccoglie i finding e
[finding-correlate](finding-correlate.md) li raggruppa per host.

```
http-exposure ──responses──▶ detect ──findings──▶ collect ──▶ finding-correlate
```

### Esposizioni su tutti i sottodomini

```json
{"concurrency": 4, "timeout_ms": 90000}
```

Senza `url`, la URL arriva dal nodo a monte:
[subdomain-enum](subdomain-enum.md) manda un sottodominio per giro (un nome
nudo, quindi si assume `https://`) e `http-exposure` gira una volta per
ciascuno. `collect` raccoglie i finding di tutti i giri e
[markdown-report](markdown-report.md) li mette in un report unico.

```
subdomain-enum ──subdomain──▶ http-exposure ──findings──▶ collect ──▶ markdown-report
```

### Flow completo con una URL fissa

Non è un esempio del manifest: lo stesso controllo del primo esempio, con la
URL che arriva da un nodo `constant`.

```json
{
  "name": "esposizioni sito",
  "nodes": [
    {"key": "url", "name": "Sito", "plugin_id": "constant@subprocess",
     "config": {"value": "https://www.example.com"}},
    {"key": "exp", "name": "Esposizioni", "plugin_id": "http-exposure@subprocess",
     "config": {"concurrency": 2, "delay_ms": 200}}
  ],
  "edges": [
    {"from_key": "url", "from_port": "out", "to_key": "exp", "to_port": "url"}
  ]
}
```

I finding vengono salvati e confrontati con il run precedente: un `.env`
tolto dal sito risulta risolto al run dopo.

## Limiti

- La lista è fissa: niente percorsi personalizzati, niente varianti
  (`.env.local`, `backup.tar.gz`). Per un percorso nuovo serve una nuova
  versione del plugin.
- Le HEAD dei file binari si fidano di status, tipo e lunghezza dichiarati:
  un server che risponde 200 con quel tipo solo a quel percorso viene
  segnalato anche se il file è vuoto o finto. Un server che non risponde alle
  HEAD (405) non viene segnalato.
- Le firme leggono i primi 64 KiB: un `config.json` più grande non viene
  interpretato e non produce finding.
- Il controllo dei soft-404 usa un solo percorso casuale: un server che
  risponde in modo diverso per estensione o per directory può ancora dare
  falsi positivi, che le firme del contenuto riducono ma non annullano.
- I redirect non si seguono: una risorsa raggiungibile solo dopo un redirect
  (es. da http a https) non viene vista. Indicare direttamente la URL finale.
- Basta un controllo senza risposta perché l'uscita `findings` non venga
  emessa in quel run.

## Variabili d'ambiente

Nessuna. `NETGUARD_BLOCK_PRIVATE` vale come per gli altri plugin di rete, e
va elencata in `PLUGIN_ENV_ALLOW`.

## Sicurezza

- Solo `GET` e `HEAD` senza parametri: il plugin non scrive, non invia form
  e non prova credenziali. I file potenzialmente enormi non vengono mai
  scaricati.
- Credenziali, query e frammento della URL di base si scartano prima della
  prima richiesta: non vengono inviate al sito né compaiono in risultato,
  errori e asset.
- Nelle evidenze non finiscono segreti: di un `.env` o di un `config.json`
  solo i nomi delle chiavi, di `.git/config` solo se c'è un remote.
- Le richieste passano da `netguard`: metadata cloud e link-local sono sempre
  bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`. I redirect non si
  seguono.
- Le richieste sono una trentina per run: con `concurrency` e `delay_ms` si
  tiene basso il carico su siti fragili. Il `User-Agent` è fisso
  (`checkmate-http-exposure/0.1`), così le richieste si riconoscono nei log.

## Plugin collegati

- [http-headers](http-headers.md): gli header di sicurezza della stessa URL.
- [tls-check](tls-check.md): il certificato del sito.
- [subdomain-enum](subdomain-enum.md): per controllare tutti i sottodomini.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): per trattare i finding a valle.
