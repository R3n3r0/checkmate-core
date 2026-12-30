# detect

Categoria `webappscan`, binario `detect` (`plugins/detect`), doppio runtime:
`.so` in-process (fidato, firmato) o subprocess sandboxato. Non fa rete: analizza
risposte HTTP già scaricate da un altro nodo, quindi può girare in-process.

## Cosa fa

Applica un ruleset di detection **dichiarativo** (regole come dati, non codice)
alle risposte HTTP che riceve sulla porta `responses`, ed emette un finding per
ogni regola che combacia. È il sostituto Go-nativo del matching di nuclei per la
coda corta: il ruleset è incorporato nel binario, nessun template esterno,
nessuna richiesta a runtime. Il motore è la libreria
[`plugins/detectengine`](../../plugins/detectengine); le risposte arrivano dalla
porta `responses` di un fetcher web ([web-crawl](web-crawl.md),
[http-exposure](http-exposure.md), [web-fingerprint](web-fingerprint.md),
[web-misconfig](web-misconfig.md), [http-headers](http-headers.md)).

Una regola combacia su una risposta quando lo status è fra quelli ammessi (se
indicati), un eventuale pre-filtro a parole passa, e **tutte** le sue condizioni
valgono (su corpo o header, per regex o sottostringhe, con AND/OR e negazione).
Una regex può catturare una versione, che finisce nell'evidence del finding.

### Ruleset incorporato (`2026.12.5`)

| ID | Gravità | Segnale |
|---|---|---|
| `exposed-git-head` | high | `.git/HEAD` raggiungibile (`ref: refs/...`) |
| `exposed-dotenv` | critical | assegnamenti d'ambiente con chiavi sensibili |
| `exposed-private-key` | critical | chiave privata PEM nel corpo |
| `exposed-wp-config` | critical | `wp-config.php` servito (define `DB_PASSWORD`) |
| `exposed-aws-credentials` | critical | chiave segreta AWS (`aws_secret_access_key`) |
| `exposed-sql-dump` | high | dump SQL (`CREATE TABLE` più istruzioni di dump) |
| `exposed-htpasswd` | high | hash di password stile Apache htpasswd |
| `actuator-heapdump` | high | heap dump Java (HPROF) da Spring Boot actuator |
| `spring-actuator-env` | high | `/actuator/env` (`propertySources`) esposto |
| `exposed-npmrc` | high | `.npmrc` con token (`_authToken=`) |
| `php-info` | medium | pagina `phpinfo()` (cattura la versione) |
| `laravel-debug-page` | medium | pagina di debug Whoops (stato 500) |
| `django-debug-page` | medium | pagina d'errore Django con `DEBUG = True` (stato 500) |
| `symfony-profiler-exposed` | medium | header `X-Debug-Token-Link` (profiler attivo) |
| `directory-listing` | low | indice automatico di directory |
| `php-error-exposed` | low | errore PHP con percorsi di file |
| `exposed-ds-store` | low | file `.DS_Store` di macOS esposto |
| `cors-wildcard-credentials` | low | CORS `*` con `Allow-Credentials: true` |
| `server-version-header` | info | versione nell'header `Server` |
| `x-powered-by-header` | info | versione nell'header `X-Powered-By` |
| `aspnet-version-header` | info | versione nell'header `X-AspNet-Version` |
| `wordpress-generator` | info | versione di WordPress nel meta generator |

## Configurazione

| Campo | Tipo | Significato |
|---|---|---|
| `min_severity` | stringa | Scarta i finding sotto questa gravità. Vuoto = tutti |
| `rules` | lista | Regole extra (stesso schema del ruleset incorporato): lo estendono |
| `replace_builtin` | booleano | Usa solo `rules`, ignorando le regole incorporate |

Le regole di `rules` arrivano come **dati**, non da file: dalla config, oppure
dalla porta d'ingresso `rules` alimentata da un nodo a monte (per esempio un
nodo `http` che scarica un ruleset da un repository interno). Così il ruleset è
aggiornabile senza ricompilare e il plugin resta senza effetti (nessun accesso
al filesystem). `replace_builtin` vale per entrambe le sorgenti. Un nodo a monte
che legge un file e un `detect` che leggesse un percorso su disco non esistono:
nel sandbox i plugin non vedono i file dell'host, quindi il contenuto va
passato come dato.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `responses` | `httpresponse` | Risposte da analizzare (status, header, corpo) |
| ingresso `rules` | `any` | Regole aggiuntive da un nodo a monte (una lista o il testo JSON); estendono il ruleset. Facoltativo |
| uscita `findings` | `findings` | Finding del ruleset, uno per regola che combacia |

La UI è una tabella con le colonne `asset`, `severity`, `title`.

## Finding

Asset: la URL della risposta. Key: l'ID della regola (stabile, così lo stesso
esito si riconosce fra un run e l'altro). Kind, titolo, dettaglio, gravità e
riferimenti vengono dalla regola. L'evidence porta la versione catturata (se
c'è) e `ruleset`, la versione del ruleset incorporato.

## Esempi

### Esposizioni note su ogni pagina di un sito

```json
{}
```

[web-crawl](web-crawl.md) visita il sito e, con `emit_responses`, manda a
`detect` le risposte già scaricate; `detect` vi applica il ruleset senza rifare
richieste. `collect` raccoglie i finding e
[finding-correlate](finding-correlate.md) li raggruppa per host.

```
web-crawl ──responses──▶ detect ──findings──▶ collect ──▶ finding-correlate
```

### Esposizioni gravi dai controlli di http-exposure

```json
{"min_severity": "high"}
```

[http-exposure](http-exposure.md) sonda i percorsi sensibili e con
`emit_responses` passa a `detect` le risposte già scaricate; `min_severity`
`high` tiene solo le esposizioni gravi (repository, segreti, chiavi, dump).
`collect` le raccoglie e [markdown-report](markdown-report.md) le mette in un
report.

```
http-exposure ──responses──▶ detect ──findings──▶ collect ──▶ markdown-report
```

## Plugin collegati

- [web-crawl](web-crawl.md), [http-exposure](http-exposure.md),
  [web-fingerprint](web-fingerprint.md), [web-misconfig](web-misconfig.md) e
  [http-headers](http-headers.md) alimentano la porta `responses` (con
  `emit_responses`).
- [collect](collect.md) e [finding-correlate](finding-correlate.md) raccolgono e
  raggruppano i finding.
