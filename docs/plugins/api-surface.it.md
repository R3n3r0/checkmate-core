# api-surface

Categoria `webappscan`, binario `api-surface` (`plugins/apisurface`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base.

Trova e legge la superficie API di un sito: le specifiche **OpenAPI 3** e
**Swagger 2** pubblicate, gli endpoint **GraphQL** con l'introspection e gli
IDE web, le pagine di documentazione interattiva (Swagger UI, ReDoc, RapiDoc,
Scalar). Dalla specifica ricava le operazioni con i loro requisiti di
sicurezza e segnala quelle che si possono chiamare senza credenziali, i server
dichiarati in http e quelli di staging o interni. Con `probe` (spento di
default) chiama in GET o HEAD le sole operazioni senza parametri per
confermare se rispondono senza credenziali.

Emette anche le **relazioni** sito → API → operazioni e server, entità →
finding, che la console disegna come grafo e che
[exposure-graph](../ROADMAP-PLUGINS.md) potrà consumare.

## Cosa fa

1. **Specifiche.** Prova i percorsi noti (`/openapi.json`, `/openapi.yaml`,
   `/swagger.json`, `/swagger.yaml`, `/v3/api-docs`, `/v2/api-docs`,
   `/api-docs`, `/swagger/v1/swagger.json`, `/api/openapi.json`,
   `/api/swagger.json`, `/api/v1/openapi.json`, `/.well-known/openapi.json`)
   alla radice e, se la URL ha un percorso, anche sotto quel percorso. Con
   `spec_url` legge solo quella (sullo stesso host del bersaglio); con
   `spec_paths` sostituisce i percorsi noti. Un `200` che non è una specifica
   (la SPA che risponde a tutto) è semplicemente "qui non c'è". Le specifiche
   con lo stesso contenuto si leggono una volta; al massimo 5 per esecuzione,
   8 MiB ciascuna.
2. **Lettura.** JSON o YAML (yaml.v3, che rifiuta l'aliasing eccessivo). Si
   leggono solo `info`, `servers` (o `host`/`basePath`/`schemes`),
   `securitySchemes` (o `securityDefinitions`: solo nome e tipo, mai gli
   esempi), `security` globale e per operazione, `paths` con i parametri.
   **I `$ref` non si risolvono mai**, né interni né esterni: un `$ref`
   esterno porterebbe il plugin su un host scelto da chi scrive la
   specifica. Un parametro che è un `$ref` conta come obbligatorio (nel
   dubbio, niente probe).
3. **Sicurezza delle operazioni.** Un'operazione è *anonima* se non ha
   requisiti (né propri né globali), se ha `security: []`, o se fra le
   alternative c'è il requisito vuoto `{}`.
4. **Server.** Le URL dei server si risolvono rispetto alla specifica (le
   variabili `{region}` diventano un segnaposto). Un server è *in scope* se
   è sullo stesso host del bersaglio: gli altri **si riportano ma non si
   contattano mai**.
5. **GraphQL.** Su `/graphql`, `/api/graphql`, `/graphql/v1`, `/v1/graphql`,
   `/query` (o `graphql_paths`) una POST con `{ __typename }`; se risponde
   GraphQL, una introspection **ridotta** (nomi dei tipi radice e dei loro
   campi, al massimo 500, non lo schema intero). Poi una GET che chiede HTML
   per riconoscere GraphiQL, GraphQL Playground, Altair, Apollo Sandbox e
   Voyager. Nessuna mutation viene mai inviata.
6. **Documentazione.** GET su `/swagger-ui/`, `/swagger-ui.html`,
   `/swagger-ui/index.html`, `/docs`, `/redoc`, `/api/docs` e firma della
   pagina.
7. **Probe** (`probe: true`). Per ogni specifica con un server sullo stesso
   host (o senza server), le operazioni GET e HEAD **senza parametri
   obbligatori, senza `{variabili}` nel percorso e senza corpo**, sul
   percorso base del server, senza credenziali, fino a `max_probes`. `401` o
   `403` = protetta; `2xx` che non è HTML = aperta (una SPA risponde 200 in
   HTML a qualunque percorso); il resto = altro.

Ingressi dai nodi a monte:

- sulla porta `url` una URL (stringa o oggetto con `url_path`), oppure
  l'uscita `findings` di [http-exposure](http-exposure.md): la base è l'asset
  del primo finding `http-exposure`, e le specifiche che ha già visto sotto
  quella base si provano per prime;
- sulla porta `endpoints` gli endpoint di [js-secrets](js-secrets.md) o di
  [web-crawl](web-crawl.md): quelli dello stesso host che sembrano una
  specifica (`openapi`, `swagger`, `api-docs`) o un GraphQL si aggiungono ai
  percorsi da provare (al massimo 15 per tipo).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | testo | — | Sito da analizzare. Senza schema si assume https. Vuoto = dalla porta `url` |
| `url_path` | testo | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `spec_url` | testo | — | Specifica nota, sullo stesso host del bersaglio: se c'è non si provano i percorsi noti |
| `spec_paths` | lista di testi | percorsi noti | Sostituiscono i percorsi noti delle specifiche (al massimo 30, assoluti, senza query) |
| `graphql` | booleano | true | Cerca gli endpoint GraphQL |
| `graphql_paths` | lista di testi | percorsi noti | Sostituiscono quelli noti di GraphQL (al massimo 30) |
| `introspection` | booleano | true | Prova l'introspection ridotta sugli endpoint trovati |
| `docs_ui` | booleano | true | Cerca Swagger UI, ReDoc e simili |
| `probe` | booleano | false | GET/HEAD sulle operazioni senza parametri |
| `max_probes` | intero | 20 | Chiamate del probe (1–100) |
| `max_operations` | intero | 2000 | Operazioni lette per specifica (1–10000) |
| `timeout_ms` | intero | 60000 | Intera esecuzione, massimo 120000; ogni richiesta al massimo 15 secondi |
| `insecure_tls` | booleano | false | Accetta certificati non validi |

Campi sconosciuti, percorsi non assoluti o con `..`, query o frammento,
tetti fuori scala, schemi diversi da http e https e uno `spec_url` su un altro
host sono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL (stringa o oggetto, vedi `url_path`) o l'uscita `findings` di http-exposure |
| ingresso `endpoints` | `any` | Facoltativo: endpoint trovati altrove (URL assolute o percorsi; stringhe o oggetti con `url` o `path`) |
| uscita `result` | `apisurfaceresult` | `url`, `requests`, `probes`, `specs` (url, formato, versione, titolo, `api_version`, operazioni, anonime, `security_schemes`, `servers` con `in_scope`, `truncated`), `graphql` (path, endpoint, introspection, ide, tipi, query, mutation, subscription), `docs_ui`, `relations`, `warnings`, `findings`, `error` o `incomplete` |
| uscita `operations` | `any` | Operazioni REST (`kind: rest`, spec, method, path, url, `operation_id`, `anonymous`, `security`, `deprecated`, `no_required_params`, `probe`) e campi GraphQL dei tipi radice (`kind: graphql`, method `QUERY`/`MUTATION`/`SUBSCRIPTION`) |
| uscita `spec` | `any` | La prima specifica trovata, come in `result.specs`. Emessa solo se ce n'è una |
| uscita `relations` | `relations` | Relazioni per il grafo ([03-findings.md](../plugin-dev/03-findings.md#relazioni)) |
| uscita `findings` | `findings` | Finding `api-exposure` |

Le relazioni:

| Da | Tipo | A |
|---|---|---|
| `asset` (l'origine del sito) | `exposes` | `api` (la URL della specifica, o origine + percorso GraphQL) |
| `api` | `exposes` | `operation` (`<METODO> <origine><base><path>`, o `QUERY <api>#<campo>`) |
| `api` | `routes-to` | `asset` (`schema://host` di un server diverso dal bersaglio) |
| `api`, `operation`, `asset` | `has-finding` | il finding |

Al massimo 5000 relazioni; la UI è un `graph`.

**Quando l'uscita `findings` non c'è.** Se nessuna richiesta ha avuto
risposta (`result.error`), o se anche una sola richiesta è rimasta senza
risposta o non è stata letta per intero, o se il tempo è scaduto
(`result.incomplete`): una lista parziale farebbe risolvere all'host i
finding che non si sono potuti verificare.

## Finding

Kind `api-exposure`. Asset: l'origine `schema://host[:porta]` del sito. Porta
e protocollo sono quelli del sito.

| Key | Severità | Significato |
|---|---|---|
| `spec<percorso>` | `low` | Specifica pubblica (es. `spec/openapi.json`). Evidence: `spec_url`, `format`, `version`, `title`, `operations`, `security_schemes` |
| `op-unauth/<METODO><template>` | `low` | Operazione di lettura dichiarata senza autenticazione (es. `op-unauth/GET/public`) |
| `op-unauth/<METODO><template>` | `medium` | Operazione di scrittura (POST, PUT, PATCH, DELETE) dichiarata senza autenticazione, o operazione confermata aperta dal probe (anche se la specifica dichiara un'autenticazione che il server non applica). Evidence: `method`, `path`, `operation_id`, `declared_anonymous`, `security`, `probe_status`, `probe_outcome` |
| `server-http/<host>` | `medium` | Server dichiarato in http (non loopback) |
| `server-staging/<host>` | `low` | Server di staging, test, QA, UAT o demo citato nella specifica pubblica (mai contattato) |
| `server-internal/<host>` | `low` | Server con IP privato o nome interno (`.local`, `.internal`, `.corp`, `.lan`, nome senza punti) |
| `graphql/introspection` | `medium` | Introspection aperta. Evidence: `path`, `types`, `queries`, `mutations`, `subscriptions` |
| `graphql/ide` | `low` | IDE GraphQL pubblico. Evidence: `path`, `product` |
| `docs-ui<percorso>` | `info` | Documentazione interattiva pubblica (es. `docs-ui/swagger-ui`) |

Un'operazione che il probe trova protetta (`401`/`403`) non produce finding,
anche se la specifica la dichiara anonima: la specifica sbaglia, l'API no. I
finding di operazioni sono al massimo 100 per esecuzione. Il bersaglio
stesso (un server relativo, o lo stesso host e schema) non produce finding di
server: l'http in chiaro del sito è di [http-headers](http-headers.md).

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Specifiche esposte trovate da http-exposure

```json
{"docs_ui": false}
```

[http-exposure](http-exposure.md) trova `/openapi.json` pubblico; i suoi
finding vanno sulla porta `url` di api-surface, che prende la base dall'asset
e legge per prima la specifica già vista. [finding-correlate](finding-correlate.md)
unisce `spec/…` e `op-unauth/…` dello stesso host, `notify` consegna.

```
http-exposure ──findings──▶ api-surface.url ──findings──▶ finding-correlate ──▶ notify
```

### Endpoint scoperti nel JavaScript

```json
{"url": "https://www.example.com", "probe": true, "max_probes": 10}
```

[web-crawl](web-crawl.md) trova gli script, [js-secrets](js-secrets.md) ne
estrae gli endpoint: sulla porta `endpoints` di api-surface quelli come
`/api/v2/openapi.json` o `/gql/graphql` si provano oltre ai percorsi noti. Il
probe conferma le operazioni senza parametri che rispondono senza
credenziali; [risk-score](risk-score.md) ordina gli host.

```
web-crawl ──scripts──▶ js-secrets ──endpoints──▶ api-surface.endpoints ──findings──▶ risk-score
```

### Backend GraphQL, con introspection

```json
{"url": "https://api.example.com", "spec_paths": ["/openapi.json"], "graphql_paths": ["/graphql", "/v2/graphql"], "docs_ui": false}
```

Per un backend GraphQL noto, poche richieste: una specifica REST, due
percorsi GraphQL. Introspection aperta e IDE esposto diventano finding, e
[compliance-map](compliance-map.md) li riporta ai controlli OWASP prima del
[report](markdown-report.md).

### Specifica nota di un'API interna

```json
{"url": "https://192.0.2.30:8443", "spec_url": "https://192.0.2.30:8443/v3/api-docs", "graphql": false, "insecure_tls": true}
```

Una specifica precisa (Spring con springdoc) su un'API interna con
certificato non pubblico. La tabella delle operazioni e il grafo mostrano cosa
espone l'API; [finding-filter](finding-filter.md) tiene le scritture
anonime (`op-unauth/POST*`, `op-unauth/DELETE*`…) e
[jira-ticket](jira-ticket.md) apre un ticket per ciascuna.

## Limiti

- Niente `$ref`: le operazioni ci sono tutte, ma un parametro obbligatorio
  definito in `components.parameters` conta come obbligatorio (niente probe),
  e i requisiti di sicurezza definiti altrove con un `$ref` non si vedono. Il
  plugin non usa librerie di parsing completo (kin-openapi) proprio per non
  avere un loader di riferimenti.
- OpenAPI 3.x e Swagger 2.0; Swagger 1.x, RAML, API Blueprint, WSDL e gRPC
  reflection no.
- Le specifiche servite solo dietro autenticazione, o su percorsi non noti e
  non arrivati da `endpoints`, non si trovano.
- L'endpoint GraphQL si riconosce dalla forma della risposta: un endpoint che
  rifiuta le query anonime con una risposta non GraphQL non viene
  riconosciuto, e non è un finding.
- Il probe vede solo lo status: un `200` con dati vuoti o fittizi conta
  come aperto. Verificare i dati restituiti prima di trattarlo come una
  fuga.

## Sicurezza

- Tutte le richieste passano da netguard; i redirect si seguono al massimo 3
  volte e solo sullo stesso host, e mai per una POST.
- Nessuna credenziale, nessun cookie, nessuna mutation GraphQL. Il probe è
  spento di default e, acceso, fa solo GET e HEAD senza parametri.
- I server della specifica fuori dallo stesso host non si contattano mai:
  una specifica pubblica può citare qualunque indirizzo, anche interno.
- Le risposte sono trattate come ostili: corpi con tetto (8 MiB le
  specifiche, 4 MiB l'introspection, 256 KiB le pagine), campi troncati,
  al massimo 50 schemi di sicurezza, 20 server, 500 campi GraphQL.
- Degli schemi di sicurezza si tengono solo nome e tipo: gli esempi di token
  che una specifica può contenere non finiscono in uscita. Gli errori non
  contengono URL con credenziali o query.

## Plugin collegati

- [http-exposure](http-exposure.md), [js-secrets](js-secrets.md),
  [web-crawl](web-crawl.md): da dove arrivano le specifiche e gli endpoint.
- [auth-surface](auth-surface.md): le pagine di login e i JWT dello stesso
  sito.
- [finding-correlate](finding-correlate.md), [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md): analisi e rimedi.
