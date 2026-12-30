# zap-baseline

Categoria `webappscan`, binario `zap-baseline` (`plugins/zapbaseline`),
runtime subprocess. Richiede `java` e ZAP nel rootfs del plugin (`Requires:
java`) e il **proxy netguard** dell'esecuzione (`NetguardProxy: true`), che
è obbligatorio: senza, il nodo non parte.

Nell'immagine Docker il rootfs c'è già se l'immagine è costruita con `ZAP=1`
(il default): [OWASP ZAP](https://www.zaproxy.org) 2.17.0 (Apache-2.0) in
`/opt/zap` e una JRE Eclipse Temurin 21 in `/opt/zap/jre`, entrambi con
sha256 fissato nel Dockerfile, circa 400 MB. Con `ZAP=0` l'immagine non
contiene né ZAP né il plugin. Fuori da Docker il rootfs va preparato a mano
con la stessa forma:

```
/opt/zap/zap.jar   /opt/zap/plugin/*.zap   /opt/zap/jre/   /usr/bin/java
```

ZAP chiede più risorse degli altri strumenti: il plugin verifica all'avvio
che il limite di memoria sia almeno 1536 MiB e quello di CPU almeno 300 s, e
rifiuta di partire con i default dell'host (512 MiB, 60 s). L'immagine
Docker imposta `PLUGIN_MEMORY_MB=2048` e `PLUGIN_CPU_SECONDS=600`.

## Cosa fa

Esegue ZAP in **baseline**, cioè solo in modo passivo, con l'Automation
Framework e un piano generato dal plugin a partire da valori validati:

```
java -Xmx<heap>m ... -jar /opt/zap/zap.jar -cmd -silent -notel
     -dir <home> -installdir /opt/zap -configfile <file 0600>
     -host 127.0.0.1 -port <casuale> -autorun <piano>
```

Il piano ha questi job, nell'ordine:

| Job | Cosa fa |
|---|---|
| `passiveScan-config` | Scansione passiva solo nello scope, regole di `disable_rules` spente |
| `openapi` | Solo se c'è una specifica: importa le operazioni GET e HEAD (vedi sotto) |
| `spider` | Spider tradizionale dalla URL di partenza: `spider_minutes` (≤ 5), `spider_depth` (≤ 10), `spider_max_children`, robots.txt e sitemap.xml letti, **nessun modulo inviato** (`processForm` e `postForm` spenti), 2 thread |
| `passiveScan-wait` | Attende la fine della scansione passiva, al massimo `passive_wait_minutes` (≤ 5) |
| `report` | Rapporto `traditional-json` nella directory dell'esecuzione |

Lo scope è la sola **origine** della URL di partenza (schema, host e
porta): lo spider non segue link verso altri host e la scansione passiva
guarda solo ciò che sta nello scope. `exclude_paths` toglie dei prefissi di
path (`/logout`, per non chiudere la sessione dello spider).

Niente active scan, AJAX spider, OAST, fuzzer, brute force né script: gli
add-on che li forniscono sono tolti dall'immagine, insieme a HUD, Selenium e
i webdriver, Zest e `invoke`. callhome resta, perché ZAP 2.17 lo considera
obbligatorio e senza non parte. ZAP parte con `-silent` (nessun controllo
degli aggiornamenti, niente installazione di add-on) e `-notel` (niente
telemetria). Le regole passive segnalano ciò che vedono nelle
risposte: header di sicurezza mancanti, cookie senza flag, informazioni
esposte, librerie JavaScript vulnerabili, contenuti misti.

Prima di avviare ZAP il plugin controlla l'host con netguard e apre una
connessione TCP alla porta del bersaglio: un sito che non risponde non è un
sito senza avvisi, e in quel caso ZAP non parte e l'uscita `findings` non
c'è.

### La specifica OpenAPI, solo GET e HEAD

Con `spec_url`, o con la porta `spec` collegata all'uscita omonima di
[api-surface](api-surface.md), il plugin importa una specifica OpenAPI 3 o
Swagger 2 (JSON o YAML, ≤ 10 MiB). Non la passa a ZAP com'è: il job
`openapi` richiederebbe ogni operazione con valori generati, POST, PUT e
DELETE compresi, e su un'API vera creerebbe, modificherebbe e cancellerebbe
dati. Il plugin la scarica da sé attraverso netguard, tiene le sole
operazioni **GET e HEAD** (al massimo 5000), toglie i `$ref` dei path item
(che ZAP risolverebbe scaricando altri documenti) e dà a ZAP un file locale.
Operazioni tenute e scartate sono in `result.spec`. Una specifica chiesta e
non utilizzabile (irraggiungibile, non OpenAPI, senza operazioni GET) fa
fallire il nodo: una scansione senza quegli endpoint farebbe risolvere i
loro finding.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `target` | stringa | — | URL http/https di partenza; un nome senza schema diventa `https://nome/`. Credenziali, query e frammento sono tolti. Vuoto = dal nodo a monte |
| `target_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto; senza, si usa il campo `url` |
| `spec_url` | stringa | — | URL della specifica OpenAPI o Swagger, senza credenziali. Vuoto = dalla porta `spec` |
| `spider_minutes` | intero | 2 | Durata massima dello spider, da 1 a 5 |
| `spider_depth` | intero | 5 | Profondità, da 1 a 10 |
| `spider_max_children` | intero | 0 | Figli visitati per nodo, da 0 (senza limite) a 1000 |
| `passive_wait_minutes` | intero | 3 | Attesa massima della scansione passiva, da 1 a 5 |
| `exclude_paths` | lista | — | Prefissi di path da non visitare, che iniziano con `/`; al massimo 50 |
| `disable_rules` | lista di interi | — | Id delle regole passive da spegnere (es. `10096`); al massimo 100 |
| `min_risk` | stringa | `low` | `info`, `low`, `medium`, `high` |
| `min_confidence` | stringa | `low` | `low`, `medium`, `high`, `confirmed`; i falsi positivi marcati da ZAP sono sempre scartati |
| `group_by` | stringa | `path` | `path`: un finding per regola e modello di path; `alert`: uno per regola, con i path in evidence |
| `include_evidence` | booleano | `false` | Mette in evidence il testo che ha fatto scattare la regola (≤ 200 caratteri per istanza) |
| `heap_mb` | intero | 1024 | Heap di Java, da 512 a 1536, mai oltre metà del limite di memoria del plugin |
| `timeout_ms` | intero | 480000 | Da 60000 a 540000; deve contenere spider, attesa passiva e un minuto di avvio |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `target` | any | La URL di partenza, come stringa o come oggetto (`target_path`, o il campo `url`); un nome senza schema, come l'uscita di [subdomain-enum](subdomain-enum.md), vale `https://nome/` |
| ingresso `spec` | any | La specifica: l'uscita `spec` di api-surface (campo `url`) o una URL |
| uscita `result` | any | `target`, `asset`, `reachable`, `netguard_proxy`, `zap_version`, `spec` (`url`, `operations`, `dropped_operations`), `alerts`, `by_risk`, `filtered_alerts`, `other_sites`, `duration_ms`, `plan_warnings`, `warning` |
| uscita `alerts` | any | Una riga per regola e modello di path: `risk`, `confidence`, `alert`, `plugin_id`, `path`, `instances` |
| uscita `findings` | findings | Finding `dast-alert`; assente se il bersaglio non risponde o ZAP non completa il piano |

La vista è la tabella degli avvisi.

## Finding

Kind `dast-alert`. Asset l'origine del sito (`https://www.example.com`,
`http://10.0.0.5:8080`), senza la porta di default.

| Key | Gravità | Quando |
|---|---|---|
| `<id ZAP>/<modello di path>` | il rischio di ZAP: info, low, medium, high | Con `group_by: path` (default), una regola passiva che scatta su almeno una pagina del modello |
| `<id ZAP>/*` | come sopra | Con `group_by: alert`, la regola su qualunque pagina del sito. Sempre, anche con `group_by: path`, per gli avvisi sistemici |

Un avviso è **sistemico** quando ZAP lo considera un problema dell'intero
sito: la stessa CSP debole, lo stesso header di cache o lo stesso script
senza SRI su ogni pagina. Per questi avvisi il plugin fa un solo finding per
sito, titolato "… su N pagine", con `systemic: true`, il numero di pagine in
`count` e i modelli di path in `paths`. Un finding per pagina ripeterebbe lo
stesso problema centinaia di volte.

ZAP di suo conserva solo 5 istanze di un avviso sistemico: il rapporto
direbbe 5 pagine anche quando lo spider ne ha visitate centinaia. Il plugin
alza il limite a 1000 (`alert.systemicLimit`). Le istanze sistemiche non
contano nel tetto di 5000 istanze.

L'id è l'`alertRef` della regola (`10038`, `10020-1` per le varianti), o il
`pluginid` se manca. Il **modello di path** toglie query e frammento e
sostituisce i segmenti variabili: numeri `{n}`, UUID `{uuid}`, date
`{date}`, esadecimali lunghi `{hex}`, token `{token}`, al massimo 8
segmenti. Così `/item/1` e `/item/2` sono lo stesso finding, e la Key resta
stabile fra un run e l'altro anche se lo spider visita pagine diverse dello
stesso tipo. La radice è `/`: `10038/` è la CSP mancante sulla home.

`evidence`: `alert`, `plugin_id`, `alert_ref`, `risk`, `confidence`,
`count`, `instances` (al massimo 10: `method`, `url` senza query, `param`,
`evidence` solo con `include_evidence`), `path_template` o `paths`, `cwe`,
`wasc`, `solution` e `references` dal rapporto.

L'uscita `findings` c'è solo se il controllo è stato fatto davvero: il
bersaglio risponde, ZAP esce con 0 o con 2 (avvisi del piano, come uno
spider che non trova link) e produce il rapporto, gli avvisi non superano
5000 istanze e i finding 2000. Altrimenti `result.warning` dice perché, e i
finding del run precedente restano aperti.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Baseline di un sito, con un ticket per gli avvisi medi

```json
{"target":"https://www.example.com","min_risk":"medium","exclude_paths":["/logout"]}
```

`zap-baseline → finding-filter → jira-ticket → ticket-sync`: spider di due
minuti e scansione passiva sul sito pubblico; [finding-filter](finding-filter.md)
toglie le eccezioni accettate, [jira-ticket](jira-ticket.md) apre un ticket
per regola e path, [ticket-sync](ticket-sync.md) lo chiude quando l'avviso
sparisce.

### API trovate da api-surface

```json
{"target":"https://api.example.com","spider_minutes":1,"passive_wait_minutes":2,"group_by":"alert"}
```

`api-surface → zap-baseline → compliance-map → markdown-report`: l'uscita
`spec` di api-surface arriva alla porta `spec`, e zap-baseline ne importa le
sole operazioni GET e HEAD, così la scansione passiva vede anche gli
endpoint che lo spider non raggiunge. [compliance-map](compliance-map.md)
porta gli avvisi sui controlli OWASP.

### Tutti i sottodomini, un sito per giro

```json
{"min_confidence":"medium","disable_rules":[10096],"timeout_ms":420000}
```

`subdomain-enum → zap-baseline → collect → notify`: senza `target` il
bersaglio arriva da subdomain-enum, un sottodominio per giro, come
`https://nome/`. Solo gli avvisi con confidenza almeno media, la regola
10096 (timestamp) spenta; [collect](collect.md) raccoglie i finding di tutti
i siti e [notify](notify.md) li consegna.

## Limiti

- Solo passivo: niente active scan né AJAX spider, quindi niente XSS, SQL
  injection o vulnerabilità che richiedono di inviare input. Per quelle
  servono strumenti e autorizzazioni diversi.
- Nessuna autenticazione: lo spider vede le pagine pubbliche. Le aree dietro
  login non sono coperte.
- Lo spider tradizionale non esegue JavaScript: le single-page application
  si coprono meglio con la specifica OpenAPI dell'API che usano.
- Le durate sono strette (spider ≤ 5 minuti, attesa passiva ≤ 5, nodo ≤ 9)
  per restare sotto il timeout del nodo: su un sito grande lo spider si
  ferma prima di averlo visitato tutto, e i finding delle pagine non
  visitate in quel run risultano risolti. `exclude_paths` e
  `spider_max_children` aiutano a concentrarlo.
- Versione e add-on di ZAP sono quelli dell'immagine: niente aggiornamenti
  delle regole fra una build e l'altra.
- ZAP richiede 1,5-2 GiB di memoria: con molti nodi in parallelo conviene
  limitarne la concorrenza.

## Sicurezza

- **Proxy netguard obbligatorio**: ZAP apre le connessioni da sé, e il
  controllo preventivo del plugin non vedrebbe redirect, link verso altri
  host o un DNS che cambia risposta. Tutto il traffico di ZAP passa dal
  proxy netguard dell'esecuzione (`network.connection.httpProxy.*`), che
  controlla ogni connessione sull'indirizzo risolto in quel momento:
  metadata cloud e, con `NETGUARD_BLOCK_PRIVATE`, le reti private sono
  rifiutati. Senza la URL del proxy il plugin non parte. Anche la specifica
  si scarica attraverso netguard.
- **Segreti**: la credenziale del proxy e la chiave API casuale di ZAP
  stanno in un file di configurazione 0600 nella directory temporanea
  dell'esecuzione, **mai in argv**; l'output di ZAP è oscurato di entrambe
  prima di finire in un errore. ZAP ascolta solo su `127.0.0.1`, su una porta
  casuale.
- **Nessuna scrittura sul sito**: lo spider non invia moduli e la specifica
  importata contiene solo GET e HEAD. Credenziali, query e frammento della
  URL di partenza sono tolti (una query può contenere un token), e le URL in
  evidence sono senza query.
- **Evidence**: per default il testo rilevato non c'è, perché per le regole
  sulle informazioni esposte è il dato esposto (un'email, una chiave);
  `include_evidence` lo aggiunge, troncato.
- **Piano**: generato con yaml.v3 da valori validati, senza testo della
  config concatenato nel YAML; regex dello scope con `QuoteMeta`.
- **Tetti**: stdout di ZAP 4 MiB, stderr 64 KiB (se ne tiene la coda),
  rapporto 64 MiB, specifica 10 MiB, 5000 istanze, 2000 finding.
- **Sandbox**: ZAP gira nel rootfs del plugin con i limiti di memoria e CPU
  verificati all'avvio, heap fissato, garbage collector seriale e pochi
  thread; HOME e la directory temporanea di Java sono nella directory
  dell'esecuzione, cancellata alla fine.
- Una scansione DAST, anche passiva, genera traffico verso il sito: va
  lanciata solo su siti che si è autorizzati a verificare.

## Plugin collegati

- [api-surface](api-surface.md): la specifica da importare, sulla porta
  `spec`.
- [web-crawl](web-crawl.md), [http-headers](http-headers.md),
  [web-misconfig](web-misconfig.md): controlli web senza strumenti esterni.
- [nuclei-scan](nuclei-scan.md): vulnerabilità note per template.
- [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md),
  [compliance-map](compliance-map.md), [remediation-advisor](remediation-advisor.md):
  il seguito dei finding `dast-alert`.
