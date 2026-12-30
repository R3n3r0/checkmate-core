# nuclei-scan

Categoria `webappscan`, binario `nuclei-scan` (`plugins/nucleiscan`), runtime
subprocess. Richiede `nuclei` (v3) nel rootfs del plugin (`Requires: nuclei`)
e i template in `/usr/share/nuclei-templates` dentro lo stesso rootfs: nulla
viene installato sull'host e il plugin non scarica nulla. Senza nuclei il
plugin non viene caricato; senza template l'esecuzione fallisce con un
messaggio che rimanda a questa scheda.

### Preparare il rootfs

I template si scaricano una volta, **fuori** dal plugin, sulla macchina che
prepara il rootfs; poi lo script li copia dentro insieme al binario:

```sh
# 1. nuclei in una directory di sistema: l'host cerca i comandi di Requires
#    in bin, sbin, usr/bin, usr/sbin, usr/local/bin, usr/local/sbin del rootfs
#    (un nuclei in ~/go/bin non verrebbe trovato).
sudo install -m 0755 nuclei /usr/local/bin/nuclei

# 2. I template nella directory fissa letta dal plugin.
sudo nuclei -update-templates -update-template-dir /usr/share/nuclei-templates

# 3. Il rootfs: copia nuclei, le sue librerie e /usr/share/nuclei-templates.
sudo make rootfs NAME=nuclei-scan CMDS=nuclei
```

Per aggiornare i template si ripetono i passi 2 e 3 (o si copia la directory
aggiornata in `plugins/deps/nuclei-scan/usr/share/nuclei-templates`). Il
plugin passa sempre `-disable-update-check`: durante una scansione nuclei non
contatta GitHub né ProjectDiscovery. I file devono essere leggibili da
`PLUGIN_UID`.

## Cosa fa

Esegue nuclei con i template della directory fissa contro **un** bersaglio
(una URL http/https o un host, eventualmente con la porta) e traduce ogni
riscontro in finding: un `web-vuln` per template e matcher, e un `cve` per
ogni CVE che il template dichiara nella sua classificazione, nella stessa
forma di [cve-lookup](cve-lookup.md) e [shodan-host](shodan-host.md). Le CVE
così arrivano a [kev-check](kev-check.md) ed [epss-score](epss-score.md)
senza adattamenti.

Prima di lanciare nuclei il plugin:

1. risolve l'host e controlla ogni indirizzo con `netguard` (metadata cloud e
   link-local bloccati sempre, reti private e loopback con
   `NETGUARD_BLOCK_PRIVATE`);
2. apre una connessione TCP, attraverso `netguard`, alla porta della URL (443
   o 80 dallo schema) o, per un host senza porta, a 443 e poi 80. Se nessuna
   risponde nuclei non parte e l'uscita `findings` non viene emessa.

La riga di comando è costruita solo da opzioni tipizzate e valori validati,
senza testo libero:

```
nuclei -target=<bersaglio> -templates=<dir>[/<percorso>,...] -jsonl -silent -no-color
       -no-interactsh -disable-update-check -omit-raw
       -exclude-type=code,headless,javascript,file
       -exclude-tags=fuzz,fuzzing,dast,code,headless,dos,intrusive,default-login,brute-force,bruteforce,oast[,<exclude_tags>]
       -rate-limit=N -concurrency=N -timeout=N -retries=N
       [-tags=...] [-severity=...] [-template-id=...] [-exclude-id=...]
       [-disable-redirects] [-restrict-local-network-access]
```

- nuclei non ha argomenti posizionali: il bersaglio va in `-target`, nella
  forma `-target=<valore>`, con l'uguale, così che non possa essere letto come
  un'opzione.
- Le esclusioni fisse non si possono togliere: chiedere uno di quei tag in
  `tags` è un errore di configurazione.
- `-restrict-local-network-access` si aggiunge da solo quando è attivo
  `NETGUARD_BLOCK_PRIVATE`.
- nuclei gira con un ambiente minimo (`PATH`, locale, `HOME` e `TMPDIR` in una
  directory temporanea creata per l'esecuzione e poi rimossa): non legge una
  configurazione lasciata da altri e non eredita variabili che non gli servono.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `target` | stringa | — | URL `http`/`https` o `host[:porta]` (hostname, IPv4, IPv6). Niente CIDR, liste o virgole. Al massimo 2048 caratteri. Vuoto = dal nodo a monte |
| `target_path` | stringa | — | Campo da cui leggere il bersaglio se in ingresso arriva un oggetto |
| `severities` | lista | tutte | `-severity`: `info`, `low`, `medium`, `high`, `critical`, `unknown` |
| `tags` | lista | tutti | `-tags`: solo i template con almeno uno di questi tag. Minuscole, cifre, `-`, `_`, al massimo 50 caratteri e 50 voci |
| `exclude_tags` | lista | — | Tag esclusi in aggiunta a quelli esclusi sempre. Stesso alfabeto di `tags` |
| `template_ids` | lista | — | `-template-id`: solo questi template (es. `CVE-2021-41773`). Lettere, cifre, `.`, `-`, `_`, al massimo 200 voci |
| `exclude_template_ids` | lista | — | `-exclude-id`: template da togliere |
| `templates` | lista | tutta la directory | Percorsi relativi alla directory dei template (`http/cves/2024`, `http/exposures/configs/git-config.yaml`). Niente `/` iniziale, `.` o `..`; al massimo 50 voci |
| `rate_limit` | intero | 50 | Richieste al secondo, 1-500 |
| `concurrency` | intero | 10 | Template in parallelo, 1-50 |
| `request_timeout_s` | intero | 10 | Timeout di una richiesta, 1-60 secondi |
| `retries` | intero | 1 | Ritentativi di una richiesta, 0-3 |
| `follow_redirects` | booleano | `false` | Lascia ai template che lo chiedono di seguire i redirect. Spento passa `-disable-redirects`. Ignorato (sempre `-disable-redirects`) con gli ambiti autorizzati del team in `applica`: il result lo dice in `follow_redirects_note` |
| `cve_findings` | booleano | `true` | Emette i finding `cve` oltre ai `web-vuln` |
| `include_extracted` | booleano | `false` | Mette in evidence i valori estratti dai template (al massimo 10, 200 caratteri ciascuno) |
| `timeout_ms` | intero | 300000 | Durata massima dell'esecuzione, 10000-540000 (sotto i 10 minuti del nodo) |
| `netguard_proxy` | booleano | `false` | Manda le richieste HTTP di nuclei, redirect compresi, nel proxy netguard che l'host avvia per l'esecuzione (`-proxy`). Non vale per i template `network`, `ssl` e `dns`. Con `NETGUARD_BLOCK_PRIVATE` il proxy non si usa (vedi Sicurezza) |

Un campo sconosciuto rende la config non valida: un errore di battitura in
`severities` non deve diventare una scansione con tutti i template. Un valore
fuori scala è un errore, non viene corretto in silenzio.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `target` | `any` | Bersaglio (stringa o oggetto, vedi `target_path`) |
| uscita `result` | `any` | `target` (l'asset), `host`, `reachable`, `matches` (numero), `by_severity`, `cves`, `duration_ms`, `templates_dir`, `skipped_lines`, `warning`, `netguard_proxy` (se nuclei ha usato il proxy), `netguard_proxy_note` |
| uscita `matches` | `any` | Una riga per template e matcher, i più gravi prima: `severity`, `template_id`, `name`, `matcher`, `matched_at` (la prima), `cve`, `asset`, `key` |
| uscita `cves` | `any` | Gli identificativi CVE dei template con riscontro, ordinati (anche con `cve_findings: false`) |
| uscita `findings` | `findings` | Finding `web-vuln` e `cve`. Assente se il controllo non è stato fatto per intero |

L'uscita `findings` **non** viene emessa, e i finding del run precedente
restano aperti, quando:

- il bersaglio non risponde alla sonda TCP (`result.reachable: false`);
- nuclei esce con errore dopo aver prodotto qualche riga (`result.warning`;
  le righe restano in `matches`);
- le righe sono più di 10000 o i finding più di 2000 (`result.warning`).

Diventano invece un errore del nodo: config non valida, bersaglio bloccato da
`netguard` o non risolvibile, `netguard_proxy` senza il proxy dell'host
(`PLUGIN_NETGUARD_PROXY=0`), template assenti, nuclei che non parte,
il timeout, un output oltre 32 MiB o una riga oltre 1 MiB.

La UI è una tabella con `severity`, `template_id`, `name`, `matcher`,
`matched_at`, `cve`.

## Finding

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `web-vuln` | `<id del template>` o `<id del template>/<matcher>` (es. `CVE-2021-41773/lfi`, `git-config`) | quella del template; `unknown` vale `info` | Il template ha avuto riscontro |
| `cve` | l'ID della CVE (`CVE-2021-41773`) | quella del template | Una CVE dichiarata da un template con riscontro |

**web-vuln.** Asset: per una URL `schema://host[:porta]` più il path, senza
barra finale, query, frammento né credenziali (`https://app.example.com`,
`https://app.example.com/base`); per un bersaglio senza schema l'host in
minuscolo o l'IP. Il matcher è `matcher-name` del risultato, o
`extractor-name` se il template non ha un matcher con nome. Più risultati con
la stessa Key (lo stesso template su http e https, o su più percorsi) sono un
finding solo, con la gravità più alta.

- `title`: il nome del template, con il matcher fra parentesi;
- `detail`: la descrizione del template e il suo rimedio;
- `port`, `protocol`: la porta del primo risultato, `tcp`;
- `evidence`: `template_id`, `template_name`, `matcher_name`, `type` (il
  protocollo del template), `matched_at` (al massimo 10 URL, senza
  credenziali, query né frammento), `tags`, `cve`, `cwe`, `cvss`,
  `cvss_vector`, `template_severity` se era `unknown`, `extracted` solo con
  `include_extracted`;
- `references`: NVD per ogni CVE, poi i riferimenti http/https del template
  (al massimo 10).

**cve.** La stessa forma di cve-lookup e shodan-host: asset = l'**host** del
bersaglio (senza schema né porta), key = l'ID in maiuscolo. Sullo stesso host
le tre fonti danno lo stesso finding, e a parità di impronta l'host tiene la
versione più grave. `enrich.CVEDi` lo riconosce, quindi kev-check ed
epss-score lo arricchiscono e riemettono.

- `title`: `<host>: <CVE> confermata da nuclei (CVSS 7.5)`;
- `evidence`: `cvss`, `cvss_vector`, `cwe` come cve-lookup, e `nuclei` con
  `templates`, `matched_at`, `verified: true`;
- `references`: NVD.

Con `cve_findings: true` (il default) una CVE confermata conta due volte in
[risk-score](risk-score.md): una come `web-vuln`, una come `cve`. Se il
punteggio deve contarla una volta sola, spegnere `cve_findings` o togliere un
kind con [finding-filter](finding-filter.md) prima di risk-score; kev-check ed
epss-score però vedono solo il kind `cve`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### CVE note di un sito, arricchite con KEV ed EPSS

```json
{"target": "https://app.example.com", "tags": ["cve"],
 "severities": ["medium", "high", "critical"], "timeout_ms": 300000}
```

Solo i template con tag `cve`, dal medio in su. I finding `cve` vanno a
[kev-check](kev-check.md), che porta a critical le CVE sfruttate attivamente,
e a [epss-score](epss-score.md); `notify` consegna il risultato.

```
nuclei-scan ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ notify
```

### Esposizioni e configurazioni errate, con un ticket

```json
{"target": "https://intranet.example.com", "tags": ["exposure", "misconfig"],
 "severities": ["low", "medium", "high", "critical"], "rate_limit": 20, "concurrency": 5}
```

File e pannelli esposti e configurazioni errate, a ritmo contenuto per un
sito di produzione. [finding-filter](finding-filter.md) toglie le eccezioni
accettate e [jira-ticket](jira-ticket.md) apre un ticket per il resto.

```
nuclei-scan ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Solo alcune directory di template su un servizio interno

```json
{"target": "http://192.0.2.30:8080", "templates": ["http/cves/2024", "http/exposures/configs"],
 "severities": ["high", "critical"]}
```

I template delle CVE del 2024 e delle configurazioni esposte, su un servizio
raggiunto per IP e porta: molte meno richieste di tutta la directory. I
finding vanno a [risk-score](risk-score.md) e a
[remediation-advisor](remediation-advisor.md) per il piano di rimedio.

```
nuclei-scan ──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Redirect seguiti, ma dentro netguard

```json
{"target": "https://portal.example.com", "tags": ["exposure", "misconfig"],
 "follow_redirects": true, "netguard_proxy": true}
```

Con `follow_redirects` nuclei segue i redirect dei template anche verso altri
host. Con `netguard_proxy` ogni richiesta HTTP passa dal proxy netguard
dell'host, che controlla l'indirizzo risolto a ogni connessione: un redirect
verso `169.254.169.254` viene rifiutato con un 403 e il template non ha
riscontro. Le esposizioni trovate vanno a [finding-filter](finding-filter.md)
e a [notify](notify.md). Con il controllo dei bersagli del team in `applica`
i redirect non si seguono comunque: nuclei parte perché il bersaglio è negli
ambiti, e un redirect lo porterebbe dove la policy non ha guardato.

```
nuclei-scan ──findings──▶ finding-filter ──findings──▶ notify
```

### Tutti i sottodomini, solo le gravità alte

```json
{"severities": ["high", "critical"], "rate_limit": 30, "timeout_ms": 240000}
```

Senza `target` il bersaglio arriva da [subdomain-enum](subdomain-enum.md), un
sottodominio per giro: è un nome senza schema, quindi nuclei prova http e
https. `collect` raccoglie i finding e
[markdown-report](markdown-report.md) ne fa un rapporto unico. Con molti
sottodomini il tempo totale cresce con il numero di giri: tenere basso
`timeout_ms`.

```
subdomain-enum ──subdomain──▶ nuclei-scan ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- **Un bersaglio per nodo.** Niente CIDR né liste: per più bersagli si itera
  con `split`, `csv` o `subdomain-enum`.
- **La sonda dice solo che il bersaglio risponde.** Se nuclei poi perde la
  connessione a metà, i template che non hanno avuto risposta non danno
  riscontro e i loro finding risultano risolti. nuclei non distingue nel suo
  output "nessun riscontro" da "nessuna risposta".
- **Template senza OAST.** Con `-no-interactsh` e il tag `oast` escluso, i
  template che rilevano una vulnerabilità solo da un'interazione fuori banda
  (molte RCE e SSRF cieche, Log4Shell) non girano.
- **Protocolli esclusi.** `javascript` è escluso perché comprende i moduli di
  brute force e di login; con lui spariscono anche alcuni controlli di rete
  (SMB, LDAP, RDP). `code`, `headless`, `file` e il fuzzing (DAST) non si
  possono attivare.
- I flag usati sono quelli di nuclei v3. Una versione che non ne conosce uno
  esce con errore e il nodo fallisce con la prima riga di stderr.
- `rate_limit` è per l'esecuzione: con un'iterazione ogni giro ha il suo.
- L'output è letto fino a 32 MiB e 10000 righe; i `matched_at` di un finding
  sono al massimo 10.
- Le proxy di ambiente (`HTTP_PROXY`, ...) non arrivano a nuclei; l'unico
  proxy è quello netguard, con `netguard_proxy`. Il proxy netguard non si
  concatena a un proxy aziendale.

## Sicurezza

- Nessun argomento libero arriva alla riga di comando: niente `-o` o altri
  flag che scrivono file, niente template da percorsi o URL arbitrari, niente
  `-code`, `-headless`, `-dast`, `-file`, niente variabili d'ambiente nei
  template. Tag, id e percorsi passano da un alfabeto senza virgole né spazi.
- Esclusi sempre: OAST (interactsh manderebbe a un server esterno le
  interazioni del bersaglio), esecuzione di codice sulla macchina dello
  scanner, browser, fuzzing, DoS, template intrusivi, credenziali di default e
  brute force. Il plugin non tenta login.
- Le credenziali nella URL del bersaglio vengono scartate prima di passarla a
  nuclei. Query e frammento non compaiono in asset, finding, `matches` né
  negli errori (la prima riga di stderr riporta il bersaglio ridotto
  all'asset). I valori estratti, che per i template di esposizione sono
  proprio i segreti esposti, restano fuori dai finding se non si attiva
  `include_extracted`.
- `netguard` controlla gli indirizzi del bersaglio e la sonda, ma nuclei apre
  le connessioni da sé: senza `netguard_proxy` un nome che cambia indirizzo
  fra il controllo e la scansione (DNS rebinding) o un redirect seguito da un
  template (solo con `follow_redirects`, che in `applica` è spento) non
  passano dal controllo. Con
  `netguard_proxy` le richieste HTTP passano dal proxy netguard dell'host
  ([05-sandbox.md](../plugin-dev/05-sandbox.md#proxy-netguard-per-gli-strumenti-esterni)),
  che le controlla una per una; i template `network`, `ssl` e `dns` restano
  fuori. La URL del proxy, con la sua credenziale di una sola esecuzione,
  arriva a nuclei in un file della HOME temporanea, non in argv, ed è tolta
  dai messaggi di errore.
- Con `NETGUARD_BLOCK_PRIVATE` nuclei riceve `-restrict-local-network-access`,
  che si applica anche alla connessione verso il proxy su loopback: in quel
  caso il proxy non si usa (`result.netguard_proxy_note`) e il blocco resta
  quello di nuclei.
- I template sono quelli preparati dall'operatore nel rootfs: chi può
  scriverci decide cosa nuclei invia ai bersagli.
- Verifica solo bersagli che hai il diritto di verificare: molti template
  inviano payload reali (path traversal, injection) per confermare la
  vulnerabilità.

## Plugin collegati

- [kev-check](kev-check.md), [epss-score](epss-score.md): arricchiscono i
  finding `cve`.
- [cve-lookup](cve-lookup.md), [shodan-host](shodan-host.md): le stesse CVE
  dedotte dalle versioni; sullo stesso host si fondono con quelle di nuclei.
- [http-headers](http-headers.md), [http-exposure](http-exposure.md),
  [tls-check](tls-check.md): controlli web senza dipendenze di sistema.
- [subdomain-enum](subdomain-enum.md): i bersagli da verificare.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md):
  priorità, rimedio, eccezioni e ticket.
