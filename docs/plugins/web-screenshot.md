# web-screenshot

Categoria `webappscan`, binario `web-screenshot` (`plugins/webscreenshot`),
runtime subprocess. Richiede **chrome-headless-shell** nel rootfs del plugin
(`Requires: /opt/chrome-headless-shell/chrome-headless-shell`) e il **proxy
netguard** dell'host (`NetguardProxy`). Il rootfs è **opzionale**: l'immagine
Docker lo prepara solo se costruita con

```
docker build -t checkmate --build-arg WEB_SCREENSHOT=1 .
```

e senza quell'argomento il binario del plugin non è nell'immagine (circa
300 MB in meno). Vedi [DOCKER.md](../DOCKER.md#chromium-per-web-screenshot).

## Cosa fa

Apre le pagine web con Chromium headless e ne cattura l'immagine: la console
mostra una **galleria**, con titolo, stato HTTP e URL finale di ogni pagina.
Serve a riconoscere a colpo d'occhio, fra le centinaia di siti che la
discovery trova, la pagina di default di un server, un pannello di
amministrazione, un sito dimenticato o compromesso.

È una **vista**, non uno scanner: non emette finding. I pannelli esposti e le
pagine di login li riconosce [auth-surface](auth-surface.md) (decisione della
[roadmap](../ROADMAP-PLUGINS.md#3-deduplica-e-decisioni-trasversali)); qui c'è
solo l'immagine.

È stato promosso dal tier «Da valutare» della
[roadmap](../ROADMAP-PLUGINS.md#44-tier-da-valutare-rischio-costo-o-fonte-incerta)
alle tre condizioni scritte lì.

1. **Proxy netguard.** Chromium apre le connessioni da sé: senza un proxy
   aggirerebbe netguard. Il manifest chiede il proxy all'host, e se l'host
   non lo dà (`PLUGIN_NETGUARD_PROXY=0`) il plugin **si rifiuta di partire**.
   Ogni connessione del browser (la pagina, i redirect, gli script, le
   immagini, gli iframe) passa dal proxy, che applica le regole di netguard
   all'indirizzo risolto in quel momento: i metadata cloud restano
   irraggiungibili, e con `NETGUARD_BLOCK_PRIVATE=1` anche loopback e reti
   private, perché l'eccezione implicita di Chromium per localhost è tolta.
2. **Rootfs opzionale.** chrome-headless-shell di
   [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/)
   (build di Chromium, licenza BSD con le licenze di terze parti nel file
   `LICENSE.headless_shell` del pacchetto), con la versione e lo sha256 fissati
   nel Dockerfile, sta solo nel rootfs di web-screenshot, con le sue librerie
   e i font.
3. **Profilo Docker.** Con i 512 MiB di `RLIMIT_DATA` dei default dell'host
   Chromium non parte; l'immagine Docker ne dà 2048 (`PLUGIN_MEMORY_MB`). Il
   plugin legge il limite e, sotto 1536 MiB, si ferma con un errore che dice
   cosa cambiare.

Per ogni esecuzione il plugin avvia un browser, con un profilo nuovo in una
cartella temporanea cancellata alla fine; per ogni URL apre un **browser
context** nuovo (niente cookie, cache o storage condivisi fra siti), imposta
la finestra, naviga, aspetta l'evento `load` più `wait_ms`, legge titolo e
URL finale e cattura l'immagine. Le URL si fotografano una alla volta.

Ogni richiesta della pagina passa dal plugin prima di partire (DevTools,
dominio `Fetch`):

- gli schemi diversi da `http` e `https` sono bloccati;
- oltre `max_requests` richieste per pagina le altre sono bloccate;
- all'autenticazione chiesta dal **proxy** il plugin risponde con la
  credenziale di breve durata dell'esecuzione;
- all'autenticazione chiesta da un **sito** (401 con Basic o Digest) risponde
  sempre di no: **nessuna credenziale viene provata**, e l'immagine è quella
  della pagina di errore.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `urls` | lista di stringhe | — | Fino a 50 URL `http` o `https` (senza schema vale `https://`). Vuota = prese dalla porta `url`. Credenziali, query e frammento si scartano |
| `url_path` | stringa | `url` | Campo da cui leggere la URL se in ingresso arrivano oggetti |
| `width`, `height` | intero | 1280, 800 | Finestra in pixel: 320–1920 e 240–1600 |
| `full_page` | booleano | false | Tutta l'altezza della pagina, fino a 6000 px |
| `format` | stringa | `jpeg` | `jpeg` o `png` |
| `quality` | intero | 60 | 10–95, solo JPEG |
| `wait_ms` | intero | 1000 | 0–10000. Attesa dopo l'evento `load`, per le pagine che disegnano dopo |
| `page_timeout_ms` | intero | 20000 | 1000–60000. Navigazione e caricamento di una pagina; oltre, l'immagine è della pagina com'era |
| `javascript` | booleano | true | Spento, il browser non esegue il codice dei siti (le pagine disegnate con JavaScript restano vuote) |
| `ignore_tls_errors` | booleano | false | Fotografa anche i siti con certificato scaduto, autofirmato o di un altro nome |
| `max_urls` | intero | 10 | 1–50. URL distinte oltre le quali il nodo **fallisce** con un errore |
| `max_requests` | intero | 300 | 1–2000. Richieste per pagina, oltre bloccate |
| `timeout_ms` | intero | 300000 | Massimo 540000, per l'intera esecuzione |

I valori oltre il massimo vengono rifiutati, non ridotti; i campi sconosciuti
pure. Nessuna opzione arriva alla riga di comando di Chromium tranne la
dimensione della finestra.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL da fotografare: una stringa, una lista, oggetti con il campo `url_path` (o `url`): le `urls` di [surface-scope](surface-scope.md) con `derive_urls`, una pagina di [web-crawl](web-crawl.md) |
| `result` | `any` | Una riga per URL: `url`, `final_url`, `status`, `title`, `sha256`, `bytes`, `requests`, `blocked`, `warnings`, `error` |
| `summary` | `any` | `urls`, `captured`, `failed`, `blocked_requests`, `bytes`, `javascript`, `netguard_proxy`, `warnings` |

Le immagini sono **solo nella vista** del nodo (UI `gallery`: il render ha
`rows` e `images`, con `content_type` `image/jpeg` o `image/png` e il
`base64`), non nei dati passati a valle: è una vista, e non tutti i nodi a
valle devono ricevere megabyte di immagini. La console mostra solo PNG e
JPEG di cui il plugin ha verificato la firma, come `data:` URI dentro un
`<img>`, senza link verso i siti.

Una pagina che non si apre (destinazione rifiutata dal proxy, certificato non
valido, timeout) è una riga con `error`; il nodo fallisce solo se è il
browser a non funzionare (non parte, si chiude, memoria insufficiente) o per
una config non valida.

## Finding

Nessuno: web-screenshot è una vista. Per i finding sulle stesse pagine,
[auth-surface](auth-surface.md) (login e pannelli esposti),
[web-fingerprint](web-fingerprint.md) (tecnologie e fine del supporto),
[http-headers](http-headers.md) e [web-misconfig](web-misconfig.md).

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Com'è fatto ogni sito nello scope

```json
{"max_urls": 50, "wait_ms": 1500}
```

[surface-scope](surface-scope.md) con `derive_urls` e `iterate` spento passa
l'elenco `urls` dei siti nello scope (al massimo 50): la console mostra una
galleria con un'immagine per sito, titolo e stato HTTP.

```
subdomain-enum ──▶ surface-scope ──urls──▶ web-screenshot
```

### Pannelli interni con certificato autofirmato, senza JavaScript

```json
{"urls": ["https://10.0.20.15:8443/", "https://nas.internal.example:5001/"], "ignore_tls_errors": true, "javascript": false, "full_page": true, "format": "png"}
```

Due console di amministrazione interne con un certificato autofirmato:
`ignore_tls_errors` le fotografa lo stesso, e con JavaScript spento il browser
non esegue il codice dei pannelli. La pagina intera, in PNG.
[auth-surface](auth-surface.md) sugli stessi indirizzi dice se il pannello è
esposto senza protezioni.

```
web-screenshot        (vista)
auth-surface ──findings──▶ …
```

### Una pagina per giro dal crawler

```json
{"url_path": "url", "max_urls": 1, "max_requests": 150, "page_timeout_ms": 15000}
```

[web-crawl](web-crawl.md) itera una pagina alla volta sulla porta `page`:
web-screenshot ne fotografa una per giro, con al massimo 150 richieste, e
[collect](collect.md) riunisce le righe.

```
web-crawl ──page──▶ web-screenshot ──result──▶ collect
```

## Limiti

- Una URL alla volta, in un solo browser per esecuzione: 50 pagine con
  `wait_ms` e `page_timeout_ms` di default stanno nei 5 minuti, una galleria
  più grande va divisa.
- Le immagini sono al massimo 3 MiB l'una e 12 MiB per esecuzione (prima del
  base64): oltre, la riga ha l'errore e l'immagine non è tenuta.
- `full_page` taglia a 6000 px; le pagine a scorrimento infinito si fermano
  lì.
- Il traffico che non è HTTP (WebSocket a parte, che passa dal proxy come
  CONNECT) non esiste per il browser: WebRTC non ha UDP fuori dal proxy e la
  risoluzione dei nomi di Chromium è spenta.
- Servono `PLUGIN_MEMORY_MB` ≥ 1536 e qualche decina di processi e thread
  (`PLUGIN_MAX_PIDS`, 256 di default): il profilo dell'immagine Docker basta.
- Fuori da Docker il rootfs si prepara a mano: chrome-headless-shell in
  `/opt/chrome-headless-shell/` del rootfs, con le librerie di `ldd`, le
  librerie NSS caricate a runtime (`libsoftokn3`, `libfreeblpriv3`) e i font
  (`/etc/fonts`, `/usr/share/fonts`). Il Dockerfile è la ricetta.

## Sicurezza

Chromium esegue JavaScript non fidato dei siti fotografati. Le difese, a
strati:

- **Sandbox del plugin**: il plugin gira solo nel suo rootfs (`Requires`),
  come `nobody`, senza capability, con il filtro seccomp, i limiti di
  memoria, CPU, file e processi dell'host e il cgroup. Il sandbox di Chromium
  (namespace utente) non è disponibile sotto seccomp e il browser parte con
  `--no-sandbox`: il confinamento è quello del plugin.
- **Rete**: tutto passa dal proxy netguard (`--proxy-server`, senza
  credenziale nella riga di comando: la credenziale arriva via DevTools),
  senza eccezioni per localhost (`--proxy-bypass-list=<-loopback>`); Chromium
  non risolve nomi da sé (`--host-resolver-rules=MAP * ~NOTFOUND`), QUIC è
  spento, WebRTC non usa UDP fuori dal proxy, i servizi di Google in
  background (aggiornamenti, metriche, safe browsing) sono spenti.
- **DevTools su pipe** (`--remote-debugging-pipe`), non su una porta TCP che
  un'altra pagina o un altro processo potrebbe usare.
- **Isolamento fra siti**: un browser context nuovo per URL, un profilo nuovo
  per esecuzione, cancellato alla fine; nuove finestre e popup bloccati
  (`--block-new-web-contents`), permessi negati.
- **Niente credenziali**: alle richieste di autenticazione dei siti il plugin
  risponde sempre di no. Credenziali, query e frammento delle URL non arrivano
  al browser, e la URL finale è riportata senza query.
- La URL del proxy e il suo token non compaiono mai in risultati, vista,
  errori o log; il plugin li toglie anche dagli errori di Chromium.
- `javascript: false` toglie l'esecuzione del codice dei siti, a prezzo di
  immagini vuote per le pagine che si disegnano con JavaScript.

## Plugin collegati

- [surface-scope](surface-scope.md) (`urls`), [web-crawl](web-crawl.md)
  (`page`): da dove arrivano le URL.
- [auth-surface](auth-surface.md): i finding sui pannelli e i login che le
  immagini mostrano.
- [web-fingerprint](web-fingerprint.md), [http-headers](http-headers.md),
  [web-misconfig](web-misconfig.md): gli altri controlli sulle stesse pagine.
- [internet-search-discovery](internet-search-discovery.md): discovery
  passiva da cui, dopo lo scope, arrivano altri siti da guardare.
