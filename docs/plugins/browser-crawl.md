# browser-crawl

Categoria `webappscan`, binario `browser-crawl` (`plugins/browsercrawl`),
runtime subprocess. Richiede il rootfs con `chrome-headless-shell`
(`/opt/chrome-headless-shell/chrome-headless-shell`, lo stesso di
[web-screenshot](web-screenshot.md)): l'immagine Docker lo aggiunge con
`BROWSER_CRAWL=1`. Senza quel rootfs il binario non entra nell'immagine.

## Cosa fa

Visita un sito partendo da una URL, **con un browser reale** (Chromium
headless via CDP), e ne ricava pagine, script, form ed endpoint. È il gemello
di [web-crawl](web-crawl.md) per le applicazioni che costruiscono i link con
il JavaScript: una single-page application, o una pagina che aggiunge i
contenuti dopo il `load`, a un crawler HTTP appare quasi vuota, mentre qui il
browser la rende come la vedrebbe un utente e i link effettivi diventano
percorribili.

Serve a moltiplicare i plugin web che guardano una sola URL (`http-headers`,
`web-misconfig`, `http-exposure`, `js-secrets`, `web-screenshot`): con
`iterate` attivo manda a valle una pagina per giro, con le Items.

È un nodo di **discovery**. L'unico finding che emette è l'alert **«serve
interazione umana»** quando incontra un CAPTCHA/MFA dal vivo (vedi
[Credenziali](#credenziali)): non lo risolve mai, lo segnala perché una
persona lo sblocchi.

## Perché passa dal proxy netguard

Chromium apre le connessioni da sé: senza proxy aggirerebbe netguard. Il
manifest dichiara `NetguardProxy: true` (e **non** `RawNetwork`), quindi
l'host dà al plugin un proxy netguard per ogni esecuzione e cade sul
`NetnsProxy` loopback-only. Se l'host non passa il proxy, il plugin **si
rifiuta di partire**.

Ogni richiesta del browser — documento, script, immagini, iframe, redirect —
passa da `--proxy-server` e quindi dalle regole di netguard sull'indirizzo
risolto in quel momento. Le difese sono nella riga di comando
(`plugins/browsercrawl/browser.go`):

- `--proxy-server` verso il proxy netguard, **senza** credenziale nella URL
  (arriva con `Fetch.authRequired`), e `--proxy-bypass-list=<-loopback>`, che
  toglie l'eccezione implicita per localhost;
- `--host-resolver-rules=MAP * ~NOTFOUND`: Chromium non risolve nomi da sé (li
  risolve il proxy nel CONNECT);
- **QUIC/UDP/WebRTC spenti esplicitamente** (`--disable-quic`, le due
  `webrtc-ip-handling-policy=disable_non_proxied_udp`): aprirebbero socket UDP
  fuori dal proxy HTTP e aggirerebbero netguard. In `NetnsProxy` falliscono
  comunque (fail-closed), ma vanno spenti per non lasciare percorsi aperti;
- `--remote-debugging-pipe`: DevTools su due pipe, non una porta TCP;
- `--no-sandbox`: il sandbox di Chromium usa gli userns, che il seccomp del
  plugin nega; il confinamento è quello del plugin (per questo gira solo nel
  suo rootfs);
- un profilo nuovo per esecuzione e un browser context nuovo per ogni URL:
  niente cookie, cache o storage passano da un sito all'altro.

Con il flag `PLUGIN_NETNS` spento il plugin resta un plugin qualsiasi, con il
confinamento del solo proxy; il confinamento forte (netns loopback-only) è col
flag acceso.

## Confinamento del crawl

Si visita **solo lo stesso host** della URL di partenza: stesso schema, host
e porta. Una porta o uno schema diversi sono un host diverso. I link verso
altri host non si seguono: finiscono nell'uscita `hosts` (scoperta di
superficie). Un redirect verso un altro host non si segue.

- **Solo GET.** La navigazione del browser è una GET. Nessun form viene mai
  inviato: l'`action` di un form dello stesso host si registra come endpoint,
  non come pagina.
- **Niente azioni.** Le URL che, visitate con una GET, possono fare qualcosa
  (`logout`, `delete`, `remove`, `unsubscribe`, `revoke`...) non si visitano.
- **Modelli di percorso.** I percorsi con identificativi (numeri, UUID, hash,
  gettoni lunghi) sono ridotti a un modello (`/prodotti/{id}`): per ogni
  modello si visitano al massimo `per_template` URL, così un catalogo di
  100000 schede non diventa 100000 giri.
- **robots.txt** (RFC 9309), letto attraverso il proxy netguard: valgono le
  regole del gruppo `checkmate` (o, in mancanza, del gruppo `*`); i percorsi
  di `Allow`/`Disallow` entrano comunque negli endpoint. Un 5xx vale come
  divieto totale: si visita solo la pagina di partenza.
- **Pausa** fra una pagina e l'altra (`delay_ms`), tetto `max_pages` sulle
  pagine, tetto `max_requests` sulle sotto-richieste di ogni pagina (oltre, il
  plugin le blocca lato `Fetch`), profondità `max_depth`, `timeout_ms`
  complessivo.

Non è un brute-forcer né un enumeratore: resta entro l'intrusività
dichiarata.

## Credenziali

Il login è **host-bound** (`login.go`): si entra nell'area autenticata solo
con quello che il cliente consegna, e **mai sconfiggendo un CAPTCHA**. Due
vie, in ordine.

### 1. Sessione o credenziale fornita dal cliente

Ogni segreto si indica per **nome di variabile d'ambiente** (mai il valore) e
deve essere **legato all'host di partenza** in `PLUGIN_SECRET_HOSTS`
(`segreti.Legato`). Un login verso un host **non** legato **fallisce**: il
plugin non parte, non «ci prova comunque». La credenziale del proxy netguard è
tutt'altra cosa da una credenziale di login. I valori dei segreti non
compaiono mai in un finding o in un log. Config sotto `login`:

- `username_env` + `password_env` — credenziali HTTP Basic/Digest del
  proprietario, offerte al sito via `Fetch.authRequired` (come per il proxy,
  ma qui per il sito e solo se la variabile è legata all'host);
- `session_env` — una **sessione già autenticata** consegnata dal cliente,
  JSON `{"cookies":[{name,value,domain,path,secure,httpOnly}]}`: i cookie si
  installano nel browser context prima di navigare, e un cookie per un dominio
  diverso dall'host di partenza viene rifiutato;
- `bypass_header` + `bypass_value_env` — un **token/header di bypass che la
  *sua* app riconosce**: il plugin lo **presenta soltanto** sulle richieste
  verso l'host di partenza (mai a un CDN o a un host diverso); è l'app del
  cliente a decidere di saltare il CAPTCHA. Non può essere
  `proxy-authorization` (quella è la credenziale del proxy netguard).

### 2. Alert «serve interazione umana»

Se dopo tutto resta un **CAPTCHA/MFA dal vivo** che nessun meccanismo
legittimo del cliente fa saltare, il plugin **non prova a risolverlo** (nessun
servizio di solving, nessun OCR/ML sul challenge, nessun harvesting di token):
emette un finding `serve-interazione-umana` con la URL e cosa serve, e chiude
quel ramo del crawl. Una persona del cliente risolve login/CAPTCHA/MFA e
**ri-consegna la sessione** (handoff, host-bound come un segreto), poi il run
riprende. Il finding esce sulla porta standard `findings`, così il layer di
conoscenza lo ingerisce dal flow senza wiring extra.

Senza `login`, alle richieste di autenticazione dei siti si risponde di no
(`CancelAuth`), come web-screenshot.

## Uscite

- `page` — una pagina per giro (con `iterate` attivo), per i plugin a valle;
- `pages` — pagine visitate: url, status, profondità, titolo, modello, fonte;
- `scripts` — URL degli script delle pagine, anche di altri host (per
  `js-secrets`);
- `forms` — form trovati: pagina, action, metodo, nomi e tipi dei campi (mai i
  valori), login;
- `endpoints` — URL dello stesso host trovate ma non necessariamente
  visitate, con i nomi dei parametri;
- `hosts` — altri host raggiunti dai link (non vengono visitati);
- `count`, `result` — conteggi e riepilogo (richieste, salti, avvisi);
- `findings` — l'unico finding emesso: l'alert `serve-interazione-umana` per
  le pagine con CAPTCHA/MFA dal vivo (mai valori di segreti).

## Esempi

### Header di sicurezza su ogni pagina di una SPA

`browser-crawl` rende le pagine con il JavaScript e manda a valle una pagina
per giro; `http-headers` e `web-misconfig` girano su ciascuna, `collect`
raccoglie i finding e `finding-correlate` li raggruppa per host.

### Segreti negli script di una web app moderna

Con `iterate` spento le liste arrivano intere: l'uscita `scripts`, con gli
script di tutte le pagine rese dal browser (anche quelli caricati a runtime),
va a `js-secrets`.

### Portale interno con certificato aziendale

Su un portale interno con certificato non verificabile: profondità 2, una
pagina per giro a `web-screenshot`, che ne fotografa l'aspetto;
`ignore_tls_errors` lo visita lo stesso.

## Limiti

- Serve il rootfs con Chromium e un profilo Docker con più RAM
  (`PLUGIN_MEMORY_MB`, l'immagine usa 2048): sotto `minMemoriaMB` il plugin si
  ferma con un errore che dice cosa cambiare. Non è una capability Linux.
- Il browser gira davvero solo in Docker/Linux. Su macOS girano i test della
  logica pura (confinamento, filtri, modelli, robots) con un navigatore finto;
  il dialogo DevTools si prova con un browser finto sulle pipe.
