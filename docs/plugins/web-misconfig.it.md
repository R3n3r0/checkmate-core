# web-misconfig

Categoria `webappscan`, binario `web-misconfig` (`plugins/webmisconfig`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base, con
i certificati CA se si verificano siti https.

## Cosa fa

Controlla su una URL gli errori di configurazione del web server e
dell'applicazione che non dipendono da un file preciso. I controlli sono
divisi in sei gruppi, che `checks` permette di scegliere:

| Gruppo | Richieste | Cosa cerca |
|---|---|---|
| `cors` | 2 GET alla URL, con `Origin: https://checkmate.invalid` e con `Origin: null` | `Access-Control-Allow-Origin` che rimanda l'Origin ricevuta, che accetta `null`, o `*` insieme a `Access-Control-Allow-Credentials: true` |
| `methods` | 1 OPTIONS alla URL | metodi pericolosi dichiarati in `Allow` (o `Public`, per IIS): PUT, DELETE, TRACE, TRACK, CONNECT e i metodi WebDAV |
| `trace` | 1 TRACE alla URL, con un header marcatore casuale | il marcatore rispedito nel corpo: TRACE attivo |
| `directory-listing` | 9 GET: la URL e `/uploads/`, `/images/`, `/files/`, `/static/`, `/assets/`, `/backup/`, `/media/`, `/downloads/` sotto il suo path | indice generato dal server: `Index of /` (Apache, nginx, lighttpd), `Directory listing for /` (Python), `Directory Listing For` (Tomcat), `[To Parent Directory]` (IIS), `Directory: /` (Jetty) |
| `security-txt` | 1 GET a `/.well-known/security.txt`, sempre alla radice dell'origine | file assente (o senza `Contact:`), oppure con `Expires` nel passato |
| `error-page` | nessuna in più: usa la baseline | stack trace (Python, Java, .NET, Node, Go), pagine di debug (Django, Laravel, Symfony, Rails, Werkzeug, ASP.NET), errori PHP, Whitelabel di Spring, `prodotto/versione` nel corpo (Apache, nginx, Tomcat, IIS...) |

**La baseline.** Prima dei controlli il plugin chiede un percorso casuale che
certamente non esiste (`/checkmate-<16 cifre esadecimali>-inesistente/`). La
risposta serve due volte: è la pagina di errore che il gruppo `error-page`
esamina, e protegge il directory listing dai soft-404. Se anche la baseline
ha la firma di un indice, il server risponde così a tutto: l'esito del
listing è `inconclusive` e non c'è finding. Se la baseline non ha risposta,
il sito è considerato irraggiungibile.

**Mai metodi che scrivono.** Solo GET, OPTIONS e un TRACE, che per
definizione rispedisce la richiesta. PUT, DELETE e i metodi WebDAV non
vengono mai inviati, nemmeno per verificare: di quelli si riporta solo ciò
che il server dichiara, e la verifica resta manuale. Il codice rifiuta
qualunque altro metodo anche se un controllo futuro lo chiedesse.

**L'Origin di prova.** `https://checkmate.invalid` sta sotto `.invalid`
(RFC 2606), che non può essere registrato da nessuno: un'origine riflessa
dimostra che il server accetta qualunque sito.

Di ogni risposta si leggono al massimo 64 KiB; gli header sono limitati a
64 KiB. I redirect non si seguono: con `follow_redirects` al massimo 3, e
solo verso la stessa origine (stesso schema, host e porta). Un redirect
altrove si ferma lì: l'altro sito non è nella config. Le richieste passano da
`netguard`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | URL da controllare. Senza schema si assume `https://`. Solo http e https. Credenziali, query e frammento si scartano. Vuoto = dal nodo a monte |
| `url_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `checks` | lista di stringhe | tutti | Sottoinsieme di `cors`, `methods`, `trace`, `directory-listing`, `security-txt`, `error-page`. Un nome sconosciuto è un errore |
| `follow_redirects` | booleano | `false` | Segue fino a 3 redirect sulla stessa origine |
| `timeout_ms` | intero | 60000 | Dell'intera esecuzione, massimo 120000. Ogni richiesta ha comunque al massimo 15 secondi |
| `delay_ms` | intero | 0 | Pausa fra una richiesta e l'altra, 0–10000 |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi |

Campi sconosciuti, valori fuori scala e URL oltre 4096 caratteri vengono
rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL da controllare (stringa o oggetto, vedi `url_path`) |
| uscita `result` | `misconfigresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `web-misconfig` |
| uscita `responses` | `httpresponse` | Pagine GET scaricate dai controlli, solo con `emit_responses`; stessa porta di `web-crawl`, da dare a `detect` |

`result` contiene `url` (la URL ripulita), `baseline` (`path`, `status`,
`length`), `checks` (per ogni controllo `check`, `status`, `outcome`),
`findings` (il numero), `requests` (le richieste inviate), ed
`errors`/`error` se qualcosa non ha risposto.

`outcome` vale `found`, `ok`, `inconclusive` (firma del listing anche sul
percorso inesistente) o `error`.

**Quando l'uscita `findings` non c'è.** Se la baseline non ha risposta (sito
irraggiungibile, TLS, blocco di netguard) il nodo non fallisce: `result`
riporta `error` e `findings` non viene emessa. Lo stesso se anche una sola
richiesta non ha risposta, va in timeout o riceve un 429 o un 503: la lista
sarebbe incompleta e l'host chiuderebbe i finding di quel controllo come se
fossero corretti. Con i 429 conviene aumentare `delay_ms`.

La UI è una tabella con le colonne `check`, `status`, `outcome`, `severity`,
`detail`.

## Finding

Kind sempre `web-misconfig`. Asset: la URL ridotta a schema, host e path,
senza barra finale (`https://example.com`, `https://example.com/app`), come
per `http-exposure`. Key: il controllo; per il directory listing
`directory-listing:` seguito dal percorso relativo alla URL.

| Key | Severità | Significato |
|---|---|---|
| `cors-reflected-origin` | `high` | Origin arbitraria riflessa con `Access-Control-Allow-Credentials: true`: ogni sito legge le pagine autenticate del visitatore |
| `cors-reflected-origin` | `medium` | Origin arbitraria riflessa, senza credenziali |
| `cors-null-origin` | `high` | `Origin: null` accettata con le credenziali |
| `cors-null-origin` | `low` | `Origin: null` accettata, senza credenziali |
| `cors-wildcard-credentials` | `low` | `*` con `Allow-Credentials: true`: rifiutata dai browser, ma segno di una configurazione senza criterio |
| `trace-enabled` | `medium` | TRACE rispedisce la richiesta, header compresi (Cross-Site Tracing) |
| `methods-allowed` | `low` | `Allow` dichiara metodi pericolosi. Evidence: `methods` |
| `directory-listing:/`, `directory-listing:/uploads/`, ... | `medium` | Indice automatico. Evidence: `signature`, `entries` (i primi 10 nomi), `entries_total` |
| `error-page-verbose` | `medium` | Stack trace o pagina di debug. Evidence: `signatures`, `versions` |
| `error-page-verbose` | `low` | Solo software e versione (o la Whitelabel di Spring) |
| `security-txt` | `info` | `/.well-known/security.txt` assente |
| `security-txt` | `low` | `security.txt` con `Expires` nel passato |

Un security.txt valido non produce finding: quello aperto si risolve. Ogni
evidence riporta anche `status` e, per le richieste diverse da GET,
`method`. La Key non cambia con le origini, i metodi o le firme trovate:
quelli stanno nelle evidenze, così un cambiamento risulta "cambiato" e non un
finding nuovo.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Configurazione di un sito pubblico

```json
{"url": "https://www.example.com", "delay_ms": 200}
```

Tutti i gruppi sulla home di un sito in produzione: quindici richieste, una
ogni 200 ms. Un `cors-reflected-origin` `high` va corretto subito: qualunque
sito visitato dagli utenti può leggere i loro dati.
[risk-score](risk-score.md) mette i finding in ordine e
[markdown-report](markdown-report.md) ne fa un report.

```
web-misconfig ──findings──▶ risk-score ──findings──▶ markdown-report
```

### CORS e metodi di un'API

```json
{"url": "https://api.example.com/v1", "checks": ["cors", "methods", "trace"]}
```

Per un backend chiamato dal browser contano soprattutto CORS e metodi: quattro
richieste in tutto, più la baseline.
[remediation-advisor](remediation-advisor.md) indica come restringere le
origini ammesse e [notify](notify.md) invia il piano.

```
web-misconfig ──findings──▶ remediation-advisor ──report──▶ notify
```

### Pannello interno con certificato autofirmato

```json
{"url": "https://192.0.2.40:8443/app", "checks": ["directory-listing", "error-page"],
 "follow_redirects": true, "insecure_tls": true}
```

Un'applicazione interna raggiunta per IP: directory listing sotto `/app` e
pagina di errore, accettando il certificato non valido e seguendo il redirect
(sulla stessa origine) verso la pagina iniziale.
[finding-filter](finding-filter.md) toglie le eccezioni accettate e
[jira-ticket](jira-ticket.md) apre un ticket per ogni problema.

```
web-misconfig ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Configurazione di tutti i sottodomini

```json
{"timeout_ms": 90000}
```

Senza `url`, la URL arriva dal nodo a monte:
[subdomain-enum](subdomain-enum.md) manda un sottodominio per giro (un nome
nudo, quindi si assume `https://`) e `web-misconfig` gira una volta per
ciascuno. `collect` raccoglie i finding di tutti i giri e
[markdown-report](markdown-report.md) li mette in un report unico.

```
subdomain-enum ──subdomain──▶ web-misconfig ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- CORS si prova con due Origin fisse. Le regole che ammettono solo certe
  forme (un suffisso, un prefisso, un sottodominio qualunque del sito) non
  vengono riconosciute: per quelle serve una verifica manuale.
- I metodi pericolosi si leggono da `Allow`, che spesso non corrisponde a
  ciò che il server accetta davvero, in un senso o nell'altro. Il plugin non
  li prova: un `methods-allowed` va verificato a mano.
- Le directory comuni sono fisse; una directory con l'indice ma con un nome
  diverso non viene vista. Un indice servito con uno status diverso da 200
  non viene riconosciuto.
- La pagina di errore è una sola, quella di un 404 su un percorso casuale:
  gli stack trace che compaiono solo con un input malformato o un errore 500
  non vengono visti (provocarli vorrebbe dire mandare input ostili).
- Le firme leggono i primi 64 KiB della risposta.
- I redirect non si seguono per default: per una URL che risponde con un 301
  indicare la URL finale o attivare `follow_redirects`.
- `security.txt` è controllato anche da `http-exposure`, con un'altra Key e
  un altro kind: chi usa i due plugin insieme può escludere il gruppo con
  `checks`.

## Sicurezza

- Solo GET, OPTIONS e TRACE senza corpo: il plugin non scrive, non invia
  form, non prova credenziali e non manda mai PUT, DELETE o metodi WebDAV.
- Credenziali, query e frammento della URL si scartano prima della prima
  richiesta: non vengono inviate al sito né compaiono in risultato, errori e
  asset.
- L'Origin di prova è sotto `.invalid`, che nessuno può registrare; il
  marcatore del TRACE è casuale a ogni run.
- Le richieste passano da `netguard`: metadata cloud e link-local sono sempre
  bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`. Con
  `follow_redirects` si resta sulla stessa origine.
- Una quindicina di richieste per run; `delay_ms` tiene basso il carico su
  siti fragili. Il `User-Agent` è fisso (`checkmate-web-misconfig/0.1`), così
  le richieste si riconoscono nei log.

## Plugin collegati

- [http-headers](http-headers.md): gli header di sicurezza della stessa URL.
- [http-exposure](http-exposure.md): i file pubblicati per errore.
- [tls-check](tls-check.md): il certificato del sito.
- [subdomain-enum](subdomain-enum.md): per controllare tutti i sottodomini.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): per trattare i finding a valle.
