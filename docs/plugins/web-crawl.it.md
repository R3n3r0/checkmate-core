# web-crawl

Categoria `webappscan`, binario `web-crawl` (`plugins/webcrawl`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base, con i
certificati CA se si visitano siti https.

## Cosa fa

Visita un sito partendo da una URL e ne ricava pagine, script, form ed
endpoint. Serve a moltiplicare i plugin web che guardano una sola URL
(`http-headers`, `web-misconfig`, `http-exposure`, `web-fingerprint`): con
`iterate` attivo manda a valle una pagina per giro, con le Items.

È un nodo di **discovery puro**: non emette finding. I segreti negli script
li cerca [js-secrets](js-secrets.md), che legge l'uscita `scripts`.

L'ordine della visita:

1. `robots.txt`: se c'è, le regole del gruppo `checkmate` (o, in mancanza,
   del gruppo `*`) decidono cosa si visita, e le righe `Sitemap:` dove sono
   le sitemap. I percorsi delle righe `Allow` e `Disallow` entrano comunque
   negli endpoint (robots.txt come fonte di percorsi) e, se ammessi, nella
   coda. Se robots.txt risponde 5xx, per RFC 9309 vale come divieto totale e
   si visita solo la pagina di partenza;
2. la pagina di partenza;
3. le sitemap (`/sitemap.xml`, o quelle di robots.txt), anche sitemap index
   e file gzip, al massimo 10 documenti e 10000 URL;
4. facoltativo, Wayback Machine: una sola richiesta CDX per esecuzione, le
   URL archiviate entrano negli endpoint ma non vengono visitate;
5. i link delle pagine, in ampiezza, fino a `max_depth` salti.

Dalle pagine HTML (letto con il tokenizer di `golang.org/x/net/html`, senza
eseguire JavaScript) si prendono i link (`a`, `area`, `iframe`, `frame`,
`link` alternate/next/prev), gli script (`script src`, `link` modulepreload
e preload as=script), i form con i loro campi e il titolo. Vale `<base
href>`.

**Confinamento.** Si visita solo lo stesso host della URL di partenza: stesso
schema, host e porta. I redirect verso un altro host non si seguono; i link
esterni si contano (`external_links`) e si ignorano. Gli script di altri host
finiscono invece in `scripts`: è js-secrets a decidere quali scaricare.

**Cosa non si visita mai:**

- le URL che sembrano azioni: un segmento o un parametro `logout`, `log-out`,
  `logoff`, `signout`, `sign-out`, `disconnect`, `delete`, `remove`,
  `destroy`, `unsubscribe`, `deactivate`, `revoke`, `cancel-subscription`;
- le action dei form, che si registrano come endpoint ma non si visitano;
  nessun form viene inviato;
- le risorse statiche (immagini, font, media, archivi, documenti, CSS, JS,
  source map), che restano negli endpoint;
- i percorsi di `exclude` e, con `respect_robots`, quelli vietati da
  robots.txt.

**Modelli di percorso.** Ogni URL viene ridotta a un modello: un segmento
numerico diventa `{id}`, un UUID `{uuid}`, un esadecimale di almeno 16
caratteri `{hash}`, un gettone di almeno 20 caratteri con lettere e cifre
`{token}`, una serie di almeno 3 cifre dentro un segmento `{n}`
(`/blog/articolo-12345` → `/blog/articolo-{n}`). Con `keep_query` si
aggiungono i nomi dei parametri. Per ogni modello si visitano al massimo
`per_template` URL: un catalogo di 100000 schede prodotto non diventa 100000
giri.

**Ritmo.** Una richiesta alla volta, con `delay_ms` di pausa. A un 429 o 503
la visita si ferma (`stopped` nel risultato): meglio una visita parziale che
un sito sovraccaricato.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | URL di partenza. Senza schema si assume `https://`. Vuoto = dal nodo a monte |
| `url_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `max_pages` | intero | 100 | Pagine scaricate, da 1 a 1000 |
| `max_depth` | intero | 3 | Salti di link dalla partenza, da 0 a 10. 0 = solo la pagina di partenza; le URL di sitemap e robots.txt contano come primo salto |
| `per_template` | intero | 50 | URL visitate per modello di percorso, da 1 a 200 |
| `respect_robots` | booleano | `true` | I percorsi vietati da robots.txt non si visitano (ma restano negli endpoint) |
| `sitemap` | booleano | `true` | Legge le sitemap |
| `wayback` | booleano | `false` | Chiede le URL archiviate a Wayback Machine |
| `wayback_limit` | intero | 500 | URL lette da Wayback, da 1 a 5000 |
| `exclude` | lista | — | Fino a 50 espressioni regolari RE2 (≤ 500 caratteri) sul percorso |
| `keep_query` | booleano | `false` | Conserva la query nelle URL visitate e in uscita |
| `iterate` | booleano | `true` | Una pagina per giro sulla porta `page`; spento, i nodi a valle ricevono le liste intere |
| `delay_ms` | intero | 200 | Pausa fra le richieste, da 0 a 10000 |
| `timeout_ms` | intero | 120000 | Durata massima della visita, fino a 540000: allo scadere si tiene quanto trovato |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi |

Una regex non valida, un limite fuori scala o un campo sconosciuto fanno
fallire il nodo con un errore che dice quale campo correggere.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL di partenza (stringa o oggetto, vedi `url_path`) |
| uscita `page` | `url` | Una pagina per giro (Items, con `iterate` attivo): le pagine HTML con risposta 2xx, una volta sola anche se ci si arriva da un redirect |
| uscita `pages` | `any` | Pagine visitate: `url`, `status`, `depth`, `title`, `content_type`, `template`, `source` (`start`, `link`, `sitemap`, `robots`), `final_url` dopo un redirect, `error` |
| uscita `scripts` | `any` | URL degli script trovati, anche di altri host, senza query (salvo `keep_query`) |
| uscita `forms` | `any` | `page`, `action`, `method` (GET o POST), `inputs` (nome e tipo, mai il valore), `login` (c'è un campo password), `upload` (c'è un campo file) |
| uscita `endpoints` | `any` | URL dello stesso host conosciute: `url`, `method`, `params` (i nomi dei parametri), `sources`, `visited`, `skipped` (il motivo: `robots`, `exclude`, `action`, `template`, `depth`, `static`, `max_pages`) |
| uscita `count` | `number` | Numero di pagine visitate |
| uscita `result` | `crawlresult` | Conteggi, richieste, URL saltate per motivo, link esterni, avvisi, `stopped` se la visita si è fermata prima |

Con `iterate` attivo l'engine, per ogni giro, consegna a valle **solo** la
pagina corrente sulla porta `page`: le liste (`scripts`, `forms`, ...) non
arrivano ai nodi del ciclo. Per collegare `scripts` a js-secrets, o
`endpoints` a un altro nodo, si spegne `iterate`.

La UI è una tabella con le colonne `url`, `status`, `depth`, `title`,
`template`, `source`.

## Finding

Nessuno. web-crawl non emette l'uscita `findings`, quindi non diventa
proprietario di nessun finding e non ne risolve.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Header di sicurezza su ogni pagina di un sito

```json
{"url": "https://www.example.com/", "max_pages": 100}
```

web-crawl visita fino a 100 pagine e ne manda a valle una per giro:
[http-headers](http-headers.md) gira su ciascuna (e, collegato allo stesso
`page`, anche [web-misconfig](web-misconfig.md)), `collect` raccoglie i
finding e [finding-correlate](finding-correlate.md) li raggruppa per host.

```
web-crawl ──page──▶ http-headers ──findings──▶ collect ──▶ finding-correlate
```

### Segreti negli script di tutto il sito

```json
{"url": "https://app.example.com/", "max_pages": 200, "iterate": false}
```

Con `iterate` spento le liste arrivano intere: l'uscita `scripts`, con gli
script di tutte le pagine, va a [js-secrets](js-secrets.md), che scarica
quelli dello stesso sito e cerca segreti e source map.
[finding-filter](finding-filter.md) toglie le eccezioni note e `notify`
avvisa.

```
web-crawl ──scripts──▶ js-secrets ──findings──▶ finding-filter ──kept──▶ notify
```

### Catalogo grande con archivio Wayback

```json
{"url": "https://shop.example.com/", "max_pages": 300, "per_template": 20,
 "exclude": ["^/cart", "^/checkout"], "wayback": true, "wayback_limit": 1000, "delay_ms": 500}
```

Un e-commerce con migliaia di schede: `per_template` 20 visita al massimo 20
URL per modello (`/prodotti/{id}`), `exclude` salta carrello e checkout, e
Wayback aggiunge agli endpoint le URL archiviate. Una pagina per giro va a
[http-exposure](http-exposure.md); `delay_ms` 500 tiene basso il carico.

```
web-crawl ──page──▶ http-exposure ──findings──▶ collect ──▶ markdown-report
```

### Tecnologie di ogni pagina di un portale interno

```json
{"url": "https://intranet.example.local/", "max_depth": 2, "max_pages": 50, "insecure_tls": true}
```

Su un portale con certificato aziendale non verificabile: profondità 2, una
pagina per giro a [web-fingerprint](web-fingerprint.md), che riconosce CMS,
framework e librerie e ne verifica la fine del supporto.
[remediation-advisor](remediation-advisor.md) ne fa un piano di azioni.

```
web-crawl ──page──▶ web-fingerprint ──findings──▶ collect ──▶ remediation-advisor
```

## Limiti

- Niente JavaScript: le single page application che costruiscono i link nel
  browser mostrano poche pagine. Gli endpoint che compaiono solo nel codice
  li estrae [js-secrets](js-secrets.md).
- Niente autenticazione: si vede solo la parte pubblica del sito.
- Il confinamento è sull'host esatto: `www.example.com` e `example.com` sono
  due crawl distinti.
- Di ogni pagina si leggono al massimo 2 MiB e 2000 link; robots.txt fino a
  512 KiB; una sitemap fino a 8 MiB (16 MiB espansa).
- Wayback Machine dal 2026 risponde 429 con facilità: è spento di default e
  limitato a 20 richieste al minuto per processo. Un 429 diventa un avviso,
  non un errore.
- Gli endpoint sono al massimo 2000, gli script 1000, i form 500.
- I modelli di percorso sono euristici: due pagine diverse con lo stesso
  modello (`/2024/report` e `/2025/report`) contano insieme.

## Sicurezza

- Solo GET, una alla volta. Nessun form inviato, nessuna URL che sembri
  un'azione (logout, delete, unsubscribe...) visitata.
- Tutte le richieste, redirect compresi, passano da `netguard`: metadata
  cloud e link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1` (da elencare in `PLUGIN_ENV_ALLOW`).
- In uscita le URL non hanno credenziali né frammento, e di default nemmeno
  la query: dei parametri restano i nomi, non i valori, che possono essere
  token (link di reset password, sessioni in URL). Dei campi dei form si
  tengono nome e tipo, mai il valore (un campo nascosto porta spesso il token
  CSRF).
- Con `wayback` attivo l'hostname del bersaglio viene inviato a
  web.archive.org: per un host interno o riservato lasciarlo spento.
- `insecure_tls` disattiva la verifica del certificato: usarlo solo per
  servizi noti.

## Plugin collegati

- [js-secrets](js-secrets.md): segreti e source map negli script trovati.
- [web-fingerprint](web-fingerprint.md): tecnologie, CVE ed EOL per pagina.
- [http-headers](http-headers.md), [web-misconfig](web-misconfig.md),
  [http-exposure](http-exposure.md), [nuclei-scan](nuclei-scan.md): i
  controlli da far girare su ogni pagina.
- [change-watch](change-watch.md): per sorvegliare le pagine trovate.
- [subdomain-enum](subdomain-enum.md): per partire da tutti i sottodomini.
