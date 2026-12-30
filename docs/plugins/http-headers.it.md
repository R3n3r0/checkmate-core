# http-headers

Categoria `webappscan`, binario `http-headers` (`plugins/httpheaders`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base, con
i certificati CA se si verificano siti https.

## Cosa verifica

Fa una `GET` alla URL e valuta gli header dell'ultima risposta, dopo i
redirect:

- `Strict-Transport-Security`, solo su https: deve esserci, con `max-age` di
  almeno 6 mesi (15552000 secondi);
- `Content-Security-Policy`: deve esserci e limitare gli script (`script-src`
  o `default-src`) senza `'unsafe-inline'` o `'unsafe-eval'`.
  `'unsafe-inline'` accompagnato da un nonce, un hash o `'strict-dynamic'`
  non viene segnalato, perché i browser moderni lo ignorano. Con più policy
  basta che una vieti la sorgente, perché il browser le applica tutte;
- protezione dal clickjacking: `X-Frame-Options` `DENY`/`SAMEORIGIN`, oppure
  `frame-ancestors` nella CSP;
- `X-Content-Type-Options: nosniff`;
- `Referrer-Policy`: presenza, e niente `unsafe-url` o
  `no-referrer-when-downgrade`;
- `Permissions-Policy`: presenza;
- cookie impostati dall'ultima risposta: `Secure` (solo su https),
  `HttpOnly`, `SameSite`, e `SameSite=None` senza `Secure`;
- versioni rivelate da `Server`, `X-Powered-By`, `X-AspNet-Version` e
  `X-AspNetMvc-Version`;
- se la URL è http: il redirect verso https.

La richiesta passa da `netguard`, redirect compresi: gli endpoint di metadata
cloud e il link-local sono bloccati. Il corpo della risposta viene letto per
al massimo 1 MiB e scartato. Gli header della risposta sono limitati a
256 KiB.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | Pagina da verificare. Senza schema si assume `https://`. Solo http e https. Vuoto = dal nodo a monte |
| `url_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `follow_redirects` | booleano | `true` | Segue al massimo 5 redirect (`netguard.MaxRedirect`). Con `false` si valuta la prima risposta, e per il redirect a https conta la sua `Location` |
| `timeout_ms` | intero | 15000 | Timeout dell'intera richiesta. Massimo 120000 |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi, per leggere gli header anche con un certificato scaduto. La validità del certificato la verifica `tls-check` |

URL lunghe più di 4096 caratteri e timeout fuori scala vengono rifiutati.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL da verificare (stringa o oggetto, vedi `url_path`) |
| uscita `result` | `headersresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `http-header` |
| uscita `responses` | `httpresponse` | La pagina letta (header e corpo), solo con `emit_responses`; stessa porta di `web-crawl`, da dare a `detect` |

`result` contiene `url`, `final_url`, `status`, `redirects` (le URL dei
salti), `https_redirect` (solo se la URL è http), `headers` (i valori degli
header rilevanti, troncati a 512 caratteri), `findings` (il numero di
finding) ed `error` se la richiesta è fallita.

Le URL nel risultato, negli errori e nell'asset sono ridotte a schema, host e
percorso: credenziali, query e frammento non compaiono mai.

Se la richiesta fallisce (rete, TLS, blocco di netguard, troppi redirect) il
nodo **non** fallisce. `result` riporta `error`, e l'uscita `findings` non
emette, per non far chiudere all'host i finding del run precedente.

La UI è una tabella con le colonne `check`, `ok`, `severity`, `detail`.

## Finding

Kind sempre `http-header`. Asset: la URL richiesta, ridotta a schema, host e
percorso. Key: il nome dell'header in minuscolo.

| Key | Severità | Significato |
|---|---|---|
| `strict-transport-security` | `medium` | HSTS assente su https |
| `strict-transport-security` | `low` | `max-age` sotto 6 mesi o non interpretabile |
| `content-security-policy` | `medium` | CSP assente (anche se c'è solo `Content-Security-Policy-Report-Only`) |
| `content-security-policy` | `medium` | Gli script ammettono `'unsafe-inline'` o `'unsafe-eval'` |
| `content-security-policy` | `low` | La CSP non ha né `script-src` né `default-src` |
| `x-frame-options` | `medium` | Né `X-Frame-Options` né `frame-ancestors`: clickjacking possibile |
| `x-frame-options` | `low` | Valore non valido (es. `ALLOW-FROM`), ignorato dai browser |
| `x-content-type-options` | `low` | Assente o diverso da `nosniff` |
| `referrer-policy` | `info` | Assente: i browser recenti applicano comunque `strict-origin-when-cross-origin` |
| `referrer-policy` | `low` | `unsafe-url` o `no-referrer-when-downgrade` |
| `permissions-policy` | `info` | Assente |
| `set-cookie:<nome>` | `medium` | Cookie senza `Secure` su https, o `SameSite=None` senza `Secure` |
| `set-cookie:<nome>` | `low` | Cookie senza `HttpOnly` o `SameSite` |
| `server` | `low` | `Server` riporta una versione (es. `nginx/1.24.0`) |
| `x-powered-by` | `low` | `X-Powered-By` riporta una versione (es. `PHP/8.1.2`) |
| `x-aspnet-version`, `x-aspnetmvc-version` | `low` | Header presente: è sempre una versione |
| `https-redirect` | `medium` | La URL http non rimanda a https |

Per i cookie la chiave aggiunge il nome (`set-cookie:sessione`), così ogni
cookie ha il suo finding. Il titolo elenca i flag mancanti.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Header di sicurezza di un sito, partendo da http

```json
{"url": "http://www.example.com/"}
```

Partendo dalla URL `http://` il plugin segue i redirect, verifica che portino
a https (altrimenti finding `https-redirect` `medium`) e valuta gli header
della pagina finale. [remediation-advisor](remediation-advisor.md) trasforma
i finding in un piano di azioni (HSTS, CSP, flag dei cookie...) e `notify`
lo invia al team del sito.

```
http-headers ──findings──▶ remediation-advisor ──report──▶ notify
```

### Pannello interno con certificato autofirmato

```json
{"url": "https://192.0.2.20:8443/login", "insecure_tls": true, "timeout_ms": 5000}
```

Su un pannello raggiunto per IP con un certificato non valido la richiesta
fallirebbe, e non si avrebbe nessun finding: con `insecure_tls` gli header si
leggono comunque. Il certificato va verificato a parte con
[tls-check](tls-check.md). [finding-filter](finding-filter.md) toglie le
eccezioni accettate (per esempio un cookie CSRF che deve restare leggibile
dalla pagina, quindi senza `HttpOnly`) e [jira-ticket](jira-ticket.md) apre un
ticket per il resto.

```
http-headers ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Cookie impostati dalla pagina di login, senza seguire i redirect

```json
{"url": "https://app.example.com/login", "follow_redirects": false}
```

Molte pagine di login impostano il cookie di sessione nella risposta di
redirect, che con i redirect seguiti non verrebbe valutata (vedi Limiti). Con
`follow_redirects: false` si valutano header e cookie proprio di quella
risposta. Se la URL fosse `http://`, per il redirect a https conterebbe la
sua `Location`.

```
http-headers ──findings──▶ risk-score ──▶ markdown-report
```

### Header di tutti i sottodomini di un dominio

```json
{"timeout_ms": 10000}
```

Senza `url`, la URL arriva dal nodo a monte:
[subdomain-enum](subdomain-enum.md) manda un sottodominio per giro (un nome
nudo, quindi si assume `https://`), `http-headers` gira una volta per
ciascuno, `collect` raccoglie i finding e
[compliance-map](compliance-map.md) li riporta ai controlli dei framework.

```
subdomain-enum ──subdomain──▶ http-headers ──findings──▶ collect ──▶ compliance-map
```

### Header e certificato dello stesso sito

Non è un esempio del manifest, ma un flow completo: una sola URL alimenta sia
`http-headers` sia `tls-check`.

```json
{
  "name": "sicurezza sito",
  "nodes": [
    {"key": "url", "name": "Sito", "plugin_id": "constant@subprocess",
     "config": {"value": "http://www.example.com/"}},
    {"key": "headers", "name": "Header", "plugin_id": "http-headers@subprocess"},
    {"key": "tls", "name": "TLS", "plugin_id": "tls-check@subprocess"}
  ],
  "edges": [
    {"from_key": "url", "from_port": "out", "to_key": "headers", "to_port": "url"},
    {"from_key": "url", "from_port": "out", "to_key": "tls", "to_port": "host"}
  ]
}
```

Partendo da `http://`, `http-headers` verifica anche il redirect verso https.
`tls-check` usa l'host della URL e, dato che lo schema http non indica una
porta, si collega alla 443.

## Limiti

- Valuta solo l'ultima risposta: i cookie impostati durante i redirect e gli
  header delle risposte intermedie non vengono considerati.
- Una sola `GET` con un `User-Agent` fisso (`checkmate-http-headers/0.1`). Un
  sito che cambia gli header in base al client, alla lingua o al percorso
  va verificato URL per URL.
- La CSP viene analizzata in modo sintattico. Sorgenti troppo larghe
  (`script-src *`, `https:`, CDN con JSONP) non vengono segnalate; si
  segnalano solo `unsafe-inline`/`unsafe-eval` e l'assenza di limiti sugli
  script.
- La versione in `Server` si riconosce da uno schema `x.y` o `/n`: un nome di
  prodotto senza numero non viene segnalato.
- `HttpOnly` può mancare di proposito su un cookie che la pagina deve leggere
  (es. un token CSRF): il finding va valutato caso per caso.
- Con `insecure_tls: false` un certificato non valido fa fallire la
  richiesta, e non si ottiene nessun finding.

## Sicurezza

- Una sola `GET`, più gli eventuali redirect, senza corpo né cookie. Le
  credenziali scritte nella URL (`https://utente:password@...`) vengono
  scartate e non partono mai.
- La richiesta e ogni redirect passano da `netguard`: metadata cloud e
  link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1` (da elencare in `PLUGIN_ENV_ALLOW`).
- Il corpo viene letto (al massimo 1 MiB) e scartato, mai salvato. I valori
  degli header nel risultato sono troncati a 512 caratteri.
- URL nel risultato, negli errori e negli asset sono ridotte a schema, host e
  percorso: credenziali, query e frammento non compaiono mai.
- `insecure_tls` disattiva la verifica del certificato: chi sta in mezzo può
  falsificare gli header letti. Usarlo solo per servizi noti.

## Plugin collegati

- [tls-check](tls-check.md): il certificato e le versioni TLS dello stesso
  sito, che questo plugin non verifica.
- [http-exposure](http-exposure.md): file e pannelli esposti per errore sotto
  la stessa URL.
- [subdomain-enum](subdomain-enum.md): per controllare tutti i sottodomini.
- [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md), [risk-score](risk-score.md),
  [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): per trattare i finding a valle.
