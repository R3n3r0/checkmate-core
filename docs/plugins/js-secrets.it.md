# js-secrets

Categoria `webappscan`, binario `js-secrets` (`plugins/jssecrets`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base, con i
certificati CA se si analizzano siti https.

## Cosa fa

Cerca segreti nel JavaScript pubblico di un sito: chiavi cloud, token di API,
chiavi private, webhook, JWT. È una delle cause di incidente più frequenti:
una chiave messa nel bundle del front-end è leggibile da chiunque apra la
pagina.

1. Scarica la pagina e la analizza per intero (compresi gli script inline e
   i blocchi JSON come `__NEXT_DATA__`). Se la URL è già uno script, analizza
   quello.
2. Scarica gli script esterni della pagina (`script src`, `link`
   modulepreload/preload): solo quelli **dello stesso sito** (stesso dominio
   registrabile, `static.example.com` per `www.example.com`) e quelli dei
   CDN in `cdn_allowlist`. Gli script di terze parti (analytics, widget) si
   contano e si ignorano.
3. Per ogni script segue la **source map** dichiarata (`//#
   sourceMappingURL=`, header `SourceMap` o `X-SourceMap`), anche inline in
   una `data:` URI, e con `guess_source_maps` prova `<script>.map`. Una mappa
   scaricata da una URL è un finding `source-map`; il testo dei sorgenti
   (`sourcesContent`) viene analizzato come il resto.
4. Applica le regole: espressioni sui formati pubblici dei token, con un
   filtro per parole chiave prima e l'entropia di Shannon solo come filtro
   dopo un match (un `changeme` non è una chiave). I valori d'esempio della
   documentazione (`AKIA…EXAMPLE`, `your_api_key`, `${...}`, `xxxxxx`) sono
   scartati.
5. Dallo stesso JavaScript estrae gli **endpoint** dello stesso sito
   (`"/api/v1/ordini"`, URL assolute) e gli **host** citati che sono dello
   stesso dominio o interni (IP privati, `.internal`, `.local`, `.corp`,
   `.lan`, `.svc`...), per riaprire la discovery.

Su una lista di script in ingresso (l'uscita `scripts` di
[web-crawl](web-crawl.md), con `iterate` spento) si salta il passo 1: gli
script si attribuiscono al sito di `site` o, se manca, al primo script che
non è di un CDN in allowlist.

**Le regole** (ruleset `checkmate-js`, versione in evidence e in
`result.ruleset`) hanno gli ID di gitleaks/Betterleaks dove esistono, così i
finding si confrontano con quelli dei plugin che scansionano i repository:

| Regola | Gravità | Cosa trova |
|---|---|---|
| `private-key` | critical | Chiave privata PEM (RSA, EC, DSA, OpenSSH, PGP) |
| `aws-secret-access-key` | critical | Secret access key AWS accanto a `aws…secret` |
| `stripe-access-token` | critical | Chiave segreta Stripe live (`sk_live_`, `rk_live_`) |
| `azure-storage-connection-string` | critical | Stringa di connessione con `AccountKey` |
| `supabase-service-role-key` | critical | JWT con ruolo `service_role` di Supabase |
| `github-pat`, `github-fine-grained-pat`, `github-oauth` | high | Token GitHub (`ghp_`, `github_pat_`, `gho_`…) |
| `gitlab-pat` | high | Token personale GitLab (`glpat-`) |
| `slack-bot-token`, `slack-webhook-url` | high | Token e webhook Slack |
| `sendgrid-api-token`, `mailgun-private-api-token`, `twilio-api-key` | high | Chiavi dei servizi di posta e SMS |
| `npm-access-token`, `pypi-upload-token` | high | Token di pubblicazione dei pacchetti |
| `openai-api-key`, `anthropic-api-key` | high | Chiavi delle API LLM |
| `shopify-access-token`, `square-access-token`, `digitalocean-pat`, `postman-api-token`, `grafana-service-account-token`, `new-relic-user-api-key` | high | Token di piattaforme |
| `url-credentials` | high | Utente e password in una URL (`https://u:p@…`, `mongodb://…`) |
| `aws-access-token` | medium | Access key ID AWS (da sola non basta, ma identifica l'account) |
| `gcp-api-key` | medium | Chiave API Google (`AIza…`): spesso pubblica per design, va verificato che sia limitata |
| `discord-webhook-url`, `telegram-bot-api-token`, `huggingface-access-token`, `mapbox-secret-token` | medium | Webhook e token di servizi |
| `generic-api-key` | medium | `apiKey`, `client_secret`, `password`… assegnati a un valore con lettere, cifre ed entropia ≥ 3,5 |
| `jwt` | low | Altri JWT: nel codice pubblico sono spesso chiavi anonime per design |

Del JWT si legge il payload (senza verificare la firma) per il ruolo: in
evidence vanno i nomi dei claim, il ruolo e se manca la scadenza, mai il
token.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | Pagina o script. Vuoto = dal nodo a monte: una URL o una lista di URL (anche oggetti con `url`) |
| `url_path` | stringa | — | Campo da cui leggerla se in ingresso arriva un oggetto |
| `site` | stringa | — | Origine a cui attribuire i finding con una lista di script |
| `cdn_allowlist` | lista | — | Fino a 50 host esterni da cui scaricare comunque gli script: nome esatto o `*.dominio` |
| `max_scripts` | intero | 30 | Script scaricati, da 1 a 200 |
| `max_script_kb` | intero | 2048 | KiB letti per script, fino a 10240 |
| `max_total_mb` | intero | 20 | MiB scaricati in tutto, fino a 64 |
| `source_maps` | booleano | `true` | Segue le source map dichiarate |
| `guess_source_maps` | booleano | `false` | Prova `<script>.map` se lo script non ne dichiara una |
| `max_map_kb` | intero | 5120 | KiB per source map, fino a 20480: una mappa più grande non si interpreta |
| `rules` | lista | — | Solo queste regole (ID della tabella) |
| `disable_rules` | lista | — | Regole escluse, es. `jwt`, `generic-api-key` |
| `delay_ms` | intero | 100 | Pausa fra le richieste, fino a 10000 |
| `timeout_ms` | intero | 120000 | Durata massima, fino a 300000 |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi |

Una regola sconosciuta, un host di allowlist non valido o un limite fuori
scala fanno fallire il nodo con un errore che dice quale campo correggere.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL di una pagina o di uno script, oppure la lista `scripts` di web-crawl |
| uscita `result` | `jssecretsresult` | `site`, `page`, `requests`, `bytes`, `scripts`, `skipped` (per motivo: `third_party`, `duplicate`, `max_scripts`, `max_total_mb`), `source_maps`, `secrets` (regola, gravità, valore mascherato, impronta, occorrenze, luoghi), `endpoints`, `hosts`, `ruleset`, `warnings`, `error`, `incomplete` |
| uscita `endpoints` | `any` | URL dello stesso sito trovate nel codice, senza query, in ordine |
| uscita `hosts` | `any` | Host dello stesso dominio e host interni, uno per riga, in ordine |
| uscita `findings` | `findings` | Finding `js-secret` e `source-map` |

Se la pagina, uno script o una source map dichiarata non hanno risposta
(rete, timeout, 429), il nodo non fallisce ma **non** emette l'uscita
`findings` (`result.incomplete`): i segreti di quello script risulterebbero
risolti. Uno script che risponde 404 è invece una risposta: il controllo è
fatto.

La UI è una tabella con le colonne `script`, `status`, `bytes`, `secrets`,
`source_map`.

## Finding

Asset: l'origine del sito, `schema://host[:porta]`.

| Kind | Key | Gravità | Significato |
|---|---|---|---|
| `js-secret` | `<regola>/<impronta>` (`github-pat/3f2a9c0d1e4b`) | quella della regola | Un segreto leggibile nel JavaScript pubblico |
| `source-map` | `sourcemap/<percorso>`; `sourcemap/<host><percorso>` se la mappa è su un CDN | `low` | Una source map pubblica, che ricostruisce il codice sorgente |

L'impronta sono le prime 12 cifre esadecimali di SHA-256 con separazione di
dominio del segreto (`secretmask.Chiave`): lo stesso segreto trovato in due
script è **un** finding, con le occorrenze e fino a 5 luoghi
(`<script>:<riga>`, `page:<pagina>:<riga>`, `<mappa>!<sorgente>:<riga>`); lo
stesso segreto trovato da un plugin che scansiona il repository ha la stessa
impronta e si correla. Ruotare la chiave cambia l'impronta: il finding
vecchio si risolve, il nuovo compare.

L'evidence di `js-secret` ha `masked` (il prefisso pubblico del token e la
lunghezza, es. `ghp_****(40)`), `hash`, `ruleset`, `ruleset_version`,
`mask_version`, `rule`, `description`, `locations`, `occurrences` e, per i
JWT, `jwt_claims`, `jwt_role`, `jwt_no_expiry`. Quella di `source-map` ha
`map_url`, `script`, `sources` (quanti file), `sources_content` e `bytes`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Segreti nel JavaScript di un'applicazione

```json
{"url": "https://app.example.com/"}
```

Scarica la pagina, gli script inline e quelli dello stesso dominio e le
source map dichiarate; i segreti trovati diventano `js-secret` con il valore
mascherato. [finding-filter](finding-filter.md) toglie le chiavi pubbliche
per design (una chiave Google Maps limitata ai referrer, per esempio) e
`notify` avvisa per le altre.

```
js-secrets ──findings──▶ finding-filter ──kept──▶ notify
```

### Tutti gli script trovati da web-crawl

```json
{"site": "https://www.example.com", "cdn_allowlist": ["static.example-cdn.net"], "max_scripts": 100}
```

[web-crawl](web-crawl.md) con `iterate` spento passa la lista `scripts` di
tutte le pagine; `site` dice a quale sito attribuire i finding e
`cdn_allowlist` ammette il CDN dove l'applicazione pubblica i propri bundle.
[risk-score](risk-score.md) ordina gli asset e [jira-ticket](jira-ticket.md)
apre i ticket.

```
web-crawl ──scripts──▶ js-secrets ──findings──▶ risk-score ──▶ jira-ticket
```

### Host interni citati nel JavaScript

```json
{"url": "https://www.example.com/", "disable_rules": ["generic-api-key", "jwt"], "guess_source_maps": true}
```

I bundle citano spesso host di staging o API interne: l'uscita `hosts` li
elenca uno per riga, `split` li manda uno alla volta a
[subdomain-takeover](subdomain-takeover.md), che controlla i CNAME orfani.
Le regole generiche e i JWT sono spenti per ridurre il rumore.

```
js-secrets ──hosts──▶ split ──out──▶ subdomain-takeover
```

## Limiti

- Niente JavaScript eseguito: i chunk caricati dinamicamente (import() con
  nomi calcolati a runtime) non si vedono, se non sono dichiarati nella
  pagina o trovati da web-crawl.
- Le regole sono sui formati: un segreto senza un formato riconoscibile
  passa solo da `generic-api-key`, che vuole un nome di variabile e un valore
  con entropia alta. Ci sono falsi positivi (hash, id) e falsi negativi.
- Nessuna verifica delle credenziali: il plugin non sa se una chiave è
  ancora valida o limitata (vedi Sicurezza). La chiave Google `AIza…` è
  spesso pubblica per design.
- Il "dominio registrabile" usa la Public Suffix List di `x/net/publicsuffix`:
  per un IP o un nome senza suffisso pubblico vale il nome esatto.
- Limiti: 2 MiB per la pagina, `max_script_kb` per script (oltre si analizza
  solo l'inizio), `max_total_mb` in tutto, `max_map_kb` per mappa (oltre la
  mappa non si interpreta), 200 segreti per testo, 5000 endpoint e host.
- Le regole sono nel binario: aggiornarle vuol dire una nuova versione del
  plugin (e del ruleset in evidence). Il vendoring delle regole Betterleaks a
  una versione fissata, con NOTICE e script di rigenerazione, è il passo
  previsto dalla roadmap.

## Sicurezza

- Il plugin maneggia segreti veri. Il valore non va **mai** in key, titolo,
  dettaglio, evidence, result, log o errori: in evidence c'è la maschera
  (`secretmask.Maschera`), nei luoghi e negli altri testi i valori trovati
  sono sostituiti dalla maschera (`secretmask.Redigi`), e gli endpoint o gli
  host che li contenessero vengono scartati. I test lo verificano con
  `secretmask.Trapela` su tutta l'uscita.
- Nessuna verifica attiva: provare una credenziale presso il fornitore
  sarebbe usarla. La correzione è sempre revocare e ruotare.
- Solo GET, tutte (redirect compresi) via `netguard`. Si scarica solo dallo
  stesso sito e dai CDN in allowlist; i redirect verso altri host non si
  seguono.
- Limiti su script, byte e mappe anche per restare sotto il limite di
  memoria del sandbox (`RLIMIT_DATA`).
- Le URL in uscita non hanno credenziali, query né frammento.

## Plugin collegati

- [web-crawl](web-crawl.md): trova gli script di tutto il sito.
- [web-fingerprint](web-fingerprint.md): le librerie e le loro versioni.
- [subdomain-takeover](subdomain-takeover.md), [split](split.md): per gli
  host trovati.
- [finding-filter](finding-filter.md), [notify](notify.md),
  [jira-ticket](jira-ticket.md), [risk-score](risk-score.md),
  [remediation-advisor](remediation-advisor.md): per trattare i finding.
