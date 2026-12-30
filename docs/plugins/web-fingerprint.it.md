# web-fingerprint

Categoria `webappscan`, binario `web-fingerprint` (`plugins/webfingerprint`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base,
con i certificati CA se si analizzano siti https.

## Cosa fa

Riconosce le tecnologie di un sito web, con la versione quando il sito la
rivela: server web e proxy (Nginx, Apache, IIS, Tomcat, Jetty, Envoy...),
linguaggi e framework (PHP, ASP.NET, Express, Next.js, Django, Laravel,
Rails, Spring Boot), CMS e applicazioni (WordPress, Drupal, Joomla, TYPO3,
Magento, MediaWiki, Moodle, Confluence, Jira, Jenkins, GitLab, Grafana,
Kibana, Keycloak, phpMyAdmin, Roundcube...), librerie JavaScript (jQuery,
jQuery UI, Bootstrap, AngularJS, Angular, React, Vue, Lodash, Moment.js), CDN
e WAF (Cloudflare, Akamai, Fastly, CloudFront, Azure Front Door, Sucuri,
Imperva, F5 BIG-IP, AWS ELB).

I segnali:

- gli **header** della risposta (`Server`, `X-Powered-By`, `X-Generator`,
  `X-Jenkins`, `kbn-version`, `CF-Ray`...);
- i **nomi** dei cookie (mai il valore);
- i **meta** (`generator`, `ajs-version-number`, `og:site_name`...) e
  l'**HTML** della pagina;
- le **URL degli script** (`jquery-3.5.1.min.js`, `bootstrap@4.6.0`) e
  l'**intestazione** dei primi `max_scripts` script dello stesso host, letti
  per 16 KiB (`/*! jQuery v3.5.1`);
- l'**mmh3 della favicon**, lo stesso hash di Shodan (`http.favicon.hash`).

Ogni tecnologia ha una **confidenza** da 0 a 100: 90 da un header, un meta o
l'intestazione di un bundle, 70 dall'HTML, 60 da un nome di script o di
cookie, 50 dalla favicon, 40 se implicata da un'altra (Next.js implica React
e Node.js), con 10 in più quando la fonte dà anche la versione. Le versioni
dedotte sono imprecise: la confidenza va in evidence, e `min_confidence`
scarta le deduzioni deboli.

**Catena CVE.** Per ogni tecnologia con un CPE noto il plugin emette una
riga sull'uscita `services` nella stessa forma di
[banner-grab](banner-grab.md) (`host`, `port`, `protocol`, `service`,
`product`, `version`, `cpe` in formato 2.3). [cve-lookup](cve-lookup.md) la
accetta così com'è, e dietro di lui [kev-check](kev-check.md),
[epss-score](epss-score.md) e [risk-score](risk-score.md): il livello
applicativo web entra nella catena CVE come i servizi di rete. Le righe senza
versione hanno un CPE con versione `*`, che cve-lookup salta (le conta nel
summary).

**Fine del supporto.** Per le tecnologie con una versione il plugin chiede
alla libreria `plugins/eol` (endoflife.date API v1, cache in memoria con
`eol_ttl_hours`, poi la tabella embedded) il ciclo della versione. Se è
scaduto emette `eol-software`. **Mai senza versione**: un Nginx senza numero
non dice nulla sul supporto.

**La tabella delle firme** (`plugins/webfingerprint/firme.json`, versione in
`result.ruleset` ed evidence) è scritta per checkmate. Non usa wappalyzergo
né i dati di Wappalyzer/webappanalyzer: sono GPL-3.0, e incorporarli nel
binario lo porterebbe sotto quella licenza. I CPE della tabella sono solo
quelli certi del dizionario NVD: un CPE sbagliato produrrebbe le CVE di un
altro prodotto.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | stringa | — | Pagina da analizzare. Senza schema si assume `https://`. Vuoto = dal nodo a monte |
| `url_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto |
| `follow_redirects` | booleano | `true` | Al massimo 5 redirect, solo sullo stesso host (http → https ammesso) |
| `favicon` | booleano | `true` | Scarica la favicon dichiarata dello stesso host, o `/favicon.ico` (≤ 256 KiB), e ne calcola l'mmh3 |
| `max_scripts` | intero | 3 | Script dello stesso host di cui si leggono i primi 16 KiB, da 0 a 10 |
| `eol` | booleano | `true` | Verifica la fine del supporto |
| `eol_offline` | booleano | `false` | Solo la tabella embedded di endoflife.date, senza rete |
| `eol_ttl_hours` | intero | 24 | Cache EOL in memoria, da 1 a 168 ore |
| `min_confidence` | intero | 0 | Le tecnologie sotto questa confidenza non diventano finding né righe `services` |
| `timeout_ms` | intero | 30000 | Durata massima, fino a 120000 |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi |

La query della URL si scarta: una pagina di [web-crawl](web-crawl.md) con
`?token=` non porta il token in uscita.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `url` | `any` | URL da analizzare (stringa o oggetto, vedi `url_path`) |
| uscita `services` | `any` | Una riga per tecnologia con CPE, per cve-lookup |
| uscita `technologies` | `any` | `name`, `label`, `version`, `categories`, `confidence`, `sources`, `cpe`, `eol_product` ed `eol` (ciclo, data, giorni oltre, ultima versione, origine del dato) |
| uscita `favicons` | `any` | `url`, `size` e `mmh3` della favicon letta |
| uscita `result` | `fingerprintresult` | `url`, `final_url`, `status`, `requests`, `technologies`, `findings`, `ruleset`, `warnings`, `error`, `incomplete` |
| uscita `findings` | `findings` | Finding `web-technology` ed `eol-software` |
| uscita `responses` | `httpresponse` | La pagina analizzata, solo con `emit_responses`; stessa porta di `web-crawl`, da dare a `detect` |

Se la pagina non risponde (rete, TLS, blocco di netguard) il nodo **non**
fallisce: `result` riporta `error` e l'uscita `findings` non viene emessa, per
non far chiudere all'host i finding del run precedente. Lo stesso se la
verifica EOL di un prodotto non ha avuto risposta e il prodotto non è nella
tabella embedded (`result.incomplete`): i suoi `eol-software` risulterebbero
risolti. Un prodotto sconosciuto a endoflife.date, o una versione che non
corrisponde a nessun ciclo, è invece un esito stabile e diventa un avviso.

La UI è una tabella con le colonne `name`, `version`, `categories`,
`confidence`, `cpe`, `eol`.

## Finding

Asset: l'origine della pagina finale, `schema://host[:porta]`, come gli altri
plugin HTTP. `Port` e `Protocol` sono quelli dell'origine.

| Kind | Key | Gravità | Significato |
|---|---|---|---|
| `web-technology` | nome della tecnologia (`nginx`, `wordpress`, `jquery`, `cloudflare`) | `info` | Tecnologia riconosciuta. Titolo con l'etichetta e la versione; in evidence `version`, `categories`, `confidence`, `sources`, `cpe`, `ruleset` |
| `eol-software` | `<prodotto>/<ciclo>` di endoflife.date (`nginx/1.18`, `php/7.4`, `jquery/1`) | `medium` | Versione in un ciclo fuori supporto |
| `eol-software` | come sopra | `high` | Fuori supporto da più di un anno |

L'evidence di `eol-software` ha `product`, `cycle`, `version`, `eol_date`,
`days_past_eol`, `extended_only` (il ciclo ha ancora un supporto esteso a
pagamento), `latest`, `eol_source` (`rete`, `cache` o `snapshot`),
`confidence` e `cpe`.

La chiave di `web-technology` non contiene la versione: un aggiornamento
rende il finding «cambiato» (il titolo cambia), non nuovo. Quella di
`eol-software` contiene il ciclo: passare da PHP 7.4 a 8.3 risolve
`php/7.4`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### CVE delle tecnologie web di un sito

```json
{"url": "https://www.example.com/"}
```

web-fingerprint riconosce server, CMS e librerie con la versione e passa i
CPE sull'uscita `services` a [cve-lookup](cve-lookup.md);
[kev-check](kev-check.md) ed [epss-score](epss-score.md) segnalano le CVE
sfruttate e probabili, [risk-score](risk-score.md) le ordina per asset.

```
web-fingerprint ──services──▶ cve-lookup ──findings──▶ kev-check ──▶ epss-score ──▶ risk-score
```

### Software fuori supporto su tutto il sito

```json
{"eol_offline": true, "max_scripts": 5}
```

[web-crawl](web-crawl.md) manda una pagina per giro; web-fingerprint
riconosce le tecnologie di ognuna e, con la tabella embedded senza rete,
emette `eol-software` per le versioni scadute.
[finding-filter](finding-filter.md) toglie le eccezioni accettate e
[jira-ticket](jira-ticket.md) apre un ticket per ciascuna.

```
web-crawl ──page──▶ web-fingerprint ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Solo le tecnologie certe, per l'inventario

```json
{"url": "https://portale.example.com/", "min_confidence": 80, "favicon": false}
```

Con `min_confidence` 80 restano solo le tecnologie dichiarate da un header,
da un meta generator o dall'intestazione di un bundle.
[compliance-map](compliance-map.md) riporta `web-technology` ed
`eol-software` ai controlli di inventario del software e di software
supportato.

```
web-fingerprint ──findings──▶ compliance-map ──▶ markdown-report
```

### Pannello interno con certificato aziendale

```json
{"url": "https://192.0.2.40:8443/", "insecure_tls": true, "timeout_ms": 10000}
```

Su un pannello con un certificato non verificabile `insecure_tls` permette
di leggerne header e HTML; un Jenkins o un Grafana fuori supporto diventa un
`eol-software`, che [remediation-advisor](remediation-advisor.md) trasforma
in un'azione di aggiornamento e `notify` invia.

```
web-fingerprint ──findings──▶ remediation-advisor ──report──▶ notify
```

### Da WordPress a nuclei

Non è un esempio del manifest: `filter` sull'uscita `technologies` (dove
`name` è `wordpress`) fa partire [nuclei-scan](nuclei-scan.md) con i soli
template `wordpress` sui siti che lo usano.

```
web-fingerprint ──technologies──▶ filter ──▶ nuclei-scan (tags: wordpress)
```

## Limiti

- Una sola pagina per esecuzione: per un sito intero va messo dietro a
  [web-crawl](web-crawl.md).
- Niente JavaScript eseguito: le tecnologie che si rivelano solo a runtime
  nel browser non si vedono.
- Le versioni vengono da quello che il sito dichiara: un server che toglie
  le versioni dagli header (buona pratica) dà meno CPE con versione, e meno
  CVE. Un proxy davanti al server può mostrare la propria tecnologia al posto
  di quella dell'applicazione.
- I CPE sono quelli della tabella: le tecnologie senza un CPE certo (Joomla,
  Magento, Laravel, Angular...) non vanno a cve-lookup, ma hanno comunque
  `web-technology` ed eventualmente `eol-software`.
- Gli hash di favicon noti nella tabella sono pochi (Jenkins, GitLab, Spring
  Boot): l'mmh3 in uscita serve soprattutto per cercarlo su Shodan.
- endoflife.date (API v1) è in beta: la tabella embedded copre i prodotti
  che i plugin cercano; un prodotto fuori tabella con la fonte giù non ha
  esito.

## Sicurezza

- Poche GET: la pagina, al più `max_scripts` script e la favicon dello stesso
  host. Tutte, redirect compresi, passano da `netguard`; i redirect verso un
  altro host non si seguono.
- Le credenziali, la query e il frammento della URL si scartano. Dei cookie
  si legge solo il nome.
- La verifica EOL contatta solo endoflife.date (o nessuno con `eol_offline`),
  e ci manda solo il nome del prodotto, mai l'host analizzato.
- `insecure_tls` disattiva la verifica del certificato: usarlo solo per
  servizi noti.

## Plugin collegati

- [web-crawl](web-crawl.md): per analizzare ogni pagina di un sito.
- [cve-lookup](cve-lookup.md), [kev-check](kev-check.md),
  [epss-score](epss-score.md), [exploit-intel](exploit-intel.md),
  [risk-score](risk-score.md): la catena CVE sull'uscita `services`.
- [banner-grab](banner-grab.md) e [nmap-scan](nmap-scan.md): lo stesso per i
  servizi non HTTP.
- [http-headers](http-headers.md): segnala le versioni rivelate negli header.
- [nuclei-scan](nuclei-scan.md): template mirati sulle tecnologie trovate.
- [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md), [jira-ticket](jira-ticket.md).
