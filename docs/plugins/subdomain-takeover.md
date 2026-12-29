# subdomain-takeover

Categoria `scan`, binario `subdomain-takeover` (`plugins/subtakeover`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base con
`/etc/resolv.conf`, oppure un `resolver` esplicito.

## Cosa fa

Cerca i sottodomini esposti a takeover: un record CNAME che punta a un
servizio esterno (un bucket S3, un sito GitHub Pages, un'app Heroku, una
Web App di Azure, un negozio Shopify...) da cui la risorsa è stata tolta.
Chiunque crei presso quel servizio una risorsa con lo stesso nome prende il
controllo del sottodominio: ci pubblica pagine, legge i cookie del dominio,
fa phishing con un indirizzo credibile.

Per ogni nome:

1. **Catena CNAME.** Il plugin interroga il resolver con query DNS costruite
   da sé (A, poi AAAA se serve) e segue i CNAME fino in fondo, al massimo 10
   nomi e 6 query. `net.Resolver` non basta: non dice dove finisce una
   catena che porta a un nome inesistente, che è proprio il caso da
   riconoscere. Una risposta troncata si ripete via TCP; una catena
   circolare o un rcode diverso da NOERROR/NXDOMAIN (SERVFAIL, REFUSED) è un
   errore.
2. **Servizio.** Il primo target della catena che corrisponde a un suffisso
   del catalogo dà il servizio.
3. **NXDOMAIN.** Se la catena finisce su un nome che non esiste:
   - per i servizi dove il nome si registra presso il servizio (Azure,
     Elastic Beanstalk) è già la conferma: `high`;
   - per gli altri servizi del catalogo, e per qualunque altro target, è un
     CNAME orfano: `medium`.
4. **GET di conferma.** Se il target esiste e il servizio ha una firma, una
   sola `GET /` al sottodominio (Host e SNI del sottodominio, connessione a
   uno degli indirizzi risolti con lo stesso resolver). La pagina che il
   servizio mostra per un nome non assegnato ("There isn't a GitHub Pages
   site here.", "NoSuchBucket", "No such app"...) conferma: `high`.

Un nome senza CNAME, o con un CNAME verso un target che esiste e non è nel
catalogo, non produce finding e non riceve nessuna GET.

**Il catalogo.** È in `plugins/subtakeover/fingerprints.json`, incorporato
nel binario: per ogni servizio l'id (la Key del finding), i suffissi CNAME
(con `*` come jolly: `s3-website*.amazonaws.com`), le firme della pagina, lo
status atteso e se basta il NXDOMAIN. Contiene 31 servizi, fra cui Amazon S3,
GitHub Pages, Heroku, Azure (Cloud Services, App Service, Traffic Manager,
Storage, CDN, API Management), Elastic Beanstalk, Shopify, Fastly, Netlify,
Zendesk, Ghost, Pantheon, Surge, Tumblr, WordPress.com, Read the Docs,
Bitbucket, ngrok, Kinsta. La fonte principale è
[can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz). Il
catalogo si aggiorna con una nuova versione del plugin, non dalla config; un
test ne verifica la forma.

**Solo osservazione.** Il plugin non crea, non registra e non rivendica nulla
presso nessun servizio: query DNS e al più una GET per nome, verso i nomi
che la config o il nodo a monte indicano.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `hosts` | lista di stringhe | — | Sottodomini da controllare (anche come URL: se ne prende l'host). Al massimo 1000. Un nome non valido, un IP o un nome senza punto sono un errore. Vuoto = dal nodo a monte |
| `host_path` | stringa | — | Campo da cui leggere i nomi se in ingresso arriva un oggetto |
| `resolver` | stringa | sistema | IP del resolver ricorsivo, porta facoltativa (`1.1.1.1`, `9.9.9.9:53`, `[2001:db8::53]:53`). Niente nomi. Vuoto = il primo `nameserver` di `/etc/resolv.conf` |
| `scheme` | stringa | `http` | Schema della GET di conferma: `http` o `https` |
| `http_check` | booleano | `true` | Spento, il plugin manda solo query DNS |
| `concurrency` | intero | 10 | Nomi controllati in parallelo, 1–50 |
| `max_hosts` | intero | 500 | Nomi per esecuzione, 1–1000 |
| `timeout_ms` | intero | 120000 | Dell'intera esecuzione, massimo 600000. Ogni query DNS ha al massimo 5 secondi, la GET 10 |

Campi sconosciuti e valori fuori scala vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `hosts` | `any` | Un nome, una stringa con più nomi separati da spazi o virgole, una lista di nomi, una lista di oggetti con `name`, `host` o `hostname` (l'uscita `subdomains` di [subdomain-enum](subdomain-enum.md)), o un oggetto con una lista `subdomains` o `hosts` |
| uscita `result` | `takeoverresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `subdomain-takeover` |

Con `subdomain-enum` si collega la porta `subdomain` (un nome per giro, con
`iterate` attivo) o la porta `subdomains` (tutti insieme, con `iterate:
false`) all'ingresso `hosts`. I valori in ingresso che non sono hostname si
scartano con un avviso; i doppioni si tolgono.

`result` contiene `hosts` (per ogni nome `host`, `cname_chain`, `service`,
`outcome`), `checked`, `vulnerable`, `findings`, `warnings`, ed
`errors`/`error` se qualcosa non ha risposto. `outcome` vale `vulnerable`
(confermato), `dangling` (CNAME orfano), `ok`, `no-cname` o `error`.

**Quando l'uscita `findings` non c'è.** Se anche un solo nome non ha
risposta (resolver irraggiungibile, SERVFAIL, timeout, GET di conferma
fallita), o se i nomi superano `max_hosts` e alcuni non vengono controllati,
il nodo non fallisce ma `findings` non viene emessa: con la lista parziale
l'host chiuderebbe i finding dei nomi non guardati come se fossero corretti.

La UI è una tabella con le colonne `host`, `cname`, `service`, `outcome`,
`severity`, `detail`.

## Finding

Kind sempre `subdomain-takeover`. Asset: il sottodominio controllato, in
minuscolo e senza punto finale. Key: l'id del servizio del catalogo
(`github-pages`, `aws-s3`, `azure-websites`...), oppure `dangling-cname` per
un NXDOMAIN fuori catalogo.

| Caso | Key | Severità |
|---|---|---|
| Servizio confermato dal NXDOMAIN (Azure, Elastic Beanstalk) | id del servizio | `high` |
| Servizio confermato dalla pagina della GET | id del servizio | `high` |
| Target di un servizio del catalogo che non esiste, senza conferma possibile | id del servizio | `medium` |
| Target fuori catalogo che non esiste | `dangling-cname` | `medium` |

Evidence: `cname_chain`, `nxdomain`, `service`, `confirmed_by`
(`nxdomain` o `http-fingerprint`) e, per la GET, `http_status`,
`fingerprint` (la firma trovata) e `scheme`. I riferimenti sono quelli del
servizio nel catalogo.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Takeover su tutti i sottodomini trovati nei certificati

```json
{"concurrency": 20, "max_hosts": 500}
```

[subdomain-enum](subdomain-enum.md) con `iterate: false` passa l'elenco
intero sulla porta `subdomains`; il plugin controlla fino a 500 nomi, 20 alla
volta, e [notify](notify.md) avvisa. Un finding `high` è un sottodominio che
chiunque può rivendicare oggi: va tolto il record DNS.

```
subdomain-enum (iterate: false) ──subdomains──▶ subdomain-takeover ──findings──▶ notify
```

### Nomi noti con un resolver scelto

```json
{"hosts": ["shop.example.com", "docs.example.com", "status.example.com"], "resolver": "9.9.9.9"}
```

Una lista fissa di sottodomini che puntano a servizi esterni, risolti con un
resolver pubblico invece di quello di sistema (utile se quello interno
risponde con zone diverse). [jira-ticket](jira-ticket.md) apre un ticket per
ogni record orfano.

```
subdomain-takeover ──findings──▶ jira-ticket
```

### Solo DNS, senza contattare i servizi

```json
{"hosts": ["app.example.com", "cdn.example.com"], "http_check": false}
```

Solo query DNS: si riconoscono i CNAME verso nomi inesistenti (Azure,
Elastic Beanstalk e ogni NXDOMAIN), ma non i servizi che si confermano solo
dalla pagina, come S3 o GitHub Pages. [risk-score](risk-score.md) e
[markdown-report](markdown-report.md) li mettono in ordine in un report.

```
subdomain-takeover ──findings──▶ risk-score ──findings──▶ markdown-report
```

## Limiti

- Solo CNAME: i takeover via record NS delegati a zone non più esistenti,
  via MX o via record A verso IP cloud rilasciati non vengono cercati.
- Un servizio fuori catalogo con il target ancora esistente non viene
  riconosciuto; uno fuori catalogo con NXDOMAIN è solo `medium`, da
  verificare a mano (il nome potrebbe non essere registrabile da terzi).
- Le firme cambiano quando i servizi cambiano le loro pagine: una firma
  vecchia dà un falso negativo. Alcuni servizi del catalogo hanno nel tempo
  aggiunto verifiche di proprietà del dominio che rendono il takeover
  impossibile anche con la pagina presente: un `high` va confermato prima di
  aprire un incidente.
- La GET non segue i redirect e non verifica il certificato: un servizio che
  mostra la pagina solo dopo un redirect (es. verso https) non viene
  confermato con `scheme: http`; provare `scheme: https`.
- Un resolver che riscrive i NXDOMAIN (pagine di ricerca dei provider) nasconde
  i CNAME orfani: usare un resolver che non lo fa.
- Basta un nome senza risposta perché l'uscita `findings` non venga emessa
  in quel run.

## Sicurezza

- Nessuna azione presso i servizi: niente registrazioni, niente creazione di
  risorse, niente login. Query DNS e al più una `GET /` senza parametri per
  nome, solo per i nomi su un servizio del catalogo che risolvono.
- Le connessioni al resolver e la GET passano da `netguard`: metadata cloud e
  link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1`. La GET va a un indirizzo risolto con lo stesso
  resolver, controllato da netguard prima della connect.
- Il resolver si indica solo come IP: niente nomi da risolvere con un altro
  resolver.
- Le risposte HTTP sono limitate a 64 KiB, gli header a 32 KiB; le risposte
  DNS al massimo del protocollo. Il `User-Agent` è fisso
  (`checkmate-subdomain-takeover/0.1`).

## Plugin collegati

- [subdomain-enum](subdomain-enum.md): i sottodomini da controllare.
- [dns-mail](dns-mail.md), [rdap-domain](rdap-domain.md): gli altri controlli
  DNS e di registrazione del dominio.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [jira-ticket](jira-ticket.md), [notify](notify.md): per trattare i finding a
  valle.
