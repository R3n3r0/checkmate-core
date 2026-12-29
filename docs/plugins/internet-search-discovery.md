# internet-search-discovery

Categoria `inventory`, binario `internet-search-discovery`
(`plugins/internetsearch`), runtime subprocess. Non richiede comandi di
sistema; serve l'accesso HTTPS a `api.shodan.io` o `api.platform.censys.io` e
una chiave **del cliente** (BYOK) per il motore scelto.

## Cosa fa

Chiede a un motore di ricerca di Internet, [Shodan](https://www.shodan.io) o
[Censys Platform](https://platform.censys.io), gli host che rispondono a una o
più query: un'organizzazione, un certificato, un favicon, un titolo di pagina,
un ASN. È discovery **passiva**: il plugin parla solo con l'API del motore, mai
con gli host trovati, e non emette finding.

È stato promosso dal tier «Da valutare» della
[roadmap](../ROADMAP-PLUGINS.md#44-tier-da-valutare-rischio-costo-o-fonte-incerta)
alle tre condizioni scritte lì, che nel plugin sono regole e non consigli.

1. **BYOK.** Nessuno dei due motori ha un piano gratuito utilizzabile per la
   ricerca (Shodan per uso commerciale parte dal piano Freelancer, Censys dal
   piano Starter). La chiave è del cliente e si indica per nome di variabile
   d'ambiente: il plugin non ne ha una sua e senza `api_key_env` non parte.
2. **Budget di crediti per run.** `max_credits` è il numero massimo di
   richieste che possono consumare crediti in un'esecuzione. Raggiunto il
   budget la ricerca si ferma, lo dice nel sommario (`truncated`) e l'elenco
   raccolto fin lì esce comunque, marcato parziale: è la scelta dell'utente,
   non un errore, ma surface-scope non ne ricava `shadow-asset`.
   - **Shodan**: il saldo (`GET /api-info`) e il conteggio dei risultati
     (`GET /shodan/host/count`) sono gratuiti, e il plugin li usa prima di
     spendere: sa quante pagine servono e non chiede pagine che il piano non
     può pagare. Una pagina di `GET /shodan/host/search` (100 risultati) costa
     un credito se la query ha un filtro (`nome:valore`) o se non è la prima;
     la prima pagina di una query senza filtri è gratuita.
   - **Censys**: `POST /v3/global/search/query`, 100 risultati per pagina.
     Censys non ha un conteggio gratuito, e ogni pagina vale un credito nel
     budget (il consumo reale dipende dal contratto Censys).
   - `estimate_only` (solo Shodan) usa soltanto le chiamate gratuite: per ogni
     query dice quanti risultati ci sono e quanti crediti servirebbero
     (`credits_needed`), senza spenderne e senza emettere bersagli.
3. **Uscita solo verso surface-scope.** Ciò che una query attribuisce a
   un'organizzazione può essere di chiunque: un IP cloud riassegnato, un
   certificato condiviso da un fornitore, un omonimo. L'unica uscita con i
   bersagli, `candidates`, ha il tipo di porta **`unscoped`**, che l'host
   collega **solo** a un ingresso `unscoped`: non a una porta `any`, quindi non
   a `split`, `collect`, `filter` o a uno scanner. L'unico ingresso di quel
   tipo è `search` di [surface-scope](surface-scope.md), che applica lo scope e
   da cui escono solo i bersagli dell'azienda. Un workflow che collega
   `candidates` altrove viene rifiutato alla creazione.

Dalle risposte il plugin tiene gli IP pubblici e, con `include_hostnames`, i
nomi che il motore associa agli host (`hostnames` di Shodan, `dns.names` degli
host e `hostname` delle web property di Censys). Toglie i doppioni, scarta i
valori non validi e gli indirizzi non pubblici, e li ordina: prima i nomi, poi
gli IP.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `provider` | stringa | — | Obbligatorio: `shodan` o `censys` |
| `queries` | lista di stringhe | — | Obbligatoria, da 1 a 10 query nella sintassi del motore, ognuna al massimo 512 caratteri e senza caratteri di controllo. I doppioni si tolgono |
| `api_key_env` | stringa | — | Obbligatorio. Nome della variabile d'ambiente con la chiave Shodan o il personal access token di Censys |
| `org_id_env` | stringa | — | Solo Censys: nome della variabile con l'ID dell'organizzazione i cui crediti si usano (header `X-Organization-ID`) |
| `max_credits` | intero | 1 | 1–100. Richieste che possono consumare crediti, al massimo, per esecuzione |
| `max_results` | intero | 1000 | 1–10000. IP e nomi distinti raccolti, al massimo; raggiunto il tetto la ricerca si ferma |
| `include_hostnames` | booleano | true | Oltre agli IP, i nomi associati agli host |
| `estimate_only` | booleano | false | Solo Shodan: conta risultati e crediti necessari senza spenderne |
| `timeout_ms` | intero | 120000 | Massimo 120000, per l'intera esecuzione |

I valori oltre il massimo vengono rifiutati, non ridotti; i campi sconosciuti
pure. Le URL delle API non sono nella config del nodo: chi modifica un workflow
non deve poter mandare la chiave a un proprio server.

### Chiave

1. impostare la variabile sull'host, es. `SHODAN_API_KEY=…` (o
   `CENSYS_TOKEN=…` e `CENSYS_ORG_ID=…`);
2. autorizzarla: `PLUGIN_ENV_ALLOW=SHODAN_API_KEY`;
3. nel nodo, `api_key_env: SHODAN_API_KEY`.

Una chiave rifiutata (401, 403) o un piano senza crediti (402) fanno fallire
il nodo: senza chiave valida nessuna query si può fare.

## Ingressi e uscite

Il nodo non ha ingressi: le query sono quelle della config.

| Porta | Tipo | Contenuto |
|---|---|---|
| `candidates` | `unscoped` | Lista di stringhe: i nomi, poi gli IP. Si collega **solo** all'ingresso `search` di surface-scope. Lista vuota se le query non hanno risultati. Con il budget o `max_results` raggiunti è `{"values": [...], "partial": true}`. **Assente** se una richiesta è fallita (rete, 429, risposta non interpretabile, tempo esaurito) e con `estimate_only` |
| `summary` | `any` | `provider`, `queries` (per query: `total`, `read`, `pages_needed`, `credits_needed`, `pages`), `credits_budget`, `credits_spent`, `credits_needed` e, per Shodan, `credits_left` e `plan`; `ips`, `names`, `truncated`, `complete`, `candidates_emitted`, `warnings`. Nessun bersaglio |

La tabella della console (vista del nodo, non passata a valle) ha una riga per
risultato: `query`, `ip`, `port`, `transport`, `hostnames`, `org`, `product`,
`last_seen`, al massimo 2000 righe.

Perché `candidates` manca a una ricerca fallita: surface-scope, con un
inventario collegato, risolve gli `shadow-asset` che le fonti non riportano
più. Un elenco a metà li farebbe risolvere come se fossero spariti. Senza la
porta, la fonte `search` risulta non arrivata e la guardia `expected_inputs`
di surface-scope tiene aperti i finding. Un elenco fermato dal budget o da
`max_results` passa invece, con `partial: true`: surface-scope fa arrivare a
valle gli host nello scope ma non emette i finding (`search_partial` nel suo
sommario), perché gli host oltre il budget non sono spariti.

## Finding

Nessuno. I bersagli diventano finding solo più avanti, dopo lo scope: gli
`shadow-asset` di [surface-scope](surface-scope.md), le porte e i servizi
degli scanner a valle. L'esposizione di un singolo IP secondo Shodan la
riporta [shodan-host](shodan-host.md) (`internet-exposure`).

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Host dell'organizzazione su Shodan, nello scope

```json
{"provider": "shodan", "queries": ["org:\"Example S.p.A.\"", "ssl.cert.subject.cn:example.com"], "api_key_env": "SHODAN_API_KEY", "max_credits": 3}
```

Due query con filtro: ogni pagina costa un credito, e il budget ne ammette 3
per run. I risultati vanno su `search` di surface-scope, che tiene solo i
domini e le reti dell'azienda; solo quelli arrivano a
[port-scan](port-scan.md) e [tls-check](tls-check.md).

```
internet-search-discovery ──candidates──▶ surface-scope(search) ──host──▶ port-scan ──▶ tls-check
```

### Quanto costerebbe, senza spendere crediti

```json
{"provider": "shodan", "queries": ["http.favicon.hash:-1234567890", "org:\"Example S.p.A.\" port:3389"], "api_key_env": "SHODAN_API_KEY", "estimate_only": true}
```

Solo saldo e conteggi, gratuiti: il sommario dice per ogni query quanti
risultati ha e quanti crediti servirebbero per leggerli tutti. Nessun
bersaglio esce; [notify](notify.md) può mandare il sommario a chi decide il
budget.

```
internet-search-discovery ──summary──▶ notify
```

### Censys accanto ai certificati, verso lo stesso scope

```json
{"provider": "censys", "queries": ["host.dns.names: example.com"], "api_key_env": "CENSYS_TOKEN", "org_id_env": "CENSYS_ORG_ID", "max_credits": 5, "max_results": 2000}
```

Censys Platform con il token e l'organizzazione del cliente; al massimo 5
pagine. [subdomain-enum](subdomain-enum.md) porta i nomi dei certificati su
`sources`, Censys su `search`: surface-scope unisce le due fonti, e con un
inventario collegato (`expected_inputs: 2`) segnala gli shadow asset, di cui
[finding-events](finding-events.md) avvisa solo i nuovi.

```
subdomain-enum ───────────────────────────▶ surface-scope(sources)
internet-search-discovery ──candidates────▶ surface-scope(search) ──findings──▶ finding-events ──▶ notify
```

## Limiti

- I risultati sono quelli indicizzati dal motore, con il suo ritardo: un host
  esposto ieri può non esserci, uno spento da mesi può esserci ancora.
- Shodan legge al massimo 100 pagine per query, Censys segue il
  `next_page_token` finché c'è; `max_results` e `max_credits` fermano prima.
- Il costo di Censys dipende dal contratto: il budget conta le pagine, non i
  crediti reali.
- Il plugin non verifica che i risultati siano dell'organizzazione: lo fa lo
  scope di surface-scope, ed è il motivo del tipo `unscoped`.
- Una richiesta al secondo per motore, condivisa fra le esecuzioni.
- Le forme delle risposte sono quelle documentate dalle API
  (`/shodan/host/search`, `/v3/global/search/query` con `host_v1` e
  `web_property_v1`); i campi che il plugin non conosce sono ignorati.

`INTERNET_SEARCH_SHODAN_URL` e `INTERNET_SEARCH_CENSYS_URL` sostituiscono la
base delle API. Esistono per i test e non sono nella config del nodo.

## Sicurezza

- **Nessun contatto con i bersagli**: il plugin parla solo con l'API del
  motore. I bersagli arrivano agli scanner attivi solo dopo lo scope, e il
  tipo `unscoped` lo impone all'host, non alla buona volontà di chi disegna il
  workflow.
- La chiave si indica per **nome** di variabile, mai per valore: la config del
  nodo finisce in chiaro nel database e nello storico dei run. Va autorizzata
  in `PLUGIN_ENV_ALLOW`. Shodan la vuole nella query string: gli errori non
  riportano mai la URL; Censys la riceve nell'header `Authorization`.
- Le richieste passano da `netguard`; i redirect verso un altro host sono
  rifiutati (la chiave non li segue).
- Termini d'uso: le chiavi Shodan e Censys sono personali o
  dell'organizzazione che le ha comprate; usarle per conto di un altro cliente
  può violarne i termini. Per questo il plugin non ha una chiave sua.

## Plugin collegati

- [surface-scope](surface-scope.md): l'unico consumatore di `candidates`
  (ingresso `search`); applica lo scope e trova gli shadow asset.
- [subdomain-enum](subdomain-enum.md), [netblock-recon](netblock-recon.md),
  [cloud-inventory](cloud-inventory.md), [ct-monitor](ct-monitor.md): le altre
  fonti di discovery, gratuite, sulle altre porte di surface-scope.
- [shodan-host](shodan-host.md): cosa Shodan vede di un IP già nello scope,
  con finding `internet-exposure` e `cve`.
- [port-scan](port-scan.md), [web-crawl](web-crawl.md),
  [web-screenshot](web-screenshot.md): ciò che si fa dopo lo scope.
