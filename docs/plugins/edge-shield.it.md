# edge-shield

Categoria `scan`, binario `edge-shield` (`plugins/edgeshield`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base.

Dice quali nomi stanno dietro una **CDN o un WAF** e quali no, e verifica se
l'**origine** di un nome protetto risponde anche direttamente, saltando
l'edge e le sue regole. Le uscite `protected` e `unprotected` separano i
nomi, così gli scanner pesanti girano solo dove una vulnerabilità è davvero
raggiungibile.

Nessuna tecnica di bypass: solo una GET `/` con il nome del sito, senza
credenziali, senza header falsificati, senza seguire redirect.

## Cosa fa

Per ogni nome (al massimo `max_hosts`):

1. **DNS.** CNAME e indirizzi A/AAAA (al massimo 16) con il resolver di Go,
   le cui connessioni passano da netguard. Un `NXDOMAIN` è `nxdomain` e non
   produce finding.
2. **Riconoscimento**, da tre segnali indipendenti:
   - **CNAME** verso un dominio del provider;
   - **intervalli IP**: Cloudflare, Fastly, CloudFront (servizio
     `CLOUDFRONT` di AWS) e Azure Front Door (servizio `AzureFrontDoor` dei
     ServiceTags, solo se scaricati) da [plugins/cloudranges](../PLUGINS.md),
     Imperva dalla sua API pubblica (`POST
     https://my.imperva.com/api/integration/v1/ips`, senza chiave; cache di
     24 ore, e uno snapshot incorporato se l'API non risponde);
   - **header** della risposta a una GET `/` sul primo indirizzo.

   | Provider | WAF | CNAME | Intervalli | Header |
   |---|---|---|---|---|
   | Cloudflare | sì | `cdn.cloudflare.net` | sì | `cf-ray`, `server: cloudflare` |
   | Akamai | sì | `edgekey.net`, `edgesuite.net`, `akamaiedge.net`, `akamaized.net`, `akamaihd.net`, `akamai.net` | no | `server: AkamaiGHost`, `x-akamai-transformed`, `akamai-grn` |
   | Imperva (Incapsula) | sì | `incapdns.net`, `impervadns.net` | sì | `x-iinfo`, `x-cdn: Incapsula/Imperva` |
   | Sucuri | sì | `sucuridns.com` | no | `x-sucuri-id`, `server: Sucuri` |
   | Fastly | no | `fastly.net`, `fastlylb.net` | sì | `x-fastly-request-id`, `fastly-debug-digest` |
   | Amazon CloudFront | no | `cloudfront.net` | sì | `x-amz-cf-id`, `x-amz-cf-pop` |
   | Azure Front Door | no | `azurefd.net`, `azureedge.net`, `t-msedge.net` | sì | `x-azure-ref` |
   | Bunny CDN | no | `b-cdn.net` | no | `server: BunnyCDN`, `cdn-requestid` |

   "WAF" vuol dire che il prodotto nasce come WAF o lo include di serie: per
   gli altri il WAF è un'opzione che da fuori non si vede.
3. **Stato.** Un nome con almeno un segnale è `protected`; senza segnali e
   con una risposta è `unprotected`; senza segnali e senza risposta è
   `unreachable` (niente header da leggere, nessun finding).
4. **Origini** (`origin_check`, default acceso). Gli IP candidati arrivano
   dalla porta `origins` (per esempio gli asset di
   [cloud-inventory](cloud-inventory.md)) e da `origins` in config. Per ogni
   nome `protected` che ha risposto e ogni IP candidato che non è già un suo
   indirizzo e non è negli intervalli di un provider, una GET `/` all'IP con
   lo **SNI e l'Host del nome**, poi il confronto con la risposta dell'edge:

   | Segnale | Significato |
   |---|---|
   | `body_match` | Stessa impronta del body normalizzato (minuscole, senza spazi, numeri e token di 24 o più caratteri: nonce, CSRF, id di sessione) |
   | `title_match` | Stesso `<title>` |
   | `location_match` | Entrambi redirect verso la stessa Location (schema, host e path) |
   | `cert_matches_host` | Il certificato dell'origine è valido per il nome (fiducia della catena non richiesta) |
   | `spki_match` | Stessa chiave pubblica del certificato dell'edge |

   L'origine serve **lo stesso sito** (`bypass`) se il body coincide, oppure
   (solo in https) se titolo o Location coincidono e il certificato è valido
   per il nome o ha la stessa chiave dell'edge; uno status `5xx` non conta.
   Altrimenti l'esito è `different`; una connessione che non si apre è
   `unreachable`, un handshake fallito `tls-error`, un IP di un provider
   `edge`.

Le prove di origine sono al massimo `max_probes` per esecuzione, in parallelo
fino a `concurrency`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `hosts` | lista di testi | — | Nomi da esaminare (al massimo 500). Vuoto = dalla porta `hosts` |
| `host_path` | testo | — | Campo da cui leggere i nomi se in ingresso arrivano oggetti |
| `origins` | lista di testi | — | IP candidati come origine, in più a quelli della porta `origins` (al massimo 256) |
| `scheme` | testo | `https` | `https` o `http` |
| `port` | intero | 443 (80 con http) | Porta del sito, per l'edge e per le origini |
| `origin_check` | booleano | true | Prova le origini |
| `ranges_offline` | booleano | false | Usa solo lo snapshot di cloudranges e quello di Imperva |
| `max_hosts` | intero | 100 | Nomi per esecuzione (1–500) |
| `max_origins` | intero | 64 | IP candidati (1–256) |
| `max_probes` | intero | 500 | Prove nome-IP (1–2000) |
| `concurrency` | intero | 4 | Richieste in parallelo (1–16) |
| `request_timeout_ms` | intero | 8000 | Per richiesta, massimo 30000 |
| `timeout_ms` | intero | 180000 | Intera esecuzione, massimo 600000 |

Campi sconosciuti, IP non validi in `origins`, IP in `hosts` (senza un nome
non c'è SNI né Host da confrontare), schema o porta non validi e tetti fuori
scala sono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `hosts` | `any` | Un nome, una lista, URL (se ne prende l'host), oggetti, finding `subdomain` di [subdomain-enum](subdomain-enum.md). Gli IP e i nomi non validi si ignorano; `*.` iniziale tolto |
| ingresso `origins` | `any` | IP candidati: qualunque stringa che è un IP, anche dentro liste e oggetti (fino a 5 livelli, 20000 valori). Quelli che netguard non ammette si scartano con un avviso |
| uscita `result` | `edgeshieldresult` | `hosts` (per nome `host`, `state`, `cname`, `addresses`, `edge_addresses`, `direct_addresses`, `providers` con `signals`, `edge_response` con status, server, titolo, Location, impronta e SPKI, `origins` con esito e segnali), `origins`, `probes`, `protected`, `unprotected`, `warnings`, `findings`, `incomplete` |
| uscita `protected` | `any` | I nomi `protected`: `host`, `providers`, `waf` |
| uscita `unprotected` | `any` | I nomi `unprotected`, come lista di stringhe. **Emessa solo se non vuota**: il ramo a valle non parte se tutti i nomi sono protetti |
| uscita `findings` | `findings` | Finding `edge-exposure` |

La UI è una tabella con le colonne `host`, `check`, `target`, `outcome`,
`severity`, `detail`.

**Quando l'uscita `findings` non c'è.** Se una risoluzione DNS fallisce per
un motivo diverso da `NXDOMAIN`, se i nomi superano `max_hosts`, gli IP
candidati `max_origins` o le prove `max_probes`, o se il tempo scade: i
finding del run precedente restano aperti, e `result.incomplete` dice perché.
Un nome che non risponde (`unreachable`) e un'origine che non risponde sono
esiti, non errori.

## Finding

Kind `edge-exposure`. Asset: il nome esaminato. Porta e protocollo `tcp`
quelli di `port`.

| Key | Severità | Significato |
|---|---|---|
| `origin-bypass/<ip>` | `high` | L'IP serve lo stesso sito saltando un WAF (Cloudflare, Akamai, Imperva, Sucuri). Evidence: `ip`, `providers`, `status`, `edge_status`, `body_match`, `title_match`, `location_match`, `cert_matches_host`, `spki_match` |
| `origin-bypass/<ip>` | `medium` | Come sopra, dietro una CDN senza WAF di serie |
| `mixed-edge/<provider>` | `medium` | Il nome è del provider (che pubblica i suoi intervalli) ma risolve anche su indirizzi fuori: chi li riceve arriva direttamente al server. Evidence: `provider`, `edge_addresses`, `direct_addresses`, `signals` |
| `no-waf` | `low` | Nome raggiungibile senza CDN né WAF riconosciuti. Evidence: `addresses`, `cname`, `server` |

Per Akamai, Sucuri e Bunny, che non pubblicano gli intervalli, `mixed-edge`
non si valuta.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Scansione pesante solo sui sottodomini senza protezione

```json
{"origin_check": false}
```

[subdomain-enum](subdomain-enum.md) con `iterate` spento passa tutti i nomi;
edge-shield li divide e la porta `unprotected` passa a
[split](split.md) i soli nomi senza CDN né WAF: [nuclei-scan](nuclei-scan.md)
gira una volta per ciascuno. Se sono tutti protetti il ramo non parte.

```
subdomain-enum ──subdomains──▶ edge-shield ──unprotected──▶ split ──▶ nuclei-scan ──▶ notify
```

### Origini cloud raggiungibili saltando il WAF

```json
{"hosts": ["www.example.com", "shop.example.com"], "concurrency": 2}
```

[cloud-inventory](cloud-inventory.md) con `iterate` spento manda tutti gli
asset pubblici (uscita `assets`) alla porta `origins`: ogni IP si prova con lo
SNI e l'Host dei due siti. Un `origin-bypass` high finisce in
[finding-correlate](finding-correlate.md) con le CVE dello stesso server, e
[risk-score](risk-score.md) lo mette in cima.

```
cloud-inventory ──assets──▶ edge-shield.origins ──findings──▶ finding-correlate ──▶ risk-score
```

### IP di origine noti, sito su porta non standard

```json
{"hosts": ["portal.example.com"], "origins": ["198.51.100.20", "198.51.100.21"], "port": 8443, "ranges_offline": true}
```

Gli IP dei server di origine si conoscono già. Il sito risponde sulla 8443;
gli elenchi dei provider si leggono dallo snapshot incorporato, senza
scaricarli. [jira-ticket](jira-ticket.md) apre un ticket per ogni bypass.

## Limiti

- Gli header si leggono da una sola risposta, quella del primo indirizzo: un
  provider configurato per non mostrarsi (header tolti, CNAME diretto a un
  IP dedicato) può sfuggire. Un CDN non in catalogo risulta `unprotected`.
- La presenza di un WAF di serie non dice che le sue regole siano attive:
  `waf` descrive il prodotto, non la configurazione.
- Il confronto dell'origine è un'euristica: un'applicazione che cambia
  molto fra due richieste (contenuti personalizzati, A/B test) può non
  coincidere, un'origine che serve una pagina di manutenzione con lo stesso
  titolo e un certificato valido coincide. Le evidenze dicono quali segnali
  hanno deciso.
- Gli IP candidati non si scoprono: arrivano dall'inventario o dalla config.
  La ricerca dell'origine su archivi DNS, certificati o motori di scansione di
  Internet è fuori dallo scopo (e dai termini d'uso di molte fonti).
- Azure Front Door si riconosce dagli intervalli solo se i ServiceTags sono
  stati scaricati: lo snapshot di cloudranges tiene solo i tag regionali.
- Lo snapshot di Imperva è quello pubblicato a novembre 2026: con l'API
  irraggiungibile, intervalli più recenti non si vedono.

## Sicurezza

- Tutte le connessioni (edge, origini, API di Imperva, elenchi di
  cloudranges) e le query DNS passano da netguard; gli IP candidati che
  netguard non ammette si scartano prima di provarli.
- Una sola GET `/` per nome e per origine, senza cookie, credenziali né
  header diversi da quelli di un browser; nessun redirect seguito, corpo
  letto al massimo per 256 KiB, header per 64 KiB.
- La Location in evidence è ridotta a schema, host e path: la query può
  portare token.
- La URL dell'API di Imperva si sostituisce solo con
  `EDGESHIELD_IMPERVA_URL`, che esiste per i test; gli intervalli scaricati
  sono validati (niente prefissi più larghi di /12 in IPv4 e /24 in IPv6,
  al massimo 500).

## Plugin collegati

- [subdomain-enum](subdomain-enum.md), [surface-scope](surface-scope.md):
  da dove arrivano i nomi.
- [cloud-inventory](cloud-inventory.md): gli IP candidati come origine.
- [nuclei-scan](nuclei-scan.md), [web-fingerprint](web-fingerprint.md):
  da far girare sui nomi `unprotected`.
- [dangling-dns](dangling-dns.md): gli stessi elenchi cloudranges, per gli IP
  abbandonati.
- [finding-correlate](finding-correlate.md), [risk-score](risk-score.md).
