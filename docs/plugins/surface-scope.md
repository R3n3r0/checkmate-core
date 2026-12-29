# surface-scope

Categoria `inventory`, binario `surface-scope` (`plugins/surfacescope`),
runtime subprocess. Non richiede comandi di sistema né rete: basta un rootfs
base.

È il punto unico in cui la superficie esterna scoperta diventa un elenco di
bersagli. I nodi di discovery restano permissivi: crt.sh riporta anche i nomi
di fornitori e partner che compaiono negli stessi certificati, un IP cloud può
essere stato riassegnato a un altro cliente, una lista scritta a mano contiene
refusi. surface-scope li unisce, toglie i doppioni, tiene la provenienza di
ogni asset e applica lo **scope**: solo ciò che vi rientra arriva agli scanner
attivi, il resto finisce in `out_of_scope` e non viene mai toccato.

## Cosa fa

1. **Legge le fonti** dalle porte `sources`, `sources_b`, `sources_c` e
   `search`. Serve almeno una fra `sources` e `search`. `search` è di tipo
   `unscoped` e riceve solo i bersagli di
   [internet-search-discovery](internet-search-discovery.md) (Shodan, Censys),
   che l'host non lascia collegare a nessun'altra porta: possono essere di
   terzi, e da qui passa solo ciò che è nello scope. Ogni
   porta accetta qualunque forma: una stringa (anche con più valori separati da
   spazi, virgole o a capo), una lista, una lista di liste (da `collect`), un
   oggetto di `merge` o l'uscita intera di un nodo. Da un oggetto si prende il
   primo campo fra `url`, `host`, `hostname`, `fqdn`, `name`, `domain`,
   `address`, `ip`, `asset` (le righe di subdomain-enum e cloud-inventory);
   da un finding l'`asset`, e per i finding `subdomain` anche la `key`, che è
   il sottodominio. Gli oggetti senza questi campi si visitano per chiave, in
   ordine alfabetico, fino a 8 livelli.
2. **Normalizza.** I nomi in minuscolo, senza punto finale e senza il `*.`
   dei certificati wildcard, gli IDN in punycode; gli IP in forma canonica
   (`::ffff:203.0.113.9` diventa `203.0.113.9`); le URL solo `http` e `https`,
   ridotte a `schema://host[:porta]/percorso` senza credenziali, query e
   frammento (possono contenere token), senza le porte di default. Una URL
   porta con sé anche il suo host. `host:porta` vale l'host. Le reti CIDR in
   ingresso non si espandono: sono contate e segnalate.
3. **Etichetta gli IP** con provider, servizio e regione dagli elenchi dei
   provider di [plugins/cloudranges](../PLUGINS.md#librerie-condivise), dal
   solo snapshot incorporato: il plugin non esce in rete.
4. **Applica lo scope.** Le esclusioni vincono sempre.

   | Tipo | Nello scope se | Fuori se |
   |---|---|---|
   | nome | è uno dei `domains` o un loro sottodominio (al confine di etichetta: `example.com` contiene `www.example.com`, non `badexample.com`) | corrisponde a `exclude` (nome esatto, o `*.dominio` per il dominio e i suoi sottodomini) |
   | IP | è in una delle `cidrs` | è in un CIDR o IP di `exclude`, o appartiene a un provider di `exclude_providers` |
   | URL | lo è il suo host | lo è il suo host |

   Un nome non si risolve: lo decidono solo `domains` ed `exclude`. Un IP lo
   decidono solo `cidrs`, `exclude` ed `exclude_providers`. Con uno scope fatto
   solo di CIDR, i nomi restano fuori (`no-domain-scope`).
5. **Confronta con l'inventario** dichiarato, se la porta `inventory` è
   collegata: ogni host nello scope che l'inventario non conosce è uno
   **shadow asset**.

Lo scope è obbligatorio: con `domains` e `cidrs` vuoti il nodo fallisce con un
errore, e nessun asset passa.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `domains` | lista di testi | — | Domini nello scope (suffissi), al massimo 200 |
| `cidrs` | lista di testi | — | Reti IPv4/IPv6 nello scope, al massimo 200, non più larghe di /8 (IPv4) e /16 (IPv6). Un IP singolo vale /32 o /128 |
| `exclude` | lista di testi | — | Nomi esatti, domini (`*.partner.example.com`), IP o CIDR esclusi, al massimo 500. Vincono sullo scope |
| `exclude_providers` | lista di testi | — | Provider i cui IP sono sempre fuori, anche se in `cidrs`: `aws`, `gcp`, `azure`, `cloudflare`, `fastly`, `oracle`. Tipicamente le CDN, con IP condivisi fra clienti |
| `labels` | oggetto | nome della porta | Nome della provenienza per porta (`sources`, `sources_b`, `sources_c`, `search`), es. `{"sources": "crt.sh", "sources_b": "aws"}`. Lettere, cifre, `.`, `_`, `:`, `-`, al massimo 40 caratteri |
| `derive_urls` | booleano | false | Aggiunge `https://<nome>` per i nomi nello scope arrivati senza URL (provenienza `derived`) |
| `iterate` | booleano | true | Un giro a valle per host sulla porta `host`; spento, i nodi a valle ricevono le liste intere |
| `max_items` | intero | 1000 | Host nello scope oltre i quali il nodo **fallisce** con un errore (1–1000, il tetto dei giri dell'engine) |
| `expected_inputs` | intero | 1 | Porte di discovery (`sources`, `sources_b`, `sources_c`, `search`) che devono arrivare perché i finding siano emessi (1–4) |
| `shadow_severity` | testo | `medium` | Gravità dei finding `shadow-asset`: `info`, `low`, `medium` o `high` |
| `cloud_labels` | booleano | true | Etichette cloud degli IP. Con `exclude_providers` le etichette servono comunque |

Campi sconosciuti, domini e CIDR non validi, reti troppo ampie, provider
sconosciuti ed etichette non valide sono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `sources` | `any` | Prima fonte di discovery (questa o `search`) |
| ingresso `sources_b`, `sources_c` | `any` | Altre fonti, senza bisogno di `merge` |
| ingresso `search` | `unscoped` | I bersagli di [internet-search-discovery](internet-search-discovery.md): l'unico ingresso a cui la sua uscita `candidates` si collega. Con `{"values": [...], "partial": true}` (ricerca fermata dal budget di crediti) gli host passano ma i finding `shadow-asset` non vengono emessi (`search_partial` nel sommario) |
| ingresso `inventory` | `inventory` | Inventario dichiarato: nomi, `*.domini`, IP, CIDR o URL, nelle stesse forme delle fonti (un `csv` in modo `table`, una CMDB letta con `http`) |
| uscita `host` | `host` | Un host nello scope per giro, con `iterate` attivo |
| uscita `hosts` | `any` | Gli host nello scope: prima i nomi in ordine alfabetico, poi gli IP |
| uscita `urls` | `any` | Le URL nello scope (al massimo 5000) |
| uscita `assets` | `any` | Gli asset nello scope: `value`, `type` (`name`, `ip`, `url`), `host`, `sources`, `cloud` (fino a 5 etichette), `in_inventory` |
| uscita `out_of_scope` | `any` | Gli asset fuori (al massimo 5000), con `reason`: `excluded`, `excluded-provider`, `outside-scope`, `no-domain-scope` |
| uscita `summary` | `any` | `in_scope`, `hosts`, `urls`, `out_of_scope`, `by_type`, `by_source`, `by_reason`, `inputs` arrivate, `values_read`, `discarded`, `networks_ignored`, `truncated`, `search_partial`, `scope`, `inventory`, `shadow_assets`, `cloud_sources`, `warnings` |
| uscita `findings` | `findings` | Finding `shadow-asset` |

Con `iterate` attivo l'engine consegna ai nodi a valle **solo** l'host del
giro sulla porta `host`: le altre uscite restano nel riepilogo del nodo. Per
mandare le URL a un nodo web, o le liste intere a un nodo che le accetta
(`subdomain-takeover`, `dangling-dns`), si spegne `iterate` e si usa `split`
dove serve un giro per elemento. Senza host nello scope non parte nessun giro.

**Il tetto.** Oltre `max_items` host nello scope il nodo fallisce invece di
troncare: scansionare a metà una superficie senza dire quale metà è peggio
che non scansionarla. Si restringe lo scope (o si spezza il workflow).

La UI è una tabella con le colonne `value`, `type`, `scope` (`in`/`out`),
`reason`, `sources`, `cloud`, `inventory` (`yes`/`no`), al massimo 2000 righe.

## Finding

Kind `shadow-asset`, uno per host nello scope assente dall'inventario. Asset:
il nome o l'IP stesso. Key: `name/<fqdn>` o `ip/<indirizzo>`.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `shadow-asset` | `name/<fqdn>` | `shadow_severity` (`medium`) | Nome nello scope trovato dalla discovery e assente dall'inventario. Evidence: `sources`, `type` |
| `shadow-asset` | `ip/<indirizzo>` | `shadow_severity` (`medium`) | IP nello scope assente dall'inventario. Evidence: `sources`, `type`, `cloud` |

Un nome è nell'inventario se c'è come nome esatto o sotto una voce
`*.dominio`; un IP se c'è come IP o dentro una voce CIDR. Le URL non producono
finding: conta il loro host.

**Quando l'uscita `findings` non c'è.** surface-scope è l'unico proprietario
di `shadow-asset`, e un elenco vuoto chiude gli shadow asset aperti: per
questo i finding si emettono solo se il quadro è completo.

- Senza la porta `inventory` collegata non c'è nulla da giudicare: nessuna
  uscita `findings`.
- Se sono arrivate meno porte di discovery di `expected_inputs` (un ramo a
  monte non ha guardato), nessuna uscita `findings`, con un avviso.
- Oltre 20000 valori in ingresso, o oltre 50000 voci d'inventario, l'elenco è
  incompleto: nessuna uscita `findings`.

Quando un asset entra nell'inventario o sparisce dalla discovery il finding si
risolve; se cambia solo la provenienza cambiano le evidenze.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Dai sottodomini alle porte, solo nello scope

```json
{"domains": ["example.com", "example.org"], "exclude": ["*.partner.example.com", "legacy.example.com"], "labels": {"sources": "crt.sh"}}
```

[subdomain-enum](subdomain-enum.md) con `iterate` spento manda l'elenco intero
sulla porta `subdomains`, compresi i nomi di terzi che compaiono nei
certificati. surface-scope tiene `example.com` ed `example.org`, toglie i
sottodomini del partner e il vecchio sito, e manda a
[port-scan](port-scan.md) un host alla volta; [tls-check](tls-check.md) segue.

```
subdomain-enum ──subdomains──▶ surface-scope.sources ──host──▶ port-scan ──▶ tls-check
```

### Certificati e cloud insieme, senza CDN

```json
{"domains": ["example.com"], "cidrs": ["203.0.113.0/24", "2001:db8:100::/48"], "exclude_providers": ["cloudflare", "fastly"], "labels": {"sources": "crt.sh", "sources_b": "aws"}, "derive_urls": true, "iterate": false}
```

I nomi di subdomain-enum su `sources`, l'uscita `hosts` di
[cloud-inventory](cloud-inventory.md) (con `iterate` spento) su `sources_b`.
Lo scope tiene il dominio e le reti dell'azienda e scarta gli IP di
Cloudflare e Fastly anche se rientrano nei CIDR. `derive_urls` aggiunge
`https://<nome>` per ogni nome; `split` manda le URL una alla volta a
[http-headers](http-headers.md).

```
subdomain-enum ──subdomains──▶ surface-scope.sources
cloud-inventory ──hosts──────▶ surface-scope.sources_b ──urls──▶ split ──▶ http-headers
```

### Shadow asset rispetto all'inventario

```json
{"domains": ["example.com"], "expected_inputs": 1, "shadow_severity": "medium", "iterate": false}
```

Un [csv](csv.md) in modo `table` con l'inventario dichiarato (una colonna
`hostname` o `ip`, voci `*.example.com` o reti come `203.0.113.0/28`) sulla
porta `inventory`: ogni nome di subdomain-enum nello scope che l'inventario non
conosce diventa un finding `shadow-asset`. [finding-events](finding-events.md)
emette solo i nuovi, e `notify` li consegna.

```
subdomain-enum ──subdomains──▶ surface-scope.sources
csv(table) ──out─────────────▶ surface-scope.inventory ──findings──▶ … ──▶ finding-events ──new──▶ notify
```

### Risultati di Shodan o Censys solo nello scope

```json
{"domains": ["example.com"], "cidrs": ["203.0.113.0/24"], "labels": {"search": "shodan"}, "iterate": false}
```

[internet-search-discovery](internet-search-discovery.md) trova su Shodan gli
host che rispondono a una query (un'organizzazione, un certificato): possono
essere di terzi, e la sua uscita `candidates` è di tipo `unscoped`, che l'host
collega solo all'ingresso `search`. Lo scope tiene il dominio e la rete
dell'azienda, il resto finisce in `out_of_scope`; [split](split.md) manda gli
host a [port-scan](port-scan.md) uno alla volta.

```
internet-search-discovery ──candidates──▶ surface-scope.search ──hosts──▶ split ──▶ port-scan
```

## Limiti

- Niente risoluzione DNS: un nome nello scope che punta a un IP di terzi
  passa lo stesso (è il caso di un CNAME verso una CDN). Per i record
  abbandonati ci sono [subdomain-takeover](subdomain-takeover.md) e
  [dangling-dns](dangling-dns.md).
- Le reti CIDR in ingresso non si espandono in IP: si indicano in `cidrs`
  per lo scope e si passano direttamente agli scanner che le accettano.
- Con `iterate` attivo i nodi a valle ricevono solo `host`; le URL richiedono
  `iterate` spento.
- Le etichette cloud vengono dallo snapshot incorporato, aggiornato con il
  plugin: un prefisso assegnato dopo lo snapshot non ha etichetta, e
  `exclude_providers` non lo esclude.
- Tetti: 20000 valori letti dalle fonti, 50000 voci d'inventario, 5000 URL e
  5000 righe fuori scope riportate, 1000 host nello scope.

## Sicurezza

- Nessuna connessione di rete: il plugin lavora solo sui dati in ingresso e
  sullo snapshot di cloudranges.
- Lo scope si applica qui, in un punto solo; le esclusioni hanno la
  precedenza, e reti più larghe di /8 o /16 sono rifiutate, così uno scope
  sbagliato non porta gli scanner su "tutta Internet".
- Query, frammento e credenziali delle URL vengono tolti prima di riportarle.
- I testi in ingresso non sono fidati: solo nomi, IP e URL validi passano,
  il resto è contato come scartato.

## Plugin collegati

- [subdomain-enum](subdomain-enum.md), [cloud-inventory](cloud-inventory.md):
  le fonti di discovery tipiche; [internet-search-discovery](internet-search-discovery.md)
  per Shodan e Censys, sull'ingresso `search`.
- [port-scan](port-scan.md), [tls-check](tls-check.md),
  [http-headers](http-headers.md): gli scanner a valle dello scope.
- [subdomain-takeover](subdomain-takeover.md), [dangling-dns](dangling-dns.md):
  per i record DNS abbandonati.
- [finding-events](finding-events.md), [notify](notify.md): per essere
  avvisati solo dei nuovi shadow asset.
- [asset-meta-sync](asset-meta-sync.md): per portare nella pagina Asset
  proprietario e criticità dall'inventario.
