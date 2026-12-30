# asn-lookup

Categoria `scan`, binario `asn-lookup` (`plugins/asnlookup`), runtime
subprocess. Non richiede comandi di sistema né chiavi API: basta un rootfs base
con i certificati CA, perché RIPEstat è in https.

## Cosa fa

Arricchisce gli asset con **ASN, holder, prefisso annunciato e paese**, dalla
[RIPEstat Data API](https://stat.ripe.net/docs/data-api/), che copre tutti i
RIR. Per ogni IP pubblico:

| Data call | Cosa dà |
|---|---|
| `network-info` | ASN di origine e prefisso che copre l'IP |
| `as-overview` | holder dell'AS (in memoria per 24 ore) |
| `rir-stats-country` | paese di registrazione presso il RIR (default) |
| `maxmind-geo-lite` | paese di geolocalizzazione, con `country_source: geo` |

Le richieste portano `sourceapp=checkmate`, come chiede RIPEstat.

I nomi vengono risolti (fino a 4 IP ciascuno, 5 secondi per nome) se
`resolve_hostnames` è attivo, come di default. Gli IP non pubblici (reti
private, loopback, CGNAT, link-local) non vengono mandati a RIPEstat: la riga
ha `status: not-public`.

L'uscita principale è la tabella `result`. I finding ci sono solo con la
regola "paese o ASN inatteso" (`allowed_countries`, `allowed_asns`).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `allowed_countries` | lista di stringhe | — | Codici ISO 3166-1 a due lettere (`IT`, `DE`), maiuscole o minuscole. Vuoto = nessuna regola sul paese |
| `allowed_asns` | lista di interi | — | es. `[3269, 12874]`, 1–4294967295. Vuoto = nessuna regola sull'ASN |
| `country_source` | `rir` \| `geo` | `rir` | Paese di registrazione o di geolocalizzazione |
| `resolve_hostnames` | booleano | true | Per i nomi, controlla fino a 4 loro IP. Spento, i nomi vengono saltati (`summary.skipped`) |
| `severity` | `info` \| `low` \| `medium` \| `high` | `medium` | Gravità dei finding |
| `max_assets` | intero | 50 | 1–500. Oltre, errore |
| `timeout_ms` | intero | 120000 | Dell'intera esecuzione, massimo 120000 |

Massimo 500 paesi e 500 ASN. Campi sconosciuti e valori fuori scala vengono
rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `assets` | `any` | IP o nomi, nelle forme di [dnsbl-check](dnsbl-check.md#ingresso) |
| ingresso `findings` | `findings` | Finding da cui prendere gli asset. Passano a valle invariati |
| uscita `result` | `any` | Una riga per asset e IP: `asset`, `ip`, `asn` (`AS3333`, più ASN separati da spazio), `holder`, `prefix`, `country`, `status`, `reason` |
| uscita `findings` | `findings` | I finding in ingresso più i finding `exposure`. Assente se una richiesta è fallita |
| uscita `matched` | `findings` | Solo i finding `exposure`, emessa solo se ce n'è almeno uno |
| uscita `unchecked` | `findings` | I finding in ingresso invariati, solo quando `findings` manca |
| uscita `summary` | `any` | `assets`, `invalid`, `skipped`, `requests`, `rule`, `unexpected`, `source_ok`, `warnings` |

Serve almeno uno dei due ingressi.

Valori di `status`: `ok`, `unexpected` (fuori regola), `unknown-country`
(regola sul paese ma paese ignoto), `not-public`, `nxdomain`, `dns-error`,
`error`.

La UI è una tabella con le colonne `asset`, `ip`, `asn`, `holder`, `prefix`,
`country`, `status`.

## Finding

Solo se è configurata almeno una regola. Asset: l'asset (IP o nome).

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `exposure` | `geo/asn` | `severity` della config (default `medium`) | Almeno un IP dell'asset è in un paese non ammesso, annunciato da un ASN non ammesso o da nessun ASN |

- `title`: `<asset> fuori dai paesi o dagli ASN attesi`;
- `detail`: gli IP fuori regola con il motivo (`paese CN non ammesso`, `ASN
  AS64500 non ammesso`, `nessun ASN annuncia l'indirizzo`);
- `evidence`: `networks` (per IP: `ip`, `asn`, `holder`, `prefix`,
  `country`, `reason`) e `allowed` (la regola).

Un asset con più IP fuori regola dà un solo finding. Un IP con paese ignoto
non viola la regola sul paese (`status: unknown-country`).

Togliere la regola chiude i finding `exposure` aperti al run successivo: il
controllo è fatto e non trova nulla.

I finding in ingresso passano invariati. Le regole del passaggio sono in
[kev-check: Passaggio dei finding e proprietà](kev-check.md#passaggio-dei-finding-e-proprietà).

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Chi ospita i miei indirizzi pubblici

```json
{"max_assets": 100}
```

Un inventario: un nodo [csv](../PLUGINS.md) in modo `table`, con una colonna
`host`, passa l'intero elenco sulla porta `assets` in un colpo solo. La
tabella mostra per ogni asset e IP l'ASN, l'intestatario della rete, il
prefisso e il paese. Senza regole non nasce alcun finding.

```
csv (mode: table, colonna host) ──out──▶ asn-lookup (assets)
```

### Avviso per server fuori dall'Europa

```json
{"allowed_countries": ["IT", "DE", "FR", "NL", "IE"], "country_source": "geo", "severity": "high"}
```

[subdomain-enum](subdomain-enum.md) manda un sottodominio alla volta;
`asn-lookup` lo risolve e controlla dove sono geolocalizzati i suoi IP. Un IP
fuori dai paesi ammessi apre un finding `exposure` `high`, che esce anche
sulla porta `matched`: quella porta emette solo se c'è qualcosa, quindi
`notify` gira solo quando serve.

```
subdomain-enum ──subdomain──▶ asn-lookup ──matched──▶ notify (porta findings)
```

Con `geo` conta dove sta il server; con il default `rir` conterebbe dove è
registrato il blocco di indirizzi (vedi Limiti).

### Solo le reti dei fornitori autorizzati

```json
{"allowed_asns": [64500, 64501], "severity": "medium"}
```

Gli asset arrivano dai finding di [nmap-scan](nmap-scan.md) sulla porta
`findings`: ogni IP deve essere annunciato da uno degli ASN dei fornitori con
cui c'è un contratto. I finding della scansione passano invariati, con in più
gli `exposure` per gli host su reti inattese, e
[markdown-report](markdown-report.md) ne fa un report unico.

```
nmap-scan ──findings──▶ asn-lookup ──findings──▶ markdown-report
```

## Limiti

- Il paese RIR è quello della registrazione del blocco, non dove sta il
  server: un blocco registrato in Irlanda può essere usato ovunque. `geo`
  usa la geolocalizzazione MaxMind GeoLite, più vicina alla posizione fisica
  ma meno affidabile per i blocchi anycast e dei cloud.
- Un IP senza ASN (non annunciato) con una regola sugli ASN viola la regola.
- RIPEstat chiede di non superare 8 richieste contemporanee. Il plugin le fa
  una alla volta, al massimo 4 al secondo, condivise fra le esecuzioni. Ogni
  IP costa 2 richieste, più una per ASN non in cache: 50 asset richiedono
  almeno 25 secondi. Risposte di al massimo 1 MiB.
- Se una richiesta fallisce il controllo è incompleto: `findings` manca e i
  finding in ingresso escono su `unchecked`.
- La forma esatta delle risposte `rir-stats-country` e `maxmind-geo-lite` è
  stata verificata solo sulla documentazione: i test usano un server finto.

## Sicurezza

- Al bersaglio non arriva traffico: a RIPEstat va solo l'IP, e mai un IP non
  pubblico.
- Le richieste HTTP e le query DNS passano da `netguard`: metadata cloud e
  link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1`. I redirect verso un altro host sono rifiutati.
- `ASN_LOOKUP_RIPESTAT_URL` sostituisce la base dell'API. Esiste per i test e
  non è nella config del nodo, così chi modifica un workflow non può
  dirottare le richieste.

## Plugin collegati

- [dnsbl-check](dnsbl-check.md), [threat-intel](threat-intel.md),
  [shodan-host](shodan-host.md): reputazione ed esposizione degli stessi
  asset, con gli stessi ingressi.
- [subdomain-enum](subdomain-enum.md): per scoprire gli asset da controllare.
- [risk-score](risk-score.md), [markdown-report](markdown-report.md): per
  ordinare i finding e farne un report.
