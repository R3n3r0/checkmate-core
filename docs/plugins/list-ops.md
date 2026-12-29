# list-ops

Categoria `transform`, binario `listops` (`plugins/listops`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Lavora su una **lista intera in un colpo solo**, senza iterarla: la filtra,
ne prende alcune colonne, toglie i doppioni, la ordina, la taglia o la
conta. Si usa per ridurre una lista prima di [split](split.md) (meno giri,
meno tempo), dopo [collect](collect.md) o prima di un report.

Un'operazione per nodo:

| `op` | Cosa fa | Campi usati |
|---|---|---|
| `where` | Tiene gli elementi per cui la condizione è vera (come [filter](filter.md), ma elemento per elemento) | `key`, `cmp`, `value` |
| `select` | Prende solo alcuni campi di ogni elemento. Con una colonna sola esce una lista di valori semplici | `fields` |
| `dedup` | Toglie i doppioni, tiene il primo | `key` (facoltativo) |
| `sort` | Ordina: i numeri per valore, le gravità per rango, il resto come testo | `key` (facoltativo), `desc` |
| `reverse` | Inverte l'ordine | — |
| `slice` | Tiene gli elementi da `from` (compreso) a `to` (escluso) | `from`, `to` |
| `count` | Il numero di elementi | — |

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `op` | vedi sopra | — | Obbligatorio |
| `path` | testo | vuoto | Percorso della lista dentro il dato. Vuoto = il dato è la lista |
| `key` | testo | vuoto | Campo dell'elemento per `where`, `dedup`, `sort`. Vuoto = l'elemento intero |
| `cmp` | `exists` \| `not_empty` \| `equals` \| `contains` \| `gt` \| `gte` \| `lt` \| `lte` | `not_empty` | Condizione di `where`, come in [filter](filter.md#cosa-fa) |
| `value` | testo | — | Termine di confronto di `where`: per `gt`, `gte`, `lt`, `lte` un numero (`0.5`) o una gravità (`high`) |
| `fields` | oggetto | — | Per `select`: nome in uscita → percorso nell'elemento |
| `from` | intero | 0 | Per `slice` |
| `to` | intero | 0 = fino alla fine | Per `slice` |
| `desc` | booleano | false | Per `sort` |

Un'operazione sconosciuta o un dato che non è una lista fanno fallire il
nodo.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | La lista, o l'oggetto che la contiene (obbligatorio) |
| uscita `out` | any | La lista risultante, o il numero per `count` |

### Prima e dopo

`{"op": "where", "key": "version", "cmp": "not_empty"}` sui `services` di
`nmap-scan`:

```json
[{"port": 80, "service": "http", "product": "nginx", "version": "1.18.0"},
 {"port": 8080, "service": "http", "product": "nginx", "version": ""}]
```

```json
[{"port": 80, "service": "http", "product": "nginx", "version": "1.18.0"}]
```

`{"op": "select", "fields": {"host": "name"}}` sui `subdomains` di
`subdomain-enum`:

```json
[{"name": "www.example.com", "addresses": ["192.0.2.20"]}, {"name": "api.example.com"}]
```

```json
["www.example.com", "api.example.com"]
```

Con due colonne, per esempio `{"host": "name", "ip": "addresses.0"}`, esce
invece una lista di oggetti ridotti.

## Esempi

Cercare CVE solo dove la versione è nota:

```
nmap-scan ──services──▶ list-ops {"op": "where", "key": "version", "cmp": "not_empty"} ──out──▶ cve-lookup ──findings──▶ risk-score
```

I nomi dei sottodomini, un controllo TLS per nome:

```
subdomain-enum (iterate spento) ──subdomains──▶ list-ops {"op": "select", "fields": {"host": "name"}} ──▶ split ──▶ tls-check ──▶ collect
```

Host ripetuti in un inventario: `csv (table) ──▶ list-ops {"op": "dedup",
"key": "host"} ──▶ split ──▶ port-scan`.

Al massimo 20 host per esecuzione: `http ──▶ list-ops {"op": "slice",
"from": 0, "to": 20} ──▶ split ──▶ nmap-scan ──▶ collect`.

Solo le CVE con EPSS almeno 0.5 diventano ticket (`key` è un percorso a
punti dentro il finding):

```
cve-lookup ──findings──▶ epss-score ──findings──▶ list-ops {"op": "where", "key": "evidence.epss.epss", "cmp": "gte", "value": "0.5"} ──out──▶ jira-ticket
```

Solo le novità gravi, con la gravità confrontata per rango:

```
nmap-scan ──findings──▶ finding-events ──new──▶ list-ops {"op": "where", "key": "severity", "cmp": "gte", "value": "high"} ──out──▶ notify
```

Prima i rischi più alti: `risk-score ──prioritized──▶ list-ops {"op":
"sort", "key": "score", "desc": true} ──▶ markdown-report`. Il confronto è
numerico, quindi `15.75` viene prima di `9`.

## Limiti

- `sort` ordina per numero solo se i valori sono numeri (o testi numerici
  come `"10"`); le versioni (`1.18.0`) restano testo. In una lista mista
  vengono prima i numeri, poi le gravità, poi i testi.
- `where` ha le stesse condizioni di [filter](filter.md): un `value` non
  valido per `gt`, `gte`, `lt`, `lte` fa fallire il nodo.
- `fields` è un oggetto: nel form della console si scrive come JSON.

## Vedi anche

[filter](filter.md) per decidere sul dato intero, [split](split.md) per
iterare la lista ridotta, [map-fields](map-fields.md) per un oggetto solo.
