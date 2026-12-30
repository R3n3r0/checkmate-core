# csv

Categoria `transform`, binario `csv` (`plugins/csv`), runtime subprocess.
Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Legge una tabella CSV e, nel modo di default (`iterate`), fa girare i nodi
successivi **una volta per riga**. Ogni riga arriva come oggetto, con i nomi
delle colonne presi dall'intestazione: è il modo più semplice di scansionare
un inventario di host. Gli scanner leggono il bersaglio dalla riga con il
loro campo `*_path` (`host_path`, `domain_path`, `target_path`).

Il testo può stare nella configurazione (`text`, si può caricare da file) o
arrivare da un nodo a monte, per esempio un CSV scaricato con
[http](http.md).

Nel modo `table` le righe non vengono iterate: esce la tabella intera in un
colpo, come lista di oggetti. Serve quando il CSV è un termine di paragone
(le porte attese di ogni host per `expect`), non un elenco di lavori.

Per chiudere il ciclo e avere un risultato unico si usa
[collect](collect.md).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `text` | testo (area multiriga) | — | Il CSV. Vuoto = dal nodo a monte |
| `separator` | testo | `,` | Un carattere: `,`, `;`, `\t` (o `tab`) |
| `no_header` | booleano | false | La prima riga è già un dato: le colonne si chiamano `col0`, `col1`… |
| `parse_numbers` | booleano | false | I valori numerici diventano numeri invece di testo |
| `mode` | `iterate` \| `table` | `iterate` | Una riga per giro, oppure la tabella intera |

Le righe con un numero di campi diverso dall'intestazione non fanno fallire
il file; gli spazi all'inizio dei campi vengono tolti. Un CSV vuoto o non
leggibile (virgolette non chiuse) fa fallire il nodo.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il testo CSV, se non è in `text` |
| uscita `out` | any | Una riga per giro (`iterate`) o la lista di tutte le righe (`table`) |

Nell'esito salvato c'è anche `conteggio`, il numero di righe.

### Prima e dopo

```csv
host,ambiente
192.0.2.10,prod
192.0.2.11,test
```

Con `mode: iterate`, due giri; sulla porta `out` arriva prima
`{"host": "192.0.2.10", "ambiente": "prod"}`, poi
`{"host": "192.0.2.11", "ambiente": "test"}`.

Con `mode: table`, una volta sola:

```json
[{"host": "192.0.2.10", "ambiente": "prod"}, {"host": "192.0.2.11", "ambiente": "test"}]
```

Un campo con virgole va fra virgolette: `192.0.2.10,"22,443"`.

## Esempi

Inventario di host, una scansione per host, un report unico:

```
csv ──out──▶ port-scan {"host_path": "host"} ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
```

Solo gli host di produzione: `csv ──▶ filter {"path": "ambiente", "op":
"equals", "value": "prod"} ──▶ nmap-scan ──▶ collect ──▶ markdown-report`.

Porte attese contro porte reali:

```
csv (iterate, gli host) ──▶ port-scan ──result──▶ collect ──out──▶ expect.actual
csv (table) ──out──▶ expect.expected        text: host,open_csv / 192.0.2.10,"22,443"
expect ──drift──▶ alert ──▶ notify          expect: {"key": "host", "compare": ["open_csv"]}
```

Domini con il punto e virgola come separatore:
`csv {"separator": ";"} ──▶ dns-mail {"domain_path": "dominio"} ──▶ collect ──▶ markdown-report`.

## Limiti

- Al massimo 1000 righe per ciclo nel modo `iterate`: oltre, il run è
  `FAILED`, ma le prime 1000 vengono elaborate.
- Il separatore è un solo carattere.
- Nomi di colonna ripetuti: vince l'ultima colonna.
- `parse_numbers` converte anche i codici che sembrano numeri (`0123`
  diventa `123`): meglio lasciarlo spento per CAP, matricole e simili.

## Vedi anche

[split](split.md) per iterare una lista che non è un CSV,
[collect](collect.md) per chiudere il ciclo, [filter](filter.md) per
saltare alcune righe, [map-fields](map-fields.md) per rinominare le colonne.
