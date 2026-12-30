# collect

Categoria `transform`, binario `collect` (`plugins/collect`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Chiude un ciclo. Quando [split](split.md), [csv](csv.md) o
[subdomain-enum](subdomain-enum.md) fanno girare i nodi successivi una volta
per elemento, ogni giro arriverebbe in fondo per conto suo: cinquanta host,
cinquanta report, cinquanta notifiche. collect invece **aspetta la fine di
tutti i giri** e passa avanti una lista sola, con un valore per giro,
nell'ordine degli elementi. Da lì in poi il workflow gira una volta sola.

Il manifest dichiara `collects`: è l'engine a trattarlo come confine del
ciclo e a eseguirlo alla fine. Fuori da un ciclo collect riceve un valore
solo e lo passa come lista di un elemento, così il workflow resta valido
anche senza iterazione.

Può tenere di ogni giro un solo campo (`path`) e scartare i valori vuoti
(`skip_empty`).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `path` | testo | vuoto | Campo da tenere di ogni valore raccolto (`target`, `result.host`). Vuoto = il valore intero |
| `skip_empty` | booleano | false | Toglie i valori nulli, i testi vuoti, le liste e gli oggetti vuoti, e con `path` i giri in cui il campo manca |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Un valore per giro (obbligatorio) |
| uscita `out` | any | La lista dei valori raccolti |
| uscita `count` | number | Quanti valori |

Un giro in cui il nodo a monte non ha emesso nulla (per esempio un
[filter](filter.md) che non ha lasciato passare) non compare nella lista.

### Prima e dopo

Tre giri di `reach` collegati con l'uscita `down` (emessa solo per i siti che
non rispondono), `{"path": "target", "skip_empty": true}`:

```
giro 0: (niente: il sito risponde)
giro 1: {"target": "shop.example.com", "reachable": false, "detail": "DNS: no such host"}
giro 2: (niente)
```

diventa, una volta sola:

```json
{"out": ["shop.example.com"], "count": 1}
```

Collegato all'uscita `findings` di uno scanner, `out` è una lista di liste di
finding: i nodi che leggono finding ([markdown-report](markdown-report.md),
[risk-score](risk-score.md), [jira-ticket](jira-ticket.md)…) la accettano
così com'è.

## Esempi

Un report unico per tutti gli host di un inventario:

```
csv ──out──▶ port-scan ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
```

Elenco dei siti non raggiungibili, in un messaggio solo:

```
csv ──out──▶ reach ──down──▶ collect {"path": "target", "skip_empty": true} ──out──▶ notify
```

Tutti i sottodomini valutati insieme:

```
subdomain-enum ──subdomain──▶ tls-check ──findings──▶ collect ──out──▶ risk-score ──findings──▶ jira-ticket
```

Un confronto con una tabella di attesi: `collect` raccoglie i `result` di
`port-scan`, un secondo `csv` in modo `table` dà gli attesi, ed `expect` li
confronta una volta sola. I nodi oltre collect possono ricevere dati anche
da fuori dal ciclo; le regole complete dei cicli sono in
[Iterazioni](../plugin-dev/02-contract.md#iterazioni-items-itemsport-e-collects).

## Limiti

- Raccoglie solo i giri del ciclo di cui è il confine: due cicli annidati
  richiedono due collect.
- Se l'iterazione non avvia nessun giro (lista vuota) nel runtime subprocess
  collect risulta saltato invece di girare con una lista vuota: se serve un
  esito anche a zero elementi, va previsto un ramo che lo raggiunga fuori
  dal ciclo.

## Vedi anche

[split](split.md) e [csv](csv.md) per aprire il ciclo,
[list-ops](list-ops.md) per lavorare sulla lista raccolta,
[markdown-report](markdown-report.md) per farne un report.
