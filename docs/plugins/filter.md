# filter

Categoria `transform`, binario `filter` (`plugins/filter`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Lascia passare il dato **solo se una condizione è vera**. Se non lo è, non
emette nulla e i nodi successivi **non partono**: è così che si costruisce
un ramo che scatta solo in certi casi ("notifica solo se ci sono porte
aperte", "scansiona solo le righe di produzione").

Il dato passa intero: filter decide, non trasforma.

| `op` | Vera se il campo indicato da `path`… |
|---|---|
| `exists` | c'è e non è nullo |
| `not_empty` (default) | c'è e non è vuoto: non un testo vuoto, una lista o un oggetto vuoti, `false` o `0` |
| `equals` | come testo è uguale a `value` (`8080` vale `"8080"`, `false` vale `"false"`) |
| `contains` | se è una lista, uno degli elementi è uguale a `value`; altrimenti il testo contiene `value` |
| `gt`, `gte`, `lt`, `lte` | è maggiore (`>`), maggiore o uguale (`>=`), minore (`<`), minore o uguale (`<=`) di `value` |

Nei confronti d'ordine `value` è un numero (`0.5`, `10`) o una gravità
(`info`, `low`, `medium`, `high`, `critical`):

- con un numero, il campo deve essere un numero o un testo numerico
  (`"7"`); un testo, una lista o un campo assente non passano;
- con una gravità, il campo si confronta per rango (`info` < `low` <
  `medium` < `high` < `critical`), senza badare alle maiuscole: con
  `{"path": "severity", "op": "gte", "value": "high"}` passano `high` e
  `critical`. Un numero contro una gravità non passa.

Un `value` che non è né un numero né una gravità (`"alto"`, `"0,5"`, vuoto)
fa fallire il nodo sempre, anche quando il campo manca: è la config a
essere sbagliata, non il dato.

Dentro un ciclo ([split](split.md), [csv](csv.md)) filter decide giro per
giro: i giri scartati non arrivano al [collect](collect.md).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `path` | testo | vuoto | Percorso a punti del campo da esaminare. Vuoto = tutto il dato |
| `op` | `exists` \| `not_empty` \| `equals` \| `contains` \| `gt` \| `gte` \| `lt` \| `lte` | `not_empty` | La condizione |
| `value` | testo | — | Termine di confronto: un testo per `equals` e `contains`, un numero o una gravità per `gt`, `gte`, `lt`, `lte` |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il dato (obbligatorio) |
| uscita `out` | any | Lo stesso dato, solo se la condizione è vera |

### Prima e dopo

`{"path": "open", "op": "contains", "value": "3389"}`:

| Ingresso | Uscita `out` |
|---|---|
| `{"host": "192.0.2.10", "open": [22, 3389]}` | lo stesso oggetto |
| `{"host": "192.0.2.11", "open": [22, 443]}` | niente: i nodi a valle non partono |

## Esempi

Notificare solo se ci sono porte aperte:

```
port-scan ──result──▶ filter {"path": "open", "op": "not_empty"} ──out──▶ template ──out──▶ notify
```

Solo le righe di produzione di un inventario:

```
csv ──out──▶ filter {"path": "ambiente", "op": "equals", "value": "prod"} ──out──▶ nmap-scan ──findings──▶ collect ──▶ markdown-report
```

Un allarme dedicato se RDP è esposto, accanto al report ordinario:

```
port-scan ──result──▶ filter {"path": "open", "op": "contains", "value": "3389"} ──▶ template ──▶ notify
     └──findings──▶ markdown-report ──▶ notify
```

Solo se un sito non risponde:
`reach ──result──▶ filter {"path": "reachable", "op": "equals", "value": "false"} ──▶ notify`.

Un allarme solo quando le porte aperte sono più di dieci: [list-ops](list-ops.md)
con `count` dà un numero, filter lo confronta.

```
port-scan ──result──▶ list-ops {"op": "count", "path": "open"} ──out──▶ filter {"op": "gt", "value": "10"} ──▶ template ──▶ notify
```

## Limiti

- Una condizione per nodo; per "e" si mettono due filter in fila.
- `equals` confronta testi: per "maggiore di" e "minore di" ci sono `gt`,
  `gte`, `lt`, `lte`. Le versioni (`1.18.0`) non sono numeri e non si
  confrontano.
- Per filtrare gli **elementi** di una lista invece del dato intero c'è
  [list-ops](list-ops.md) con `where`; per i finding,
  [finding-filter](finding-filter.md).

## Vedi anche

[list-ops](list-ops.md) per filtrare dentro una lista,
[extract](extract.md) che salta il ramo quando un campo manca,
[llm-router](llm-router.md) per far decidere il ramo a un modello.
