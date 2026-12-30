# merge

Categoria `transform`, binario `merge` (`plugins/merge`), runtime subprocess.
Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Unisce i dati di **più rami** del workflow, fino a sei, in un unico oggetto
con un campo per ramo, per i nodi che hanno bisogno di tutti ma hanno un
solo ingresso: un [template](template.md) che cita porte aperte, certificato
e header nello stesso messaggio, una chiamata [http](http.md) che manda più
esiti insieme.

Gli ingressi si chiamano `a`, `b`, `c`, `d`, `e`, `f`; nell'oggetto
risultante i campi hanno i nomi scelti in `name_a` ... `name_f` (default il
nome della porta). Le porte non collegate, e i rami che non emettono, non
compaiono: merge resta utile anche quando arriva un ramo solo.

Il motore tiene un solo valore per porta: due archi sulla stessa porta non
si sommano, ne arriva uno solo. Per unire tre rami si usano `a`, `b` e `c`.

I nodi che lavorano sui finding (risk-score, compliance-map e gli altri di
analisi) non hanno bisogno di merge: hanno già gli ingressi `findings_b` e
`findings_c`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `name_a` | testo | `a` | Nome del campo per il primo ingresso |
| `name_b` | testo | `b` | Nome del campo per il secondo ingresso |
| `name_c` | testo | `c` | Nome del campo per il terzo ingresso |
| `name_d` | testo | `d` | Nome del campo per il quarto ingresso |
| `name_e` | testo | `e` | Nome del campo per il quinto ingresso |
| `name_f` | testo | `f` | Nome del campo per il sesto ingresso |

Ogni nome è lungo al massimo 64 caratteri, senza a capo. Due porte con lo
stesso nome (anche per default: `{"name_b": "a"}`) fanno fallire il nodo,
perché un ramo coprirebbe l'altro senza avvisi.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingressi `a` ... `f` | any | Un ramo per porta, tutti facoltativi |
| uscita `out` | any | `{name_a: a, name_b: b, ...}`, solo con le porte arrivate |

### Prima e dopo

`{"name_a": "porte", "name_b": "tls"}`, con il result di `port-scan` su `a`
e quello di `tls-check` su `b`:

```
a: {"host": "192.0.2.10", "open_csv": "22,443"}
b: {"host": "192.0.2.10", "days_left": 12}
```

```json
{"porte": {"host": "192.0.2.10", "open_csv": "22,443"}, "tls": {"host": "192.0.2.10", "days_left": 12}}
```

Un template a valle può scrivere `{porte.host}: porte {porte.open_csv}`.

## Esempi

Porte e certificato nello stesso messaggio:

```
port-scan ──result──▶ merge.a
tls-check ──result──▶ merge.b      {"name_a": "porte", "name_b": "tls"}
merge ──out──▶ template ──out──▶ notify
```

Due esiti dello stesso sito in una sola richiesta:

```
tls-check ──result──▶ merge.a
http-headers ──result──▶ merge.b   {"name_a": "tls", "name_b": "header"}
merge ──out──▶ http (POST)
```

Tre controlli in un solo riepilogo, senza due merge in fila:

```
port-scan ──result──▶ merge.a
tls-check ──result──▶ merge.b      {"name_a": "porte", "name_b": "tls", "name_c": "header"}
http-headers ──result──▶ merge.c
merge ──out──▶ template ──out──▶ notify
```

## Limiti

- Sei ingressi al massimo: oltre, si mettono due merge in fila.
- I campi non vengono fusi: ogni ramo resta sotto il suo nome, anche se gli
  oggetti hanno campi uguali.
- merge parte quando i rami collegati hanno finito; un ramo che non emette
  (un [filter](filter.md) che non lascia passare) semplicemente manca
  dall'oggetto.

## Vedi anche

[map-fields](map-fields.md) per ridurre l'oggetto unito,
[template](template.md) per farne un testo.
