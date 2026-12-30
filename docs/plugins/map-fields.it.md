# map-fields

Categoria `transform`, binario `mapfields` (`plugins/mapfields`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Costruisce un **oggetto nuovo** con i soli campi che servono, presi dal dato
in ingresso e chiamati come li vuole il nodo successivo. È l'adattatore fra
due nodi che usano nomi o forme diverse: le colonne di un export che si
chiamano "Indirizzo IP" invece di `host`, il corpo di un webhook che deve
avere certi nomi, due campi annidati da riportare in superficie.

Ogni voce di `fields` è `nome in uscita → percorso in ingresso`, con lo
stesso percorso a punti di [extract](extract.md) (`host`, `data.version`,
`services.0.port`). Un campo che non c'è viene omesso, oppure, con `strict`,
fa fallire il nodo.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `fields` | oggetto | — | Obbligatorio. Nome in uscita → percorso, es. `{"host": "drift.host"}` |
| `strict` | booleano | false | Fallisce se un percorso non esiste invece di omettere il campo |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il dato (obbligatorio) |
| uscita `out` | any | L'oggetto ricomposto |

### Prima e dopo

`{"fields": {"asset": "host", "porte_aperte": "open", "durata_ms": "duration_ms"}}`
sul result di `port-scan`:

```json
{"host": "192.0.2.10", "open": [22, 443], "closed": [80], "open_csv": "22,443", "scanned": 3, "duration_ms": 412}
```

```json
{"asset": "192.0.2.10", "porte_aperte": [22, 443], "durata_ms": 412}
```

`{"fields": {"versione": "data.version", "stato": "data.status.health"}}`:

```json
{"data": {"version": "2.4.1", "status": {"health": "degraded", "since": "2026-11-20"}}}
```

```json
{"versione": "2.4.1", "stato": "degraded"}
```

## Esempi

Un corpo compatto per un webhook:

```
port-scan ──result──▶ map-fields ──out──▶ http (POST)
```

Colonne di un inventario con nomi diversi:

```
csv ──out──▶ map-fields {"fields": {"host": "Indirizzo IP", "owner": "Responsabile"}, "strict": true} ──out──▶ port-scan ──▶ collect ──▶ markdown-report
```

Due campi di una risposta API, su cui poi decidere:
`http ──▶ map-fields ──▶ filter {"path": "stato", "op": "equals", "value": "degraded"} ──▶ notify`.

## Limiti

- `fields` è un oggetto: nel form della console non si compila campo per
  campo, si scrive come JSON (o si parte da un esempio).
- Lavora su un oggetto alla volta. Per ridurre ogni elemento di una lista
  c'è [list-ops](list-ops.md) con `select`.
- I nomi in uscita sono piatti: non si costruiscono oggetti annidati.

## Vedi anche

[extract](extract.md) per un campo solo, [list-ops](list-ops.md) per le
liste, [template](template.md) per un testo invece di un oggetto,
[merge](merge.md) per unire due rami.
