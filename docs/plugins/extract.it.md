# extract

Categoria `transform`, binario `extract` (`plugins/extract`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Prende **un solo campo** dal dato in ingresso e lo passa avanti. Serve
quando il nodo a monte produce un oggetto ricco e quello a valle vuole solo
una parte: l'host dentro un drift, la lista di host dentro la risposta di
un'API, gli indirizzi risolti di un nome.

Il campo si indica con un **percorso a punti**: `host`, `data.hosts`,
`services.0.port` (i numeri entrano negli elenchi, partendo da 0).

Se il campo non c'è, extract non emette nulla e i nodi successivi **non
partono**: è un modo di costruire un ramo condizionale. Con `required` il
nodo invece fallisce, utile quando a valle il dato serve davvero e la sua
assenza è un errore da vedere.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `path` | testo | — | Obbligatorio. Percorso a punti del campo |
| `required` | booleano | false | Se il campo manca, fallisce invece di non emettere |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il dato (obbligatorio) |
| uscita `out` | any | Il campo estratto; assente se il campo manca |

### Prima e dopo

`{"path": "data.hosts"}`:

```json
{"data": {"hosts": ["192.0.2.10", "192.0.2.11"], "total": 2}}
```

```json
["192.0.2.10", "192.0.2.11"]
```

`{"path": "host"}` sul drift di `baseline-diff`:

```json
{"host": "192.0.2.10", "unexpected_open": [3389], "missing_open": []}
```

```json
"192.0.2.10"
```

## Esempi

Approfondire con nmap solo l'host che ha porte inattese:

```
port-scan ──open_ports──▶ baseline-diff ──drift──▶ extract {"path": "host", "required": true} ──out──▶ nmap-scan.host
```

`baseline-diff` emette `drift` solo quando c'è una differenza: negli altri
run extract e nmap-scan non partono.

La lista di host dentro la risposta di una CMDB:

```
http (GET) ──out──▶ extract {"path": "data.hosts"} ──out──▶ split ──out──▶ port-scan
```

Gli indirizzi dietro un nome: `reach` (modo `dns`) riporta gli IP in
`resolved`; `reach ──result──▶ extract {"path": "resolved"} ──▶ split ──▶ port-scan`.

## Limiti

- Un campo solo per nodo: per più campi c'è [map-fields](map-fields.md).
- I nomi di campo che contengono un punto non si possono indicare.
- Un campo presente ma nullo viene emesso così com'è (`null`): per scartarlo
  si aggiunge [filter](filter.md) con `exists`.

## Vedi anche

[map-fields](map-fields.md) per più campi, [filter](filter.md) per decidere
su un campo senza estrarlo, [split](split.md) per iterare la lista estratta.
