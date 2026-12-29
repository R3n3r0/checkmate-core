# cast

Categoria `transform`, binario `cast` (`plugins/cast`), runtime subprocess.
Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Converte un valore da un tipo a un altro. Serve quando due nodi utili si
passano lo stesso dato in forme diverse: un elenco scritto come testo che
un nodo vuole come lista, un JSON arrivato come testo dentro una risposta,
un oggetto che un canale accetta solo come testo.

| `to` | Da | A |
|---|---|---|
| `number` | testo o numero | numero (`"8443"` → `8443`) |
| `string` | qualunque | testo (`8443` → `"8443"`, `true` → `"true"`) |
| `bool` | `true`/`false`, `1`/`0` come testo | booleano |
| `list` | testo separato | lista di testi, senza spazi attorno e senza pezzi vuoti. Una lista resta com'è |
| `json` | qualunque | il valore scritto come testo JSON |
| `object` | testo JSON | il valore decodificato. Un valore che non è testo resta com'è |

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `to` | `number` \| `string` \| `bool` \| `list` \| `json` \| `object` | — | Obbligatorio. Tipo di destinazione |
| `path` | testo | vuoto | Percorso a punti del valore da convertire. Vuoto = tutto il dato. In uscita c'è solo il valore convertito |
| `separator` | testo | `,` | Per `list`. `\n` divide per righe |

Un valore che non si converte (`"abc"` a numero, un testo che non è JSON a
oggetto) fa fallire il nodo con un errore che riporta il valore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il dato (obbligatorio) |
| uscita `out` | any | Il valore convertito |

### Prima e dopo

`{"to": "list", "separator": ","}`:

```json
"192.0.2.10, 192.0.2.11, 192.0.2.10"
```

```json
["192.0.2.10", "192.0.2.11", "192.0.2.10"]
```

`{"to": "object", "path": "data"}`, con un'API che mette il JSON dentro un
testo:

```json
{"data": "[{\"host\": \"www.example.com\"}]"}
```

```json
[{"host": "www.example.com"}]
```

`{"to": "json"}` sul result di `port-scan`:

```json
{"host": "192.0.2.10", "open": [22]}
```

```json
"{\"host\":\"192.0.2.10\",\"open\":[22]}"
```

## Esempi

Un elenco scritto a mano, senza doppioni, una scansione per indirizzo:

```
constant ──▶ cast {"to": "list"} ──▶ list-ops {"op": "dedup"} ──▶ split ──▶ port-scan
```

Una risposta con JSON annidato come testo:

```
http ──out──▶ cast {"to": "object", "path": "data"} ──out──▶ split ──out──▶ tls-check
```

Il risultato di una scansione come testo per un canale che accetta solo
testo: `port-scan ──result──▶ cast {"to": "json"} ──▶ notify`.

## Limiti

- `number` usa il punto come separatore decimale: `"1,5"` non è un numero.
- `bool` accetta le forme di Go (`true`, `false`, `1`, `0`, `t`, `f`…), non
  `sì`/`no`.
- `list` divide su un testo esatto, non su un'espressione regolare.
- Non converte gli elementi di una lista uno per uno: per quello serve
  [split](split.md) seguito da cast e [collect](collect.md).

## Vedi anche

[extract](extract.md) per prendere un campo senza convertirlo,
[map-fields](map-fields.md) per ricomporre un oggetto,
[template](template.md) per comporre un testo da più campi.
