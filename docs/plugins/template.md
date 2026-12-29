# template

Categoria `transform`, binario `template` (`plugins/template`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Compone un **testo** mettendo i valori del dato in ingresso al posto dei
segnaposto fra graffe. `{host}` diventa il campo `host`, `{porte.open_csv}`
il campo `open_csv` dentro `porte`, `{services.0.port}` la porta del primo
servizio: lo stesso percorso a punti di [extract](extract.md).

Serve dove servono frasi e non oggetti: il messaggio di una notifica, il
titolo di un ticket, il corpo di una chiamata [http](http.md).

Un numero si scrive senza decimali inutili (`8080`, non `8080.000000`), un
booleano come `true`/`false`, una lista come `[22 443]`. Un campo assente o
nullo diventa il testo di `missing` (default: niente).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `template` | testo | — | Obbligatorio. Il testo con i segnaposto `{percorso}` |
| `missing` | testo | vuoto | Cosa scrivere al posto di un campo assente |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il dato da cui prendere i campi (obbligatorio) |
| uscita `out` | report | Il testo composto |

### Prima e dopo

`{"template": "Scansione di {host}: {scanned} porte controllate, aperte: {open_csv}", "missing": "nessuna"}`
sul result di `port-scan`:

```json
{"host": "192.0.2.10", "open": [22, 443], "open_csv": "22,443", "scanned": 100}
```

```
Scansione di 192.0.2.10: 100 porte controllate, aperte: 22,443
```

`{"template": "{target} non raggiungibile: {detail}", "missing": "motivo sconosciuto"}`
sull'uscita `down` di `reach`:

```json
{"target": "shop.example.com", "reachable": false, "detail": "DNS: no such host"}
```

```
shop.example.com non raggiungibile: DNS: no such host
```

## Esempi

Riepilogo di una scansione: `port-scan ──result──▶ template ──out──▶ notify`.

Messaggio per porte non previste, solo quando c'è una differenza:

```
port-scan ──open_ports──▶ baseline-diff ──drift──▶ template ──out──▶ notify
  template: "{host}: porte aperte non previste {unexpected_open}, porte attese chiuse {missing_open}"
```

Un messaggio per sito irraggiungibile, dentro un ciclo:
`csv ──▶ reach ──down──▶ template ──▶ notify`.

Due rami nello stesso testo: [merge](merge.md) prima, poi
`"{porte.host}: porte {porte.open_csv}"`.

## Limiti

- Nessuna condizione né ciclo nel testo: per un messaggio diverso in base
  ai dati si mettono più template dietro [filter](filter.md).
- Le liste escono nella forma `[22 443]`: per `22,443` conviene usare un
  campo già unito (come `open_csv` di `port-scan`).
- Non fa escape: un campo con caratteri Markdown o HTML passa così com'è.
  Per i finding, che possono contenere testo scritto dall'host scansionato,
  è più sicuro [markdown-report](markdown-report.md).

## Vedi anche

[merge](merge.md) per citare due rami, [map-fields](map-fields.md) per un
oggetto invece di un testo, [markdown-report](markdown-report.md) per un
report di finding.
