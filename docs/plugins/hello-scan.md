# hello-scan

Categoria `scan`, pacchetto `plugins/hello_scan`, binari `hello_scan`
(subprocess) e `hello_scan.so` (in-process). Non richiede comandi di sistema.

## Cosa fa

È il plugin d'esempio per chi scrive plugin: prova una lista esplicita di
porte TCP su un host, una dopo l'altra, e riporta quali accettano la
connessione. Per scansioni vere usa [port-scan](port-scan.md), che ha
intervalli, insiemi di porte, parallelismo, `netguard` e finding.

Il suo scopo è mostrare che **un solo file sorgente compila nei due
runtime**, senza cambiare una riga:

```
go build -buildmode=plugin -o hello_scan.so ./plugins/hello_scan   # .so, nel processo dell'host
go build -o hello_scan ./plugins/hello_scan                        # subprocess isolato
```

Come `.so` l'host usa la variabile esportata `Plugin`; come eseguibile,
`main()` avvia il dialogo su stdio. In modalità subprocess stdout è del
protocollo: i log vanno su stderr. `make plugins` li compila entrambi. Il
`.so` gira senza isolamento e richiede `trust=trusted` e una firma valida
(vedi [PLUGINS.md](../PLUGINS.md)).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = la stringa arrivata sull'ingresso `host` |
| `ports` | lista di interi | — | Porte da provare. Obbligatoria |
| `timeout_ms` | intero | 800 | Timeout di ciascuna connessione |

Non ci sono tetti: è un esempio, non uno strumento da esporre a chiunque
scriva workflow.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `host` | Host bersaglio come stringa (facoltativo se è in config) |
| uscita `open_ports` | `portlist` | Porte aperte, in ordine |

La UI è una tabella con una riga per porta (`port`, `open`). Non emette
finding.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Primo workflow: porte aperte e riepilogo

```json
{"host": "192.0.2.40", "ports": [22, 80, 443], "timeout_ms": 800}
```

Il flow più piccolo che passa un dato lungo un edge: `open_ports` va a
[port-report](port-report.md), che scrive «N porte aperte: […]».

```
hello-scan ──open_ports──▶ port-report
```

### Porte aperte confrontate con l'inventario

```json
{"host": "192.0.2.40", "ports": [22, 80, 443, 3306, 5432], "timeout_ms": 1500}
```

`open_ports` ha la stessa forma di quella di port-scan, quindi va anche a
[baseline-diff](baseline-diff.md) con l'inventario di
[import-inventory](import-inventory.md): `drift` esce solo sulle differenze.

```
import-inventory ──baseline──▶ baseline-diff ◀──open_ports── hello-scan
                                    └──drift──▶ alert ──▶ notify
```

## Limiti

- Una porta alla volta: con molte porte filtrate la durata è porte ×
  `timeout_ms`.
- Solo TCP, nessun ritentativo, nessun riconoscimento dei servizi.
- L'host dal nodo a monte deve essere una stringa: un oggetto (es. una riga
  di CSV) non viene letto.
- Se nessuna porta è aperta, `open_ports` è vuota (`null` nel JSON).

## Sicurezza

- **Non passa da `netguard`**: si collega direttamente, quindi non blocca
  gli endpoint di metadata cloud né il link-local. Non usarlo in workflow
  modificabili da utenti non fidati; usa port-scan.
- Come `.so` gira nel processo dell'host senza sandbox: va caricato solo se
  firmato e fidato.
- Apre e chiude la connessione senza inviare dati.

## Plugin collegati

- [port-report](port-report.md): l'altro plugin d'esempio, che ne riassume
  l'uscita.
- [port-scan](port-scan.md): lo scanner TCP vero.
- [baseline-diff](baseline-diff.md), [import-inventory](import-inventory.md):
  confronto con le porte attese.
