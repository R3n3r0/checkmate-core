# port-report

Categoria `healthcheck`, pacchetto `plugins/port_report`, binari
`port_report` (subprocess) e `port_report.so` (in-process). Non richiede
comandi di sistema e non apre connessioni.

## Cosa fa

Plugin d'esempio che consuma l'uscita di un nodo a monte: riceve una lista di
porte aperte e ne scrive un riepilogo di una riga, per esempio

```
3 porte aperte: [22 80 443]
```

Serve a mostrare il passaggio di un dato lungo un edge del flow. Come
[hello-scan](hello-scan.md), lo stesso sorgente compila sia come `.so` sia
come eseguibile subprocess (`make plugins`).

## Configurazione

Nessuna. La config dell'esempio è `{}`.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `open_ports` | `portlist` | Lista di porte, es. l'uscita `open_ports` di hello-scan, port-scan o nmap-scan |
| uscita `summary` | `report` | Il riepilogo testuale, porte in ordine crescente |
| uscita `count` | `number` | Quante porte |

La UI mostra il testo del riepilogo. Non emette finding.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Riepilogo del flow d'esempio con hello-scan

```json
{}
```

Collegato all'uscita `open_ports` di [hello-scan](hello-scan.md): è il flow
minimo con due nodi e un edge.

```
hello-scan ──open_ports──▶ port-report
```

### Riepilogo delle porte di port-scan da notificare

```json
{}
```

L'uscita `open_ports` di [port-scan](port-scan.md) (o di
[nmap-scan](nmap-scan.md)) ha la stessa forma. `summary` è un testo breve che
`notify` consegna così com'è.

```
port-scan ──open_ports──▶ port-report ──summary──▶ notify
```

## Limiti

- Accetta solo una lista di numeri. Un dato di altra forma (per esempio il
  `result` di port-scan invece di `open_ports`) non dà errore: il
  riepilogo diventa «0 porte aperte: []». Collega sempre l'uscita
  `open_ports`.
- Le porte scritte come testo (`"22"`) vengono ignorate.
- Il riepilogo non dice di quale host si tratta.

## Sicurezza

- Non apre connessioni e non legge variabili d'ambiente: elabora solo il
  dato in ingresso.
- Come `.so` gira nel processo dell'host senza sandbox: va caricato solo se
  firmato e fidato.

## Plugin collegati

- [hello-scan](hello-scan.md): l'altro plugin d'esempio.
- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md): producono
  `open_ports` nella stessa forma.
- [baseline-diff](baseline-diff.md): per confrontare le porte con un atteso
  invece di riassumerle.
