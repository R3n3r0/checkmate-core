# baseline-diff

Categoria `diff`, binario `baseline-diff` (`plugins/baseline_diff`), runtime
subprocess. Non fa connessioni di rete e non richiede comandi di sistema:
basta un rootfs base.

## Cosa fa

Confronta due elenchi di porte TCP:

- le porte **attese**, dal `baseline` di
  [import-inventory](import-inventory.md);
- le porte **realmente aperte**, da `open_ports` di una scansione
  ([port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
  [hello-scan](hello-scan.md)).

Ne ricava due liste: `unexpected_open`, porte aperte ma non previste, e
`missing_open`, porte previste ma trovate chiuse. Entrambe in ordine
crescente.

È un nodo **condizionale**: emette su `drift` solo se almeno una delle due
liste non è vuota, altrimenti emette solo `ok`. L'engine non esegue i nodi a
valle di una porta che non ha emesso, quindi un `alert` collegato a `drift`
parte solo quando c'è davvero una differenza, senza un nodo di condizione in
mezzo.

## Configurazione

Nessuna: il comportamento dipende solo dagli ingressi. Gli esempi hanno
tutti config `{}` e si distinguono per il workflow.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `baseline` | `inventory` | `{"host": ..., "expected": [porte]}` da `import-inventory`. Obbligatorio |
| ingresso `open_ports` | `portlist` | Lista delle porte aperte da una scansione |
| uscita `drift` | `alert` | `{"host", "unexpected_open", "missing_open"}`. Solo se c'è una differenza |
| uscita `ok` | `status` | `true`. Solo se tutto è conforme |

Se il baseline manca o non ha il campo `expected` (anche `null`) il nodo
fallisce con "baseline mancante o senza campo 'expected'". Se `open_ports`
manca, tutte le porte attese risultano chiuse.

La UI è JSON: il `drift`, oppure `{"host", "status": "conforme"}`.

## Finding

Nessuno: il risultato è il `drift`, da trasformare in allarme con `alert`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Allarme sulle porte fuori inventario

```json
{}
```

Il flow tipico. `import-inventory` dice quali porte attendersi, `port-scan`
quali sono aperte davvero sullo stesso host. Se coincidono il ramo
dell'allarme resta spento; se no, `alert` riceve host, porte inattese e
porte mancanti, e `notify` lo consegna.

```
import-inventory ──baseline──────┐
                                 ▼
port-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
```

Come flow completo:

```json
{
  "name": "porte attese",
  "nodes": [
    {"key": "inv", "name": "Inventario", "plugin_id": "import-inventory@subprocess",
     "config": {"host": "192.0.2.10", "expected_ports": [80, 443]}},
    {"key": "scan", "name": "Scansione", "plugin_id": "port-scan@subprocess",
     "config": {"host": "192.0.2.10", "ports": "top100"}},
    {"key": "diff", "name": "Confronto", "plugin_id": "baseline-diff@subprocess"},
    {"key": "alert", "name": "Allarme", "plugin_id": "alert@subprocess",
     "config": {"title": "Porte fuori inventario", "severity": "high"}}
  ],
  "edges": [
    {"from_key": "inv", "from_port": "baseline", "to_key": "diff", "to_port": "baseline"},
    {"from_key": "scan", "from_port": "open_ports", "to_key": "diff", "to_port": "open_ports"},
    {"from_key": "diff", "from_port": "drift", "to_key": "alert", "to_port": "drift"}
  ]
}
```

### Inventario verificato con nmap

```json
{}
```

Lo stesso confronto con [nmap-scan](nmap-scan.md) al posto di `port-scan`,
quando nello stesso flow servono anche servizi e versioni (per esempio per
[cve-lookup](cve-lookup.md)). `baseline-diff` usa solo l'uscita
`open_ports` di nmap-scan.

```
import-inventory ──baseline──────┐
                                 ▼
nmap-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
            └──result──▶ cve-lookup
```

### Primo flow di prova con hello-scan

```json
{}
```

Per vedere il meccanismo del drift senza configurare una scansione vera:
[hello-scan](hello-scan.md) prova una lista esplicita di porte. Aggiungendo
o togliendo una porta dall'inventario si vede il ramo di `alert` accendersi
e spegnersi fra un run e l'altro.

```
hello-scan ──open_ports──▶ baseline-diff ◀──baseline── import-inventory
                              └──drift──▶ alert
```

## Limiti

- Non controlla che `baseline` e `open_ports` riguardino lo stesso host:
  `host` viene dal baseline e serve solo da etichetta nel `drift`.
- Confronta solo numeri di porta TCP: niente protocollo, servizio o
  versione. Per confronti su altre colonne o su più host c'è
  [expect](expect.md).
- Una porta attesa che la scansione non prova (fuori dal suo elenco di
  porte) risulta sempre in `missing_open`: l'elenco della scansione deve
  coprire l'inventario.
- Non distingue un host spento da un host con tutte le porte chiuse: se la
  scansione emette una lista vuota, tutte le porte attese risultano in
  `missing_open`.
- Ogni run è indipendente: un drift che persiste riemette `drift` a ogni
  esecuzione. Come evitare notifiche ripetute dipende dalla configurazione
  di `alert`.

## Sicurezza

- Non apre connessioni e non legge file: lavora solo sui dati in ingresso.
- Il `drift` contiene host e numeri di porta, nient'altro.

## Plugin collegati

- [import-inventory](import-inventory.md): l'inventario atteso.
- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
  [hello-scan](hello-scan.md): le scansioni che forniscono `open_ports`.
- [expect](expect.md): il confronto generico con una tabella di attesi.
- `alert` e `notify` ([PLUGINS.md](../PLUGINS.md)): l'allarme e la sua
  consegna.
