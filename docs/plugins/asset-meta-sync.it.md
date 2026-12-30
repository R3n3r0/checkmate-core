# asset-meta-sync

Categoria `inventory`, nodo integrato nell'host: ID `asset-meta-sync@builtin`
(`services/assetmetasync`). Non è un plugin installabile né un binario:
compare nell'elenco dei plugin come [sla-breaches](sla-breaches.md) e
[findings-report](findings-report.md) e gira nel processo dell'host, perché
**scrive** nella tabella dei metadati degli host (la pagina **Asset**), che un
plugin isolato non vede e non deve poter toccare.

## Cosa fa

Scrive proprietario, tag e criticità degli host a partire dalle righe dei
nodi a monte: un CSV esportato dalla CMDB, una CMDB o un inventario letti con
[http](http.md), più avanti `cmdb-import`. Così
[finding-events](finding-events.md), [sla-breaches](sla-breaches.md) e
[risk-score](risk-score.md) portano owner e criticità reali senza che
qualcuno li ricopi a mano nella console.

Per ogni riga il nodo trova l'host (con la stessa normalizzazione dei
finding: `http://10.0.0.5:8080/` e `10.0.0.5` sono lo stesso host), legge i
metadati che l'host ha già e calcola i nuovi:

- tocca **solo i campi elencati in `fields`**; le note restano della
  console;
- un campo vuoto o assente nella riga **non cancella** il valore salvato, se
  non con `clear_empty`;
- ogni valore passa dalla stessa validazione della pagina Asset (owner al
  massimo 200 caratteri, al massimo 20 tag di 50 caratteri, criticità
  `low`/`medium`/`high`/`critical`): una riga non valida viene **scartata e
  riportata**, non scritta a metà;
- un host ripetuto si applica con la prima riga; le successive sono
  scartate con il motivo (due righe in disaccordo sono un problema della
  sorgente, da non risolvere a caso).

Poi salva tutte le modifiche in **una transazione** (tutto o niente) e
registra nell'**audit log** un evento per host modificato, con il workflow e
il run che l'hanno fatto. Con `dry_run` calcola e mostra le modifiche senza
salvare nulla: è il modo di provare una sorgente nuova.

Il nodo non emette finding.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `fields` | lista | — | **Obbligatorio.** I campi da scrivere: `owner`, `tags`, `criticality` |
| `host_field` | testo | `host`, poi `asset`, poi `ip` | Campo della riga con l'host (IP, nome, rete CIDR o URL); con il punto per un campo annidato, es. `ci.ip` |
| `owner_field` | testo | `owner` | Campo con il proprietario |
| `tags_field` | testo | `tags` | Campo con i tag: una lista o un testo separato da virgole, punti e virgola o spazi |
| `criticality_field` | testo | `criticality` | Campo con la criticità (testo o numero) |
| `criticality_map` | oggetto | — | Valore della sorgente → criticità, es. `{"1": "critical", "2": "high"}`, al massimo 50 voci, senza distinzione fra maiuscole e minuscole. I valori già validi passano così come sono |
| `tags_mode` | `merge` \| `replace` | `merge` | `merge` aggiunge i tag della riga a quelli dell'host; `replace` li sostituisce |
| `clear_empty` | booleano | false | Un campo presente ma vuoto nella riga cancella il valore salvato |
| `create_missing` | booleano | true | Crea i metadati degli host che non li hanno ancora. Con false aggiorna solo quelli esistenti; un host scoperto da un run e non ancora confermato conta come nuovo |
| `confirm` | booleano | false | La sorgente è un inventario (una CMDB): gli host creati sono confermati, e quelli scoperti diventano confermati. I trigger sugli asset scansionano solo gli host confermati. Senza, gli host nuovi entrano da confermare e lo stato degli altri non cambia. Un host escluso resta escluso |
| `dry_run` | booleano | false | Calcola e mostra le modifiche senza scrivere |
| `max_rows` | intero | 1000 | 1–5000. Oltre, il nodo fallisce senza scrivere |
| `max_changes` | intero | 200 | 1–5000. Host da creare o aggiornare: oltre, il nodo fallisce senza scrivere. Con `dry_run` diventa un avviso |

I nomi dei campi ammettono lettere, cifre, `_`, `.` e `-` (al massimo 100
caratteri). I campi sconosciuti e i valori fuori scala vengono rifiutati, e
la config si verifica quando si salva il workflow.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `rows` | any | **Obbligatorio.** Una lista di oggetti, la lista di liste di [collect](collect.md) o un solo oggetto |
| uscita `result` | `assetsync` | `rows`, `hosts`, `created`, `updated`, `unchanged`, `rejected`, `dry_run`, `confirm`, `fields`, `max_changes`, `warning` (con dry_run oltre max_changes) |
| uscita `changes` | any | Una voce per host modificato (o che lo sarebbe) e per riga scartata, nell'ordine delle righe: `row`, `host`, `action` (`created`, `updated`, `would_create`, `would_update`, `rejected`), `owner`, `tags`, `criticality`, `previous` (i valori di prima), `reason` |

Nella console il nodo si vede come tabella: host, azione, valori nuovi e
motivo dello scarto (le prime 500 voci).

### Prima e dopo

Con `{"fields": ["owner", "criticality"], "owner_field": "team",
"criticality_field": "livello", "criticality_map": {"1": "critical", "2": "high"}}`
e le righe:

```json
[{"host": "10.0.0.5", "team": "rete", "livello": "1"},
 {"host": "https://shop.example.com/", "team": "e-commerce", "livello": "2"},
 {"host": "10.0.0.5", "team": "altro"},
 {"host": "non è un host", "team": "x"}]
```

il nodo scrive owner `rete` e criticità `critical` su `10.0.0.5`, owner
`e-commerce` e criticità `high` su `shop.example.com`, e scarta la terza riga
(«host già nella riga 1») e la quarta («non è un host»).

## Finding

Nessuno: il nodo scrive metadati, non emette l'uscita `findings`.

## Esempi

Proprietari e criticità da un CSV, prima in prova:

```
csv ──rows──▶ collect ──▶ asset-meta-sync {"fields": ["owner", "criticality"], "owner_field": "team", "dry_run": true}
```

Tolto `dry_run`, lo stesso workflow con un trigger cron tiene allineata la
pagina Asset.

Tag d'ambiente da un'API di inventario, con il token in una variabile
d'ambiente legata all'host dell'API:

```
http {"url": "https://cmdb.example.com/api/v2/servers", "method": "GET", "bearer_token_env": "CMDB_TOKEN"}
  ──out──▶ extract {"path": "servers"} ──out──▶ asset-meta-sync {"fields": ["tags"], "host_field": "ip", "tags_field": "labels", "tags_mode": "replace"}
```

Solo aggiornamenti, con campi annidati e cancellazione dei proprietari tolti
dalla sorgente:

```json
{"fields": ["owner"], "host_field": "ci.fqdn", "owner_field": "ci.support_group",
 "create_missing": false, "clear_empty": true}
```

Il resto della catena usa i metadati appena scritti:
`asset-meta-sync` in un workflow, e `nmap-scan → cve-lookup → risk-score`
in un altro, con risk-score che prende la criticità dalla pagina Asset.

## Limiti

- Scrive solo owner, tag e criticità: le note e la cancellazione di un host
  dalla pagina Asset restano della console.
- Un host ripetuto nella sorgente si applica una volta sola, con la prima
  riga.
- Senza `dry_run` scrive solo dentro un run di workflow: da
  `POST /api/plugins/execute` fallisce.
- Gira una sincronizzazione alla volta; due workflow che scrivono gli stessi
  host si alternano e vince l'ultimo.
- Una modifica dalla console fra la lettura e la scrittura fa fallire il
  nodo senza scrivere nulla: basta rieseguirlo.

## Sicurezza

- È un sink che modifica dati condivisi: `fields` è obbligatorio, i tetti
  `max_rows` e `max_changes` fermano una sorgente sbagliata prima che
  riscriva tutta la tabella, e la transazione evita sincronizzazioni a
  metà.
- Ogni modifica finisce nell'audit log (`Method` `SYNC`, `Role` `workflow`,
  attore `workflow N, run M`, host come `TargetID`); senza l'audit log il
  nodo non scrive.
- Chi può modificare un workflow può cambiare proprietari e criticità degli
  host: è lo stesso ruolo (operator) che può farlo dalla pagina Asset.
- I valori della sorgente sono dati non fidati: passano dalla validazione
  della console, e i messaggi riportano al massimo 80 caratteri di un host
  scartato.

## Plugin collegati

[http](http.md) con i segreti da variabili d'ambiente e [csv](csv.md) come
sorgenti, [extract](extract.md) e [map-fields](map-fields.md) per dare forma
alle righe, [collect](collect.md) per raccoglierle; a valle, nei run
successivi, [risk-score](risk-score.md), [finding-events](finding-events.md),
[sla-breaches](sla-breaches.md) e [findings-report](findings-report.md)
usano i metadati scritti.
