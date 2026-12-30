# findings-report

Categoria `transform`, nodo integrato nell'host: ID `findings-report@builtin`
(`services/findingsreport`). Non è un plugin installabile né un binario:
compare nell'elenco dei plugin come [agent](agent.md) e
[sla-breaches](sla-breaches.md) e gira nel processo dell'host, perché legge
lo stato attuale dei finding nel database, che un plugin isolato non vede.

## Cosa fa

Compone il report dei finding **come sono adesso**, con i filtri della
config, e lo emette in tre forme:

- `report`: un riepilogo Markdown da mandare con [notify](notify.md) (email,
  Slack, Teams): totali per gravità con il confronto con N giorni fa, nuovi e
  risolti del periodo, finding in ritardo sullo SLA, gli host più esposti, i
  10 finding più gravi;
- `html`: il report completo, lo stesso di **Finding → Esporta report → HTML**
  (`GET /api/reports/findings.html`);
- `attachment`: il report come file (PDF di default, oppure HTML o CSV) in
  base64, da collegare all'ingresso `attachment` di notify per il canale
  email.

Con un trigger cron il workflow `findings-report → notify(email)` manda il
report settimanale in PDF. Nella console il dialog **Report pianificati**
della pagina Finding crea il workflow e il trigger con i filtri correnti.

Il nodo è una **vista**: non emette l'uscita `findings`, quindi non apre, non
risolve e non diventa proprietario di nessun finding (vedi
[I finding](../plugin-dev/03-findings.md#i-quattro-modelli)).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `title` | stringa | `Report dei finding` | Titolo del report e del messaggio (al massimo 200 caratteri) |
| `workflow_ids` | lista di interi | — | Solo i finding di questi workflow (al massimo 100). Vuota = tutti |
| `hosts` | lista di stringhe | — | Solo questi host, come nella pagina Finding; `-` per i finding senza host (al massimo 100) |
| `kind` | stringa | — | Solo quel kind, es. `cve` |
| `min_severity` | stringa | — | Gravità minima: `info`, `low`, `medium`, `high`, `critical` |
| `tag` | stringa | — | Solo gli host con questo tag (pagina Asset) |
| `owner` | stringa | — | Proprietario esatto dell'host; `-` per gli host senza |
| `criticality` | stringa | — | Criticità minima dell'host: `low` … `critical`; `-` per gli host senza |
| `overdue` | booleano | `false` | Solo i finding aperti oltre la scadenza SLA |
| `triage` | stringa | `active` | `active` esclude i finding soppressi dal [triage](../plugin-dev/03-findings.md#il-triage) (rischi accettati non scaduti e falsi positivi), come la vista predefinita della console; `all` li tiene; `suppressed` solo quelli; oppure uno stato (`none`, `acknowledged`, `accepted_risk`, `false_positive`, `fixed_pending_verification`). Vale per totali, confronto e allegato |
| `include_resolved_days` | intero | 0 | 0–365. Aggiunge i finding risolti negli ultimi N giorni. Non con `overdue` |
| `compare_days` | intero | 7 | 1–365. Il periodo del confronto e dei nuovi/risolti |
| `max_findings` | intero | 500 | 1–5000. Finding elencati nell'HTML e nel PDF, dal più grave |
| `attachment` | stringa | `pdf` | `pdf`, `html`, `csv` o `none` |
| `max_attachment_bytes` | intero | 5242880 | 1024–10485760 (10 MiB). Tetto dell'allegato e dell'HTML, prima del base64 |

I filtri sono quelli di `GET /api/findings` (lista, export e report della
console), con più workflow e più host insieme. I valori fuori scala vengono
rifiutati, non ridotti; i campi sconosciuti pure. La config si verifica quando
si salva il workflow.

## Ingressi e uscite

Il nodo non ha ingressi: è una sorgente, da far partire con un trigger.

| Porta | Tipo | Contenuto |
|---|---|---|
| `report` | `report` | Il riepilogo Markdown |
| `alert` | `alert` | Lo stesso riepilogo come allarme: `title` (`<titolo>: N finding aperti`), `severity` (la più alta fra gli aperti, `info` se non ce ne sono), `summary`. Per l'ingresso `alert` di notify: dà l'oggetto dell'email e l'emoji di Slack |
| `html` | `html` | Il report HTML completo. **Assente** oltre `max_attachment_bytes` |
| `attachment` | `attachment` | `filename` (`findings-report-AAAA-MM-GG.pdf`), `content_type`, `base64`, `size`. **Assente** con `attachment: none` o oltre `max_attachment_bytes` |
| `result` | `reportsummary` | `open`, `open_by_severity`, `open_before`, `open_delta`, `compare_days`, `new`, `new_previous`, `resolved`, `overdue`, `report_total`, `report_shown`, `report_truncated`, `hosts`, `attachment_format`, `attachment_bytes`, `warning` |

La resa del nodo nella console è il riepilogo Markdown.

### Il riepilogo

```
**Report settimanale**
Generato il 2026-11-30 08:00 UTC
Filtri: Stato: aperti · Gravità minima: Media

**42 finding aperti** (+5 rispetto a 7 giorni fa, quando erano 37)
- Critica: 3 (7 giorni fa: 2, +1)
- Alta: 11 (7 giorni fa: 9, +2)
...

- Nuovi negli ultimi 7 giorni: 8 (nei 7 giorni prima: 3)
- Risolti negli ultimi 7 giorni: 4
- In ritardo sullo SLA: 6

**Host più esposti**
1. `10.0.0.5`: 12 finding, massima Critica, criticità Alta
...

**I 10 finding più gravi**
1. [CRITICAL] OpenSSH vulnerabile a CVE-2024-6387, `10.0.0.5:22/tcp` (`cve`) (in ritardo)
...
```

Solo grassetto ed elenchi, niente tabelle né intestazioni: si legge allo
stesso modo nel corpo di un'email, in Teams e in Slack (dove gli asterischi
doppi restano visibili). Titoli, asset e host arrivano da chi è stato
scansionato: i titoli passano per l'escape Markdown, asset, host e kind
stanno in uno span di codice senza backtick, e `@` e `#` sono neutralizzati.

- **Aperti e confronto**: gli aperti adesso e N giorni fa, per gravità, con
  gli stessi filtri (tranne `overdue`). Il passato si ricostruisce da
  `first_seen` e `resolved_at` come in `GET /api/findings/trend` (sotto,
  *Limiti*).
- **Nuovi e risolti**: gli eventi `new` e `resolved` degli ultimi N giorni,
  e i nuovi degli N giorni prima, sui finding che rispettano i filtri.
- **In ritardo sullo SLA**: gli aperti oltre la scadenza della politica SLA
  (Impostazioni → Scadenze SLA).
- **Host più esposti** e **finding più gravi**: le prime righe del report
  (5 host e 10 finding), nello stesso ordine.

### Dimensioni

Il PDF e l'HTML elencano al massimo `max_findings` finding; oltre, il report
dice da solo che è troncato (i totali contano tutto). Il CSV è invece
l'elenco completo, come l'export della console (fino a 50000 righe). Se il
file supera `max_attachment_bytes`, la porta `attachment` (o `html`) non
viene emessa e `result.warning` lo dice: il riepilogo parte lo stesso.

L'uscita del nodo è salvata nello storico dei run come ogni altra: un report
da 5 MiB pesa circa 7 MiB nel database per ogni run. Per un report
settimanale conviene restare sui default; per un report quotidiano, un
`max_findings` più basso o `attachment: none`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo. Ogni workflow va fatto partire da un
trigger cron.

### Report settimanale in PDF per email

```json
{"title": "Report settimanale", "min_severity": "medium", "compare_days": 7, "attachment": "pdf"}
```

Trigger `0 8 * * 1` (lunedì alle 8, ora del server). Due collegamenti verso
lo stesso [notify](notify.md) con `channel: email`: `alert → alert` per il
corpo e l'oggetto, `attachment → attachment` per il PDF.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

### Riepilogo giornaliero su Slack degli host critici

```json
{"min_severity": "high", "criticality": "critical", "compare_days": 1, "attachment": "none"}
```

Trigger `0 8 * * *`. Solo `alert → alert` verso notify con `channel: slack`:
Slack e Teams ricevono il testo, notify ignora un eventuale allegato.

```
findings-report ──alert──▶ notify (channel: slack)
```

### Report mensile di un team con i risolti

```json
{"title": "Team web, ultimo mese", "owner": "team-web", "include_resolved_days": 30, "compare_days": 30, "attachment": "csv"}
```

Trigger `0 8 1 * *`. I finding degli host con proprietario `team-web`,
compresi i risolti degli ultimi 30 giorni, e il CSV completo in allegato.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

## Limiti

- **Il passato è ricostruito.** Lo storico non salva lo stato dei finding
  giorno per giorno: "aperto N giorni fa" vuol dire `first_seen` prima di
  allora e non ancora risolto allora. Un finding risolto e poi riaperto
  perde la data della risoluzione (`resolved_at` torna vuoto), quindi risulta
  aperto anche nel periodo in cui era risolto; e conta con la gravità
  attuale anche nei giorni in cui ne aveva un'altra.
- I finding `sla-breach` (del nodo [sla-breaches](sla-breaches.md)) sono
  finding come gli altri e contano nei totali: per escluderli, un report
  per `kind` o per `workflow_ids` senza il workflow dei ritardi.
- Non ci sono esclusioni di triage nello storico: un rischio accettato con
  [finding-filter](finding-filter.md) cambia solo la vista dei nodi a valle
  di quel workflow, e qui conta ancora. Per escluderlo restano i filtri
  (`workflow_ids`, `hosts`, `kind`, `owner`).
- Il nodo legge lo stato al momento del run: un finding corretto ma non
  ancora riscansionato resta aperto finché lo scanner non lo risolve.

## Sicurezza

- Legge soltanto: non modifica finding, politica o workflow.
- Vede i finding di tutti i workflow (o di quelli indicati): chi può creare
  un workflow con questo nodo può far uscire, con notify, titoli e asset dei
  finding di tutta la console. È lo stesso accesso che quel ruolo ha già
  dalla pagina Finding (export e report); creare il workflow richiede il
  ruolo operator o admin.
- L'HTML è quello del report della console: il testo dei plugin passa da
  `html/template`, la pagina non ha script né risorse esterne.
- Gli errori del database restano nel log dell'host: al run arriva solo che
  la lettura è fallita.

## Plugin collegati

- [notify](notify.md): consegna il riepilogo (email, Slack, Teams, webhook)
  e, per email, l'allegato.
- [sla-breaches](sla-breaches.md): un finding per ogni ritardo, per i
  ticket; qui ci sono solo i conteggi.
- [markdown-report](markdown-report.md): un report dei finding di un run,
  invece che dello storico.
