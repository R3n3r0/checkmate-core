# sla-breaches

Categoria `diff`, nodo integrato nell'host: ID `sla-breaches@builtin`
(`services/slabreach`). Non è un plugin installabile né un binario: compare
nell'elenco dei plugin come il nodo [agent](agent.md) e gira nel processo
dell'host, perché legge lo storico dei finding nel database, che un plugin
isolato non vede.

## Cosa fa

Emette come finding `sla-breach` i finding **aperti oltre la scadenza** della
politica SLA. La politica dà, per ogni gravità, quanti giorni ci sono per
correggere un finding dalla prima volta che è stato visto (`first_seen`):

| Gravità | Default |
|---|---|
| critical | 7 giorni |
| high | 30 giorni |
| medium | 90 giorni |
| low | 180 giorni |
| info | nessuna scadenza |

La politica si cambia in **Impostazioni → Scadenze SLA** (solo gli
amministratori; `GET`/`PUT`/`DELETE /api/settings/sla`). Vale per tutta la
console: le stesse scadenze danno i campi `due_at` e `overdue` dei finding,
il filtro «In ritardo» della pagina Finding (`GET /api/findings?overdue=true`)
e il contatore della Dashboard (`overdue_total`). Una modifica vale subito,
anche per i finding già aperti: le scadenze non sono salvate, si calcolano.

I finding che una persona ha segnato nella console come **rischio
accettato** (non scaduto) o **falso positivo** non sono mai in ritardo e il
nodo non li emette (vedi «Il triage» in
[03-findings](../plugin-dev/03-findings.md#il-triage)).

Con un trigger cron e [notify](notify.md) a valle, il workflow avvisa ogni
giorno (o ogni settimana) delle correzioni in ritardo.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `min_severity` | stringa | — | Solo i ritardi da questa gravità in su |
| `workflow_id` | intero | 0 | Solo i finding di quel workflow. 0 = tutti |
| `kind` | stringa | — | Solo quel kind, es. `cve`. Non `sla-breach` |
| `host` | stringa | — | Solo quell'host, come nella pagina Finding |
| `max_findings` | intero | 500 | 1–5000. Oltre, il nodo non emette `findings` (sotto) |

I valori oltre il massimo vengono rifiutati, non ridotti; i campi sconosciuti
pure. La config si verifica quando si salva il workflow.

## Ingressi e uscite

Il nodo non ha ingressi: è una sorgente, da far partire con un trigger.

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | Un finding `sla-breach` per finding in ritardo, dal più grave. Lista vuota se non c'è nessun ritardo. **Assente** se i ritardi sono più di `max_findings` |
| `result` | `slasummary` | `overdue`, `by_severity`, `policy`, `oldest_due_at`, `truncated`, `max_findings`, `warning` |

La tabella del nodo ha una riga per ritardo: `asset`, `severity`, `title`,
`kind`, `workflow_id`, `finding_id`, `fingerprint`, `first_seen`, `due_at`, `owner`,
`days_overdue`.

## Finding

- `kind`: `sla-breach`
- `asset`: quello del finding d'origine
- `key`: l'**impronta** (`fingerprint`) del finding d'origine
- `severity`: quella del finding d'origine
- `title`: `SLA superato: <titolo del finding d'origine>`
- `detail`: kind e key d'origine, la data di prima osservazione, i giorni
  concessi e la scadenza
- `port`, `protocol`: quelli del finding d'origine
- `evidence`: `fingerprint`, `finding_id`, `workflow_id`, `kind`, `key`,
  `first_seen`, `due_at`, `sla_days`, `members` (l'impronta d'origine, come i
  kind derivati di [finding-correlate](finding-correlate.md))
- `references`: le prime cinque del finding d'origine
- `owner`, `tags`, `criticality`: i metadati dell'host del finding d'origine
  (pagina Asset), vuoti ma presenti se l'host non ne ha. Non fanno parte del
  finding (l'ingest li ignora, l'impronta non cambia): servono ai nodi a valle
  per instradare, per esempio [list-ops](list-ops.md) con `where owner equals
  team-web` prima del notify del team. Anche la tabella ha la colonna `owner`

I giorni di ritardo **non** stanno nel finding, solo nella tabella: altrimenti
il ritardo risulterebbe "cambiato" a ogni run.

Il ritardo è un kind derivato con un'identità sua, salvato nel workflow che
contiene il nodo. Nasce al primo run che lo vede, resta aperto finché il
finding d'origine è aperto e in ritardo, e si risolve al primo run riuscito in
cui non lo è più: corretto (lo scanner l'ha risolto), oppure la politica gli
concede più tempo. Il finding d'origine resta dello scanner che l'ha prodotto.

I finding `sla-breach` non hanno a loro volta una scadenza: non compaiono fra
i ritardi, non contano nel contatore della Dashboard e il nodo non li rilegge.

Con più di `max_findings` ritardi il nodo non emette `findings`: una lista
parziale farebbe risolvere i ritardi rimasti fuori. Lo dice in
`result.warning`; i ritardi già aperti restano aperti.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo. Ogni workflow va fatto partire da un
trigger cron.

### Avviso giornaliero delle correzioni in ritardo

```json
{"min_severity": "high"}
```

Con un trigger `0 8 * * *` il nodo legge i finding high e critical aperti
oltre la scadenza; [notify](notify.md) manda il riepilogo dei ritardi, con
`only_if_any` per non scrivere nulla quando non ce ne sono.

```
sla-breaches ──findings──▶ notify
```

### Ticket per le CVE scadute di un workflow

```json
{"workflow_id": 3, "kind": "cve", "max_findings": 200}
```

Solo i finding `cve` del workflow 3. [jira-ticket](jira-ticket.md) apre un
issue per ogni CVE in ritardo, senza doppioni: l'impronta del finding
`sla-breach` è la stessa a ogni run.

```
sla-breaches ──findings──▶ jira-ticket
```

### Report settimanale dei ritardi

```json
{"max_findings": 1000}
```

Tutti i ritardi; [finding-filter](finding-filter.md) toglie i rischi
accettati, [markdown-report](markdown-report.md) li riassume per gravità e
asset, [notify](notify.md) li consegna.

```
sla-breaches ──findings──▶ finding-filter ──kept──▶ markdown-report ──report──▶ notify
```

## Limiti

- La scadenza parte da `first_seen`: un finding risolto e poi riaperto
  mantiene la data della prima osservazione, quindi può tornare subito in
  ritardo.
- La politica è una sola per tutta la console, per gravità: non si
  distinguono asset più o meno critici (per questo c'è
  [risk-score](risk-score.md)).
- Anche i kind derivati di altri nodi (`risk`, `correlation`, `compliance`)
  hanno una scadenza: per escluderli usare `kind` o
  [finding-filter](finding-filter.md).
- Il nodo legge lo stato al momento del run: un finding corretto ma non
  ancora riscansionato resta in ritardo finché lo scanner non lo risolve.

## Sicurezza

- Legge soltanto: non modifica finding, politica o workflow.
- Vede i finding di tutti i workflow (o di quello indicato): chi può creare un
  workflow con questo nodo può far uscire, con notify, titoli e asset dei
  finding in ritardo di tutta la console. È lo stesso accesso che quel ruolo
  ha già dalla pagina Finding.
- La politica la cambia solo l'amministratore (`middleware.SettingsAdmin`),
  e ogni modifica finisce nel log e nell'audit.
- Gli errori del database restano nel log dell'host: al run arriva solo che
  la lettura è fallita.

## Plugin collegati

- [notify](notify.md), [jira-ticket](jira-ticket.md),
  [github-issue](github-issue.md), [siem-forward](siem-forward.md):
  consegnano i ritardi.
- [finding-filter](finding-filter.md): rischi accettati per regola, da
  togliere prima della consegna; quelli accettati caso per caso nella
  console (triage) il nodo li esclude già da sé.
- [markdown-report](markdown-report.md): un report dei ritardi.
- [risk-score](risk-score.md): priorità per asset, complementare alle
  scadenze per gravità.
