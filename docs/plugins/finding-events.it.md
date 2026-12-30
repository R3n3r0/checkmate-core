# finding-events

Categoria `diff`, nodo integrato nell'host: ID `finding-events@builtin`
(`services/findingevents`). Non è un plugin installabile né un binario:
compare nell'elenco dei plugin come [agent](agent.md) e
[sla-breaches](sla-breaches.md) e gira nel processo dell'host, perché deve
sapere cosa il run ha appena registrato nello storico dei finding, che un
plugin isolato non vede.

## Cosa fa

Un nodo a valle di uno scanner riceve **tutti** i finding che lo scanner ha
visto in questo run, anche quelli aperti da mesi: un notify collegato lì
ripete gli stessi avvisi a ogni giro. finding-events emette invece **cosa è
cambiato** nello storico in questo run:

| Porta | Contenuto |
|---|---|
| `new` | finding comparsi per la prima volta nel workflow |
| `resolved` | finding risolti da questo run |
| `reopened` | finding risolti che questo run ha ritrovato |
| `changed` | finding aperti con gravità, titolo o evidenze diversi dal run prima |
| `events` | tutti i precedenti insieme, ognuno col campo `event` |
| `result` | il riepilogo |

Ogni finding porta anche `owner`, `tags` e `criticality` del suo host (la
pagina **Asset** della console, `GET /api/assets`): un nodo a valle può
instradare per proprietario, per esempio
[list-ops](list-ops.md) con `where owner equals team-web` prima del notify
del team.

**Le porte vuote non si emettono.** Un run che non ha risolto nulla non ha
`resolved`, e un notify collegato a `resolved` non parte (risulta `SKIPPED`,
come a valle di un `filter` che non passa). `result` c'è sempre.

## Quando gira

Di norma l'host registra i finding **a fine run**, quando tutti i nodi hanno
finito (`services/findings/ingest.go`, `RecordRunNodes`): durante il run
nessun nodo può sapere cosa è nuovo o risolto. Per questo l'engine tratta
finding-events come una **barriera** (`flow.Opzioni.Barriera`):

1. il nodo parte **per ultimo**: quando, oltre ai suoi nodi a monte, il
   resto del run è fermo, cioè nessun nodo è in corso e nessun altro è pronto
   a partire. Anche i rami che non gli sono collegati hanno finito;
2. subito prima, una volta sola per run, il servizio dei workflow registra i
   finding raccolti fin lì (`findings.RecordRunPartial`) con le stesse
   regole di sempre, e passa al nodo le transizioni che ha appena scritto;
3. a fine run la registrazione completa riceve tutte le uscite, comprese
   quelle già registrate: ritrova gli stessi finding già aggiornati e **non
   duplica** gli eventi nello storico. Registra in più solo ciò che hanno
   emesso i nodi venuti dopo finding-events.

Le regole di proprietà non cambiano ([I finding](../plugin-dev/03-findings.md)):

- si risolve solo se gli esiti fin lì sono **tutti riusciti**. Un nodo
  fallito ferma il run prima della barriera, quindi finding-events non gira
  affatto; un errore dentro un giro di ciclo non ferma il run, ma in quel run
  non si risolve nulla (`result.resolution: false`);
- si risolvono solo i finding di un nodo **eseguito con successo che ha
  emesso `findings`**, anche vuota. Un ramo saltato, uno scanner che non ha
  guardato o un nodo riusato da una ripresa non risolvono nulla;
- i finding senza nodo o orfani (il loro nodo non c'è più nel workflow) non
  si risolvono qui ma, se è il caso, a fine run: non compaiono in
  `resolved`.

Il nodo va **fuori dai cicli**: dentro un giro fallisce ("non può stare
dentro un ciclo"). Dopo `collect` va bene. Più nodi finding-events nello
stesso workflow vedono le stesse transizioni (la registrazione avviene una
volta, prima del primo); quelli in fila partono uno dopo l'altro.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `min_severity` | stringa | — | Solo gli eventi dei finding da questa gravità in su (per `resolved` quella che il finding aveva) |
| `kind` | stringa | — | Solo quel kind, es. `cve` |
| `host` | stringa | — | Solo quell'host, come nella pagina Finding |
| `ignore_evidence` | booleano | false | Se attivo, `changed` riporta solo i cambi di gravità o titolo |
| `max_findings` | intero | 500 | 1–5000. Oltre, si tengono i più gravi e `result.truncated` lo dice |
| `include_suppressed` | booleano | false | Se attivo, emette anche `new`, `reopened` e `changed` dei finding soppressi dal [triage](../plugin-dev/03-findings.md#il-triage) (falsi positivi, rischi accettati non scaduti). `resolved` li riporta sempre, così un incidente aperto prima si chiude; `result.suppressed` conta quelli tolti |

I valori oltre il massimo vengono rifiutati, non ridotti; i campi sconosciuti
pure. La config si verifica quando si salva il workflow.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` (ingresso) | `findings` | Facoltativo, per leggere il flusso sul canvas. Il nodo riporta comunque gli eventi di **tutti** i nodi del run. Se è collegato e il ramo non spara, il nodo è saltato come ogni altro |
| `new`, `resolved`, `reopened`, `changed` | `findings` | Gli eventi di quel tipo, dal più grave |
| `events` | `findings` | Tutti gli eventi, dal più grave; a parità di gravità nuovi, riaperti, cambiati, risolti |
| `result` | `findingevents` | `total`, `by_event` (le quattro porte, sempre presenti), `by_owner` (`-` = senza proprietario), `run_id`, `resolution`, `truncated`, `max_findings`, `warning`, `note` |

Nessuna porta si chiama `findings`: l'host ingerisce solo quella, e un nodo
che riemettesse lì i finding risolti li riaprirebbe. finding-events non è
mai proprietario di un finding.

Ogni elemento è un finding nella forma comune (`asset`, `kind`, `key`,
`severity`, `title`, `detail`, `port`, `protocol`, `evidence`,
`references`) più:

| Campo | Contenuto |
|---|---|
| `event` | `new`, `resolved`, `reopened` o `changed` |
| `fingerprint`, `finding_id`, `workflow_id` | L'identità nello storico |
| `first_seen`, `last_seen` | RFC 3339 |
| `resolved_at` | Solo per `resolved` |
| `previous_severity`, `changes` | Solo per `changed`: la gravità di prima e cosa è cambiato (`severity`, `title`, `evidence`) |
| `owner`, `tags`, `criticality` | Metadati dell'host; vuoti (ma presenti) se l'host non ne ha |

`asset`, `kind` e `key` sono quelli salvati nello storico, gli stessi dello
scanner: un nodo a valle che ricalcola l'impronta ottiene quella dello
storico. È ciò che fa combaciare il `trigger` e il `resolve` di
[notify](notify.md) su PagerDuty.

Un cambio delle **sole evidenze** (un banner diverso, un punteggio EPSS
aggiornato) compare in `changed` con `changes: ["evidence"]`, ma non entra
nella storia del finding, dove "changed" vuol dire gravità o titolo diversi.
Con evidenze che cambiano a ogni run conviene `ignore_evidence`.

La tabella del nodo ha una riga per evento: `event`, `asset`, `severity`,
`title`, `owner`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Slack solo per le novità

```json
{"min_severity": "medium"}
```

notify riceve dalla porta `new` solo i finding comparsi in questo run, da
`medium` in su: il canale non si riempie degli stessi avvisi a ogni giro. Un
run senza novità non emette `new` e notify non parte.

```
nmap-scan ─services─▶ cve-lookup ─findings─▶ finding-events ─new─▶ notify (channel: slack)
```

### Al team web solo i suoi finding

```json
{"min_severity": "low"}
```

Gli host del team web hanno `owner: team-web` nella pagina Asset.
[list-ops](list-ops.md) tiene gli eventi del team e notify li manda sul suo
canale; un secondo ramo con un altro `owner` va a un altro canale.

```
http-headers ─findings─▶ finding-events ─events─▶ list-ops (owner = team-web) ─out─▶ notify (Slack del team)
                                         └─events─▶ list-ops (owner = team-infra) ─out─▶ notify (Slack infra)
```

### Incidenti PagerDuty aperti e chiusi

```json
{"min_severity": "high"}
```

La porta `events` va a notify con `channel: pagerduty`: i nuovi, riaperti e
cambiati aprono o aggiornano un incidente (`trigger`), i risolti lo chiudono
(`resolve`) con la stessa `dedup_key`, l'impronta del finding.

```
nmap-scan ─services─▶ kev-check ─findings─▶ finding-events ─events─▶ notify (channel: pagerduty)
```

## Esempio completo: instradare per proprietario

Un workflow con un trigger cron ogni ora controlla gli header HTTP dei siti
pubblici e avvisa ogni team solo delle novità sui suoi host.

1. Nella pagina **Asset** si assegna `owner: team-web` agli host del sito
   (es. `www.example.com`) e `owner: team-api` a quelli delle API.
2. Il workflow:

   | Nodo | Plugin | Config |
   |---|---|---|
   | `headers` | `http-headers` | i bersagli |
   | `eventi` | `finding-events` | `{"min_severity": "medium", "ignore_evidence": true}` |
   | `web` | `list-ops` | `{"op": "where", "key": "owner", "cmp": "equals", "value": "team-web"}` |
   | `api` | `list-ops` | `{"op": "where", "key": "owner", "cmp": "equals", "value": "team-api"}` |
   | `slack-web` | `notify` | `{"channel": "slack", "url_env": "SLACK_TEAM_WEB_URL"}` |
   | `slack-api` | `notify` | `{"channel": "slack", "url_env": "SLACK_TEAM_API_URL"}` |
   | `pager` | `notify` | `{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "critical"}` |

   ```
   http-headers ─findings─▶ finding-events ─events─▶ list-ops (team-web) ─out─▶ notify (slack-web)
                                            ├─events─▶ list-ops (team-api) ─out─▶ notify (slack-api)
                                            └─events─▶ notify (pagerduty, critical)
   ```

3. Al primo run tutti i problemi sono `new`: ogni team riceve i suoi. Ai run
   dopo, senza cambiamenti, finding-events non emette `events` e nessun
   notify parte. Quando il team web aggiunge l'header HSTS, il run dopo lo
   risolve: il canale del team riceve `checkmate: 1 finding risolti (…)` con
   la riga `:white_check_mark: *risolto*`, e l'eventuale incidente PagerDuty
   si chiude.

`list-ops` con zero elementi emette una lista vuota: notify, con
`only_if_any` (il default), non manda nulla.

## Limiti

- Il nodo vede ciò che è stato registrato **prima** di lui: i finding emessi
  da nodi a valle di finding-events si registrano a fine run e non compaiono
  nelle sue uscite.
- I finding orfani o senza nodo si risolvono a fine run, fuori dal nodo.
- Se un nodo venuto dopo emette la stessa impronta di un finding appena
  risolto, a fine run il finding risulta riaperto nello stesso run.
- In una ripresa (`POST /api/runs/:runId/resume`) il nodo riusato restituisce
  gli eventi del run ripreso; se invece viene rieseguito, i finding sono già
  stati registrati dal run ripreso e le sue porte saranno per lo più vuote.
- `owner`, `tags` e `criticality` sono quelli al momento del run.

## Sicurezza

- Non legge i finding di altri workflow: solo ciò che il run del suo workflow
  ha appena registrato, più i metadati degli host di quei finding.
- Non scrive nulla da sé: la registrazione anticipata è quella che l'host
  farebbe comunque a fine run, con le stesse regole.
- Gli errori del database restano nel log dell'host: al run arriva solo che
  la registrazione è fallita.

## Plugin collegati

- [notify](notify.md): avvisi solo per le novità, messaggi «risolto» e
  `resolve` su PagerDuty.
- [list-ops](list-ops.md): instradamento per `owner`, `criticality` o
  `event`.
- [sla-breaches](sla-breaches.md): anche i suoi ritardi portano `owner`,
  `tags` e `criticality`.
- [jira-ticket](jira-ticket.md), [github-issue](github-issue.md): un ticket
  solo per i finding nuovi.
