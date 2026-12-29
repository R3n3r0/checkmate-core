# approval-gate

Categoria `transform`, nodo integrato nell'host: ID `approval-gate@builtin`
(`services/approvals`). Non è un plugin installabile né un binario: compare
nell'elenco dei plugin come il nodo [agent](agent.md) e gira nel processo
dell'host, perché apre una richiesta nel database, ferma il run e lo fa
proseguire quando arriva la decisione, anche giorni dopo e anche dopo un
riavvio del server. Un plugin isolato non vede il database e non sopravvive
al run.

## Cosa fa

Mette il run **in attesa** (stato `WAITING`) finché una persona **approva o
rifiuta**, poi lo fa proseguire da dove si era fermato:

1. al primo passaggio il nodo apre una richiesta di approvazione con titolo,
   messaggio, un riassunto dei dati arrivati su `in` e la scadenza, e la
   emette su `pending`. Collegata a [notify](notify.md), la richiesta arriva
   su Slack, Teams o email con il link alla pagina **Approvazioni** della
   console e, se il nodo li chiede, i due link firmati che decidono senza
   login;
2. il run finisce `WAITING`. Gli altri rami, quelli che non dipendono dal
   gate, girano fino in fondo; i nodi a valle di `approved`, `rejected` e
   `decision` restano saltati; [finding-events](finding-events.md), che
   gira quando il resto del run è finito, aspetta. Nessuna goroutine resta
   ferma: né il timeout del nodo (`FLOW_NODE_TIMEOUT`) né quello del run
   contano durante l'attesa;
3. qualcuno decide, dalla console o con un link firmato. La decisione vale
   una volta sola: la richiesta passa da `pending` a deciso con un UPDATE
   condizionato, e due decisioni nello stesso istante (due persone, una
   persona e la scadenza) non possono vincere entrambe;
4. **lo stesso run** passa da `WAITING` a `RUNNING` e riparte con le regole
   della ripresa: ciò che non dipende dal gate si riusa (non si riesegue la
   scansione), il gate si riesegue, trova la decisione ed emette su
   `approved` o `rejected` (più `decision`), i nodi a valle girano, poi
   finding-events. La richiesta non esce più su `pending`, quindi notify
   non la manda di nuovo.

Una richiesta non decisa entro `timeout_hours` **scade**: il controllo
periodico dell'host (ogni minuto, e subito all'avvio) la chiude come
`expired` e il run prosegue come dice `on_timeout`: `reject` esce su
`rejected` come un rifiuto, `fail` fa fallire il nodo e il run.

Al riavvio del server un run `WAITING` resta `WAITING` (solo i run `RUNNING`
diventano `FAILED`, vedi la ripresa); se la decisione era arrivata mentre il
server era spento o mentre il run finiva di fermarsi, il controllo all'avvio
lo fa proseguire.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `title` | stringa | `Approvazione richiesta` | Cosa si approva, su una riga, ≤ 200 caratteri |
| `message` | stringa | — | Spiegazione per chi decide, ≤ 2000 caratteri |
| `approver_role` | stringa | `operator` | Chi decide dalla console: `operator` (anche admin) o `admin`. Il viewer non decide mai |
| `approvers` | lista | — | Fino a 50 email SSO ammesse, oltre al ruolo. Vuota = chiunque abbia il ruolo. Con un elenco i token API non decidono |
| `timeout_hours` | intero | 72 | 1–720. Oltre, la richiesta scade |
| `on_timeout` | stringa | `reject` | `reject` (esce su `rejected`) o `fail` (il nodo fallisce) |
| `signed_links` | booleano | `false` | Due link firmati (approva, rifiuta) che decidono senza login. Richiede `CHECKMATE_PUBLIC_URL`. Non si combina con `approvers` |

I valori fuori scala e i campi sconosciuti vengono rifiutati; la config si
verifica quando si salva il workflow.

`CHECKMATE_PUBLIC_URL` è l'indirizzo con cui le persone raggiungono la
console (`https://checkmate.example.com`): serve a comporre i link delle
notifiche. Solo `https://`, o `http://` su loopback. Senza, il link alla
console è relativo (`/approvals?id=7`) e i link firmati non sono disponibili.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `in` (ingresso) | qualunque | Ciò che si approva, per esempio il piano di un nodo in dry run. Il riassunto (JSON, ≤ 4 KiB) va nella richiesta; il valore passa così com'è su `approved` o `rejected` |
| `pending` | `alert` | Solo al primo passaggio: `title`, `severity` (`info`), `summary` (messaggio, chi decide, scadenza e link), `fingerprint` (`approval-<id>`), `actions` (titolo e URL dei link), `details` (`approval_id`, `run_id`, `expires_at`, `console_url`, …). È la forma che notify consegna |
| `approved` | qualunque | Dopo un'approvazione: il valore arrivato su `in`, o la decisione se `in` non è collegato |
| `rejected` | qualunque | Dopo un rifiuto, o una scadenza con `on_timeout: reject` |
| `decision` | `approval` | `approval_id`, `title`, `status` (`approved`, `rejected`, `expired`), `decided_by`, `decided_via` (`console`, `link`, `timeout`), `comment`, `decided_at` |

Un plugin può dichiarare che un suo ingresso accetta **solo** ciò che
esce da `approved` (`RequiresApproval` sulla porta, vedi
[02-contract](../plugin-dev/02-contract.md)): è il caso della porta `plan`
di [remediation-pr](remediation-pr.md) in apply. L'host rifiuta il
workflow che collega quella porta a un altro nodo o a un'altra uscita del
gate, e a ogni esecuzione rifiuta un valore su quella porta che non sia
uscito da `approved` nello stesso run (anche da `POST
/api/plugins/execute`).

Il nodo non può stare dentro un ciclo (a valle di un iteratore e prima di
[collect](collect.md)): metterebbe in attesa un giro solo, e un ciclo non si
riprende a metà. Il run lo rifiuta con un errore chiaro.

## Finding

Nessuno: il nodo non emette `findings`. Durante l'attesa i finding dei nodi
già eseguiti si registrano come visti, ma nessuno si risolve, perché il run
non è riuscito; quando il run prosegue e riesce, i nodi eseguiti prima della
pausa contano come eseguiti dal run e i loro finding si risolvono come in un
run normale.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Approvazione prima di aprire i ticket

```json
{"title": "Apertura ticket per le CVE sfruttate", "message": "Controlla l'elenco prima di aprire i ticket", "timeout_hours": 24}
```

Gli high e critical di [kev-check](kev-check.md) passano da un'approvazione
prima di diventare issue [Jira](jira-ticket.md). `pending` va a
[notify](notify.md) (Slack) con il link alla pagina Approvazioni, dove un
operatore decide dopo l'accesso. Senza decisione in 24 ore la richiesta
scade e i ticket non partono.

```
nmap-scan ──▶ kev-check ──findings──▶ approval-gate ──approved──▶ jira-ticket
                                           └──pending──▶ notify
```

### Solo un amministratore indicato decide

```json
{"title": "Invio del report al cliente", "approver_role": "admin", "approvers": ["ciso@example.com", "secops-lead@example.com"], "timeout_hours": 72}
```

Decide solo chi è entrato con SSO con una delle email elencate e il ruolo
admin; i token API non bastano. Dopo l'approvazione il report passa
dall'ingresso `in` all'uscita `approved`, e da lì alla porta `attachment`
dell'email al cliente. Il rifiuto esce su `rejected`, che un secondo notify
trasforma in un avviso al team.

```
findings-report ──attachment──▶ approval-gate ──approved──▶ notify.attachment (email al cliente)
                                     └──rejected──▶ notify (team)
```

### Link firmati per email

```json
{"title": "Pubblicazione delle evidenze", "signed_links": true, "timeout_hours": 48, "on_timeout": "fail"}
```

Chi riceve l'email decide con un clic, senza login. Senza decisione in 48
ore il run fallisce, e si vede nello storico.

```
sla-breaches ──findings──▶ approval-gate ──pending──▶ notify (email)
```

## Limiti

- Si decide una richiesta alla volta, con una sola decisione: niente quorum
  («due approvazioni su tre») né deleghe.
- I bottoni interattivi di Slack (Block Kit) e Teams (Action.Submit)
  richiedono un'app o un bot registrati: il nodo usa invece link, alla
  console o firmati, che funzionano su ogni canale (Teams con
  Action.OpenUrl, i connector O365 sono dismessi da maggio 2026).
- Un workflow modificato mentre un run aspetta (un nodo, una config, un
  collegamento) non può più far proseguire quel run: alla decisione il run
  diventa `FAILED` con il motivo e le altre richieste del run vengono
  annullate. Rinomina e spostamenti dei nodi non contano.
- Un run `WAITING` non si riprende a mano (`POST /api/runs/:id/resume` dà
  409): prosegue da sé con la decisione. Un run `FAILED` con una richiesta
  ancora aperta sì: la ripresa ritrova la stessa richiesta (non ne apre
  un'altra e non la notifica di nuovo) e diventa il run che la decisione fa
  proseguire.
- Il trigger cron non aspetta: se un run è ancora in attesa, il run
  successivo apre una richiesta sua.

## Sicurezza

- **Chi decide.** Dalla console (`POST /api/approvals/:id/decision`) serve
  almeno il ruolo `approver_role`; il viewer è in sola lettura (Guard). Con
  `approvers` serve anche una sessione SSO con una di quelle email: un token
  API è condiviso, non dice chi è la persona. Chi ha deciso, da dove, quando
  e con quale commento resta nella richiesta; la richiesta HTTP, anche
  rifiutata, resta nell'audit log.
- **Link firmati.** Il token è `<id>.<a|r>.<scadenza>.<nonce>.<firma>`, con
  firma HMAC-SHA256 su tutto il resto, con una chiave derivata dalla chiave
  dei segreti del server (`CHECKMATE_SECRET_KEY` o `secret.key`, mai usata
  direttamente). Vale per una richiesta e una decisione sola (un link di
  rifiuto non diventa di approvazione), fino alla scadenza, e una volta: dopo
  la decisione nessun token della richiesta vale più. Il database tiene solo
  lo sha256 del nonce: chi lo legge, o un backup, non ricostruisce i link.
  Cambiare la chiave dei segreti invalida i link ancora aperti.
- Il token sta nel **frammento** dell'URL (`/approve#t=…`): il browser non lo
  manda con la GET della pagina, quindi non finisce nei log di accesso, nei
  proxy né nell'header Referer, e un'anteprima automatica del link (Slack,
  Teams, filtri antispam) non decide nulla. La pagina mostra la richiesta e
  decide solo quando la persona conferma, con una POST.
- Un link firmato decide **per chiunque lo abbia**: chi inoltra l'email
  inoltra la decisione. Per questo non si combina con `approvers`, e per le
  decisioni delicate conviene la pagina della console con l'accesso SSO.
- I link firmati arrivano ai nodi a valle (notify li deve consegnare) ma non
  restano nel database: negli output e negli errori salvati del run, di
  ogni nodo, il token è sostituito da `[segreto mascherato]`, quindi chi
  legge il dettaglio del run, anche viewer, non li riusa.
- Ogni token che non vale riceve la stessa risposta (403 «link non valido
  o scaduto»), senza dire se è malformato, scaduto o falsificato.
- Gli errori del database restano nel log dell'host: al run arriva solo che
  l'operazione è fallita.

## Plugin collegati

- [notify](notify.md): consegna la richiesta (`pending`) su Slack, Teams,
  email o webhook, e gli esiti.
- [jira-ticket](jira-ticket.md), [github-issue](github-issue.md),
  [servicenow-ticket](servicenow-ticket.md): azioni da far partire solo
  dopo l'approvazione.
- [remediation-pr](remediation-pr.md): il piano delle PR di correzione,
  calcolato in dry run, si apre solo dopo l'approvazione.
- [findings-report](findings-report.md): un report da approvare prima
  dell'invio.
- [finding-events](finding-events.md): gira dopo la decisione, quando il
  run prosegue.
