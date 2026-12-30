# notify

Consegna un messaggio fuori dal sistema: webhook generico, Slack, Microsoft
Teams, PagerDuty o email.
È l'unico nodo che parla con il canale di notifica; credenziali e trasporto
stanno tutti qui.

Riceve:

- i **finding** di uno scanner, sulla porta `findings`: è la via
  consigliata per avvisare sui risultati di una scansione. La soglia la
  decide `min_severity`, non serve un nodo `alert` davanti;
- un **allarme** sulla porta `alert`: l'uscita di [alert](alert.md) (un
  drift, un esito di `expect`) o un testo qualunque, per esempio da
  `template` o `markdown-report`.

Il nodo **non** emette un'uscita `findings`: l'host attribuisce i finding al
nodo che li emette, e un nodo di consegna che li ripetesse ne diventerebbe
proprietario.

## Ingresso

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | Facoltativa. L'uscita `findings` di un plugin, la lista di liste di `collect` dopo un'iterazione, un finding singolo o l'esito intero di un nodo (un oggetto con un campo `findings`). Gli elementi non validi si scartano e si contano; a parità di impronta resta il più grave. Al massimo 10000 finding |
| `alert` | `any` | Facoltativa. Un oggetto con `title`, `severity`, `summary`, `fingerprint`, `details` (la forma di `alert`), o un dato qualunque: i campi mancanti si deducono |
| `attachment` | `attachment` | Facoltativa, solo per `channel: email`. Un file da allegare: `base64`, `filename`, `content_type`, come lo emette [findings-report](findings-report.md). Vedi [Allegati](#allegati) |

Serve almeno una fra `findings` e `alert`, altrimenti il nodo fallisce: un
allegato da solo non è un messaggio. Se arrivano
entrambe, il messaggio parla dei finding e l'allarme compare come riga di
contesto in testa (e come campo `alert` nel webhook).

`min_severity`, `max_items` e `only_if_any` valgono solo per i finding.
L'allarme della porta `alert` si consegna sempre, come prima: la sua soglia
è quella del nodo `alert`.

## Il messaggio dei finding

Dei finding si tengono quelli con gravità almeno `min_severity`, in ordine
di gravità decrescente, poi per asset, kind e key; se ne elencano i primi
`max_items`.

- **Titolo**: `checkmate: 5 finding (2 critical, 3 high) su 2 asset`. I
  conteggi sono quelli sopra la soglia.
- **Elenco**: una riga per finding con gravità, asset, porta e titolo.
- **Resto**: `… e altri K` se i finding sopra la soglia sono più di
  `max_items` (o se il testo supererebbe 30000 caratteri).
- **Piede**: la soglia e quanti finding sono rimasti sotto.

Con `only_if_any` (il default), se nessun finding supera la soglia non parte
nulla: le uscite sono `sent: false` e `reason: "nessun finding sopra la
soglia"`. Uno scanner che non trova niente non manda un messaggio vuoto a
ogni giro.

### Finding risolti

I finding che arrivano da [finding-events](finding-events.md) hanno il campo
`event` (`new`, `resolved`, `reopened`, `changed`) e i metadati dell'host
(`owner`, `tags`, `criticality`). Quelli con `event: resolved` sono finding
**chiusi**, e il messaggio li presenta così:

- **Titolo**, se sono tutti risolti: `checkmate: 2 finding risolti (1
  critical, 1 high) su 2 asset`; se sono una parte: `checkmate: 3 finding
  (…) su 3 asset, di cui 2 risolti`.
- **Riga** di un risolto: Slack `:white_check_mark: *risolto* _(high)_
  10.0.0.1 (23/tcp) — Telnet aperto`, email `[RISOLTO (high)] 10.0.0.1
  (23/tcp) — Telnet aperto`, Teams `RISOLTO (high)` in verde (`Good`).
- **Email**: con soli risolti l'oggetto comincia con `[RISOLTO]` invece che
  con la gravità; Slack e Teams usano `:white_check_mark:` e il verde nel
  titolo.
- **Webhook**: ogni finding porta `event`, `owner`, `tags`, `criticality`
  quando ci sono, e il corpo ha `resolved` (quanti risolti).
- **PagerDuty**: un `resolve` invece di un `trigger` (vedi sotto).

Un valore di `event` diverso dai quattro si ignora: il finding resta un
finding normale. Uno scanner collegato direttamente non manda mai `event`,
quindi i messaggi di sempre non cambiano.

### Slack

Un campo `text` in mrkdwn:

```
:rotating_light: *checkmate: 5 finding (2 critical, 2 high, 1 medium) su 4 asset*
:rotating_light: *critical* 10.0.0.2 (22/tcp) — OpenSSH vulnerabile a CVE-2024-6387
:rotating_light: *critical* 10.0.0.3 (443/tcp) — Altra CVE
:red_circle: *high* 10.0.0.1 (23/tcp) — Telnet aperto
… e altri 2
_soglia: medium · 1 sotto soglia_
```

Asset e titoli vengono da ciò che si è scansionato (banner, header, nomi nei
certificati). Prima di finire nel messaggio `&`, `<` e `>` diventano entità,
così `<!channel>`, `<@U123>` o `<http://attaccante|clicca qui>` restano testo
visibile invece di diventare menzioni o link camuffati; dopo ogni `@` va uno
spazio di larghezza zero, gli a capo diventano spazi. Asset e titoli sono
troncati a 120 e 200 caratteri.

### Email

Testo semplice (`text/plain; charset=utf-8`). Oggetto: `subject`, oppure
`[CRITICAL] checkmate: 5 finding (…) su 2 asset` con la gravità del finding
più grave. Il corpo ha lo stesso titolo, l'elenco (`[HIGH] 10.0.0.1 (23/tcp)
— Telnet aperto`), il resto e il piede.

#### Allegati

Con un valore sulla porta `attachment` il messaggio diventa
`multipart/mixed`: il testo, poi il file in base64. L'allegato arriva da un
nodo a monte dentro il JSON del flow e si tratta come dato non fidato:

- tipi ammessi: `application/pdf` (il contenuto deve cominciare con
  `%PDF-`), `text/html`, `text/csv`, `application/json` (deve essere un
  JSON valido: è la SBOM di [sbom-generate](sbom-generate.md)),
  `application/zip` (il pacchetto di evidence-pack, deve cominciare con
  `PK\x03\x04`); gli altri fanno fallire il nodo;
- al massimo 10 MiB decodificati (la lunghezza del base64 si controlla prima
  di decodificarlo);
- il nome si riduce a lettere e cifre ASCII, `.`, `-` e `_`, senza percorso
  né punti iniziali, al massimo 100 caratteri, con l'estensione del tipo (un
  nome con un percorso tiene solo l'ultimo elemento); vuoto diventa
  `allegato.<ext>`.

Un allegato non valido fa fallire il nodo invece di mandare l'email senza:
meglio saperlo al primo run. Webhook, Slack, Teams e PagerDuty non portano
file: con questi canali l'allegato si ignora e l'esito lo dice
(`allegato ignorato: solo il canale email porta file`).

### Microsoft Teams

Una [Adaptive Card](https://adaptivecards.io/) (versione 1.4) dentro un
messaggio con un allegato: la forma che accettano sia i webhook di
**Workflows** (Power Automate, modello "Post to a channel when a webhook
request is received") sia i vecchi **incoming webhook** dei connettori.

```json
{"type": "message", "attachments": [{
  "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": null,
  "content": {"type": "AdaptiveCard", "version": "1.4", "body": [
    {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "checkmate: 5 finding (…) su 4 asset", "weight": "Bolder", "color": "Attention"}]},
    {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "CRITICAL", "weight": "Bolder", "color": "Attention"},
                                          {"type": "TextRun", "text": " 10.0.0.2 (22/tcp) — OpenSSH vulnerabile a CVE-2024-6387"}]}
  ]}}]}
```

Il titolo e la gravità di ogni riga prendono il colore della gravità
(`Attention` per critical e high, `Warning` per medium, `Accent` per low).
Seguono `… e altri K` e il piede, come negli altri canali.

Asset e titoli finiscono **solo** in `TextRun` dentro `RichTextBlock`: a
differenza di `TextBlock`, un `TextRun` non interpreta il Markdown, quindi
`**urgente**` o `[clicca](http://attaccante)` in un banner restano testo. Le
menzioni di Teams richiedono entità esplicite nel payload, che il nodo non
mette mai. La card si ferma a 24 KiB (Teams rifiuta i messaggi oltre circa
28 KB): le righe che non ci stanno finiscono fra gli "altri".

La URL del webhook **è** il segreto: va in `url_env`. Serve `https`, salvo
`allow_insecure` (solo laboratorio). Un vecchio incoming webhook risponde
200 anche quando scarta il messaggio, con un testo come `Webhook message
delivery failed…`: il nodo lo tratta come un errore.

### PagerDuty

[Events API v2](https://developer.pagerduty.com/docs/events-api-v2/trigger-events/):
**un evento `trigger` per finding**, per i primi `max_items` finding sopra la
soglia (i più gravi), verso `https://events.pagerduty.com/v2/enqueue`. Per
la regione EU si indica `url: https://events.eu.pagerduty.com/v2/enqueue`.

`url` (o `url_env`) è accettata solo se è `https` su un host di
`pagerduty.com` (`events.pagerduty.com`, `events.eu.pagerduty.com`), sulla
porta 443, senza credenziali né query: dalla URL passa la routing key, e chi
scrive il workflow non deve poterla mandare a un server suo. Un host come
`events.pagerduty.com.example.com` o `evilpagerduty.com` è rifiutato, e
`allow_insecure` qui non vale: niente `http`, nemmeno in laboratorio.

```json
{"routing_key": "…", "event_action": "trigger", "client": "checkmate",
 "dedup_key": "29dbb35bfff333b35e1aae7ec5eea84e",
 "payload": {"summary": "[CRITICAL] OpenSSH vulnerabile a CVE-2024-6387 — 10.0.0.2 (22/tcp)",
             "source": "10.0.0.2", "severity": "critical", "component": "CVE-2024-6387",
             "group": "10.0.0.2", "class": "cve",
             "custom_details": {"fingerprint": "…", "asset": "10.0.0.2", "kind": "cve", "key": "CVE-2024-6387", "…": "…"}},
 "links": [{"href": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"}]}
```

| Gravità checkmate | `severity` PagerDuty |
|---|---|
| `critical` | `critical` |
| `high` | `error` |
| `medium` | `warning` |
| `low`, `info` | `info` |

- **`dedup_key` = impronta del finding.** PagerDuty raggruppa nello stesso
  alert gli eventi con la stessa chiave: un run successivo che ritrova il
  finding non apre un secondo incidente finché il primo è aperto. Per lo
  stesso motivo il nodo ritenta su 429 e 5xx senza rischio di doppioni, e
  rieseguire un run fallito a metà non duplica nulla.
- `summary` è troncato a 1024 caratteri; `custom_details` porta il finding
  senza evidenze, `detail` ≤ 1000 caratteri; `links` solo le URL `http(s)`,
  al massimo 5.
- Gli eventi partono uno alla volta. Se uno fallisce il nodo si ferma con
  l'errore (quelli già consegnati restano): conviene tenere `max_items`
  basso, PagerDuty limita gli eventi per integration key.
- La routing key (integration key del servizio, tipo "Events API v2") si
  indica per **nome** di variabile in `routing_key_env`. Non compare mai
  nelle uscite né negli errori, nemmeno se PagerDuty la riporta nella
  risposta.

#### Resolve dai finding risolti

Un finding con `event: resolved` (dalle porte `resolved` o `events` di
[finding-events](finding-events.md)) diventa un evento `resolve` con la
**stessa `dedup_key` del trigger**, l'impronta del finding, e chiude
l'incidente:

```json
{"routing_key": "…", "event_action": "resolve", "client": "checkmate",
 "dedup_key": "29dbb35bfff333b35e1aae7ec5eea84e"}
```

L'impronta si calcola nel nodo da `asset`, `kind` e `key`, sia per il
trigger sia per il resolve, e finding-events li emette come lo storico li ha
salvati (gli stessi dello scanner): trigger e resolve coincidono anche se il
trigger è partito da uno scanner collegato direttamente. Fanno eccezione solo
asset o key oltre 255 caratteri, che lo storico salva troncati.

- I resolve partono **anche sotto `min_severity`**: la gravità può essere
  scesa prima della correzione, e un resolve su un incidente mai aperto non
  fa nulla. Contano invece in `max_items`.
- Come il trigger, il resolve è idempotente: ritentarlo o ripeterlo non fa
  danni.

Il nodo resta senza stato: non chiude mai un incidente perché un finding
**non arriva più** in ingresso. L'assenza non dice che sia risolto: può
essere sotto `min_severity`, oltre `max_items`, filtrato a monte, o il
controllo può non essere avvenuto (host irraggiungibile). Lo dice solo lo
storico dei finding, attraverso finding-events, che segue le regole di
proprietà dell'host (si risolve solo se il nodo che produceva il finding ha
guardato in un run riuscito). Senza finding-events, gli incidenti si
risolvono in PagerDuty o con l'auto-resolve del servizio.

### Webhook

```json
{
  "source": "checkmate",
  "summary": "checkmate: 5 finding (2 critical, 2 high, 1 medium) su 4 asset",
  "min_severity": "medium",
  "total": 5,
  "assets": 4,
  "counts": {"critical": 2, "high": 2, "medium": 1, "low": 0, "info": 0},
  "below_threshold": 1,
  "omitted": 2,
  "findings": [
    {"fingerprint": "29dbb35bfff333b35e1aae7ec5eea84e", "asset": "10.0.0.2", "kind": "cve",
     "key": "CVE-2024-6387", "severity": "critical", "title": "OpenSSH vulnerabile a CVE-2024-6387",
     "port": 22, "protocol": "tcp"}
  ]
}
```

`counts` ha sempre le cinque gravità; `findings` ha al massimo `max_items`
elementi, con `port`, `protocol`, `detail` (≤ 1000 caratteri) e
`references` solo se ci sono. Le evidenze non partono: per mandare i finding
completi a un SIEM c'è [siem-forward](siem-forward.md), che firma anche le
richieste.

## Il messaggio dell'allarme

Invariato rispetto alle versioni precedenti:

- webhook: `{"title", "severity", "summary", "fingerprint", "details"}`;
- Slack: `{"text": ":rotating_light: *titolo* _(critical)_\nsommario\n`impronta`"}`;
- Teams: una card con `titolo (gravità)` colorato, il sommario e l'impronta;
- PagerDuty: un evento `trigger` con `summary` = `titolo: sommario`,
  `source: checkmate`, `class: alert`, i dettagli in `custom_details` (oltre
  16 KiB, un estratto) e `dedup_key` = impronta dell'allarme o, se manca,
  `checkmate-` più un hash di titolo e sommario. Un allarme senza impronta
  il cui sommario cambia a ogni run apre quindi un incidente nuovo ogni
  volta: meglio dargli un'impronta nel nodo `alert`;
- email: oggetto `[SEVERITÀ] titolo` (o `subject`), corpo con sommario,
  dettagli in JSON e impronta.

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `channel` | `webhook` \| `slack` \| `teams` \| `pagerduty` \| `email` | `webhook` | Obbligatorio |
| `url` | stringa | — | webhook/Slack/Teams. Se è un segreto (gli incoming webhook di Slack e Teams lo sono) usare `url_env`. Con `pagerduty` solo per cambiare endpoint (regione EU), e solo `https` su un host di `pagerduty.com` |
| `url_env` | stringa | — | **Nome** della variabile d'ambiente con la URL. Vince su `url`; se è vuota il nodo fallisce invece di ripiegare su `url` |
| `headers` | oggetto | — | Header aggiuntivi per webhook/Slack/Teams |
| `routing_key_env` | stringa | — | `pagerduty`, obbligatorio. **Nome** della variabile con la integration key (Events API v2) |
| `smtp_host`, `smtp_port` | stringa, intero | —, 587 | Email |
| `smtp_user` | stringa | — | Email. Senza utente non si autentica |
| `smtp_password_env` | stringa | — | **Nome** della variabile con la password SMTP |
| `from`, `to` | stringa, lista | — | Email: mittente e destinatari |
| `subject` | stringa | titolo del messaggio | Email |
| `tls` | `starttls` \| `implicit` \| `none` | `starttls` | Email |
| `allow_insecure` | booleano | false | Necessario per `tls: none`, o per proseguire se il server non offre STARTTLS. Con `teams` ammette una URL `http` (solo laboratorio). Con `pagerduty` non vale |
| `timeout_ms` | intero | 15000 | Per la consegna |
| `min_severity` | gravità | `info` | Solo finding |
| `max_items` | intero | 20 | Solo finding. Da 1 a 200. Con `pagerduty` è il massimo di eventi per esecuzione |
| `only_if_any` | booleano | true | Solo finding. Senza finding sopra la soglia non invia nulla |

## Uscite

| Porta | Contenuto |
|---|---|
| `sent` | `true` se il messaggio è partito, `false` se `only_if_any` l'ha fermato |
| `channel` | Il canale usato |
| `reason` | Solo con `sent: false`: `nessun finding sopra la soglia` |

Il nodo fallisce se il destinatario risponde con uno status ≥ 300, se la
connessione non riesce, se netguard blocca la destinazione o se la config
non è valida: una notifica persa in silenzio è peggio di nessuna notifica.

## Segreti e sicurezza

- I segreti non si scrivono nella config, che finisce nel database e nella
  console: si indica il **nome** di una variabile (`url_env`,
  `routing_key_env`, `smtp_password_env`), che l'operatore autorizza in `PLUGIN_ENV_ALLOW`, per
  esempio `PLUGIN_ENV_ALLOW=NOTIFY_*` con `NOTIFY_SLACK_URL=…`.
- **Legame segreto-host**: la password di `smtp_password_env` va solo a uno
  `smtp_host` a cui l'operatore l'ha legata in `PLUGIN_SECRET_HOSTS`
  (`NOTIFY_SMTP_PW@smtp.example.com`, vedi
  [SECURITY](../SECURITY.md#legame-segreto-host)); senza legame la mail non
  parte. `url_env` non serve legarla: la variabile contiene la URL intera,
  host compreso. La routing key di PagerDuty va solo a PagerDuty.
- Gli errori non riportano la URL (quelle di Slack contengono il token); del
  corpo di risposta di un destinatario che rifiuta si riporta un estratto di
  300 caratteri su una riga, con la URL oscurata in chiaro e in base64.
- La routing key di PagerDuty si toglie dagli errori, in chiaro e in base64,
  anche dai corpi di risposta; le richieste a PagerDuty non seguono redirect.
- Webhook, Slack, Teams, PagerDuty e SMTP passano da netguard: link-local e metadata cloud
  sono sempre bloccati, loopback e reti private con
  `NETGUARD_BLOCK_PRIVATE=1`.
- Chi modifica un workflow sceglie la destinazione: può mandare i finding (e
  la password SMTP autorizzata) a un server suo. Vedi
  [SECURITY.md](../SECURITY.md) (S6).

## Esempi

### Avviso Slack sui finding gravi

```json
{"channel": "slack", "url_env": "SLACK_WEBHOOK_URL", "min_severity": "high", "max_items": 20}
```

Un messaggio su Slack solo quando ci sono finding `high` o `critical`, per
esempio le CVE che [kev-check](kev-check.md) segnala come sfruttate. Se non
c'è nulla sopra la soglia, il nodo non manda niente (`only_if_any`).

```
nmap-scan ─services─▶ cve-lookup ─findings─▶ kev-check ─findings─▶ notify
```

### Email col riepilogo dei controlli web

```json
{"channel": "email", "smtp_host": "smtp.example.com", "smtp_port": 587,
 "smtp_user": "scanner@example.com", "smtp_password_env": "SMTP_PASSWORD",
 "from": "scanner@example.com", "to": ["security@example.com"],
 "subject": "Riepilogo controlli web", "min_severity": "medium"}
```

I problemi di certificato e di header da `medium` in su, in un'email sola.
`SMTP_PASSWORD` va elencata in `PLUGIN_ENV_ALLOW`.

```
tls-check ────findings─┐
http-headers ─findings─┴▶ notify   (una porta findings: usa merge o due nodi notify)
```

### Report settimanale in PDF per email

```json
{"channel": "email", "smtp_host": "smtp.example.com", "smtp_port": 587,
 "smtp_user": "scanner@example.com", "smtp_password_env": "SMTP_PASSWORD",
 "from": "scanner@example.com", "to": ["security@example.com"],
 "subject": "Report settimanale dei finding"}
```

Con un trigger cron il lunedì mattina, [findings-report](findings-report.md)
compone il report dei finding aperti: il riepilogo (porta `alert`) è il corpo
dell'email, il PDF (porta `attachment`) l'allegato. La pagina Finding della
console crea questo workflow dal dialog **Report pianificati**.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

### Card Teams sui finding da medium in su

```json
{"channel": "teams", "url_env": "TEAMS_WEBHOOK_URL", "min_severity": "medium", "max_items": 15}
```

Una Adaptive Card nel canale Teams con i problemi di certificato e di
header da `medium` in su. La URL del webhook (Workflows o incoming webhook)
è il segreto: sta in `TEAMS_WEBHOOK_URL`, da elencare in `PLUGIN_ENV_ALLOW`.

```
tls-check ────findings─┐
http-headers ─findings─┴▶ notify (channel: teams)
```

### Incidente PagerDuty per ogni CVE critica

```json
{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "critical", "max_items": 10}
```

Un evento `trigger` per ogni finding `critical` (al massimo 10 per run), con
l'impronta come `dedup_key`: finché l'incidente è aperto, i run successivi
che ritrovano la stessa CVE lo aggiornano invece di aprirne un altro. Per
chiuderlo quando la CVE è corretta, vedi l'esempio con finding-events qui
sotto.

```
nmap-scan ─services─▶ cve-lookup ─findings─▶ kev-check ─findings─▶ notify (channel: pagerduty)
```

### Webhook verso un sistema interno

```json
{"channel": "webhook", "url_env": "NOTIFY_WEBHOOK_URL", "min_severity": "info", "only_if_any": true}
```

Tutti i finding come JSON verso un servizio interno. L'indirizzo sta nella
variabile d'ambiente: chi legge il workflow non lo vede.

```
port-scan ─findings─▶ banner-grab ─findings─▶ notify
```

### Incidenti PagerDuty aperti e chiusi da finding-events

```json
{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "high", "max_items": 50}
```

Collegato alla porta `events` di [finding-events](finding-events.md): i
finding nuovi, riaperti e cambiati da `high` in su mandano un `trigger`, i
risolti un `resolve` con la stessa `dedup_key`, che chiude l'incidente. Un
run che non cambia nulla non emette `events` e il nodo non parte.

```
nmap-scan ─services─▶ kev-check ─findings─▶ finding-events ─events─▶ notify (channel: pagerduty)
```

### Slack del team web: novità e chiusure

```json
{"channel": "slack", "url_env": "SLACK_TEAM_WEB_URL", "min_severity": "low"}
```

[list-ops](list-ops.md) con `{"op": "where", "key": "owner", "cmp": "equals",
"value": "team-web"}` tiene gli eventi di finding-events degli host del team
web (il proprietario si assegna nella pagina Asset), e notify li manda sul
canale del team: i nuovi con la gravità, i risolti con «risolto». Un secondo
ramo con un altro `value` e un altro canale serve un altro team.

```
http-headers ─findings─▶ finding-events ─events─▶ list-ops (owner = team-web) ─out─▶ notify.findings
```

## Esempi di workflow

Avvisare sui risultati di una scansione (consigliato):

```
nmap-scan ──findings──▶ notify (channel: slack, url_env: NOTIFY_SLACK_URL, min_severity: high)
```

Con un'iterazione:

```
csv ──▶ port-scan ──findings──▶ collect ──out──▶ notify.findings (min_severity: medium, max_items: 50)
```

Un drift, che una gravità non ce l'ha:

```
baseline-diff ──drift──▶ alert (severity: high) ──alert──▶ notify
```

Un report completo per email:

```
port-scan ──findings──▶ markdown-report ──report──▶ notify (channel: email)
```
