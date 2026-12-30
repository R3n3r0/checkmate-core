# Design: un solo livello di policy, capacità dei plugin, runner e AI

Stato: **in corso**: fatti i passi 1-4 e il backend dei passi 5 e 6 (§6). Il
documento parte da quello che c'era nel codice e descrive come arrivarci a
piccoli passi, ognuno con i suoi test.

## 1. Il problema

Oggi la domanda "questo nodo può girare, con questi segreti, verso questi
bersagli, adesso?" ha risposte sparse in punti diversi, ognuno con le sue
regole:

| Meccanismo | Dove | Cosa decide |
|---|---|---|
| `PLUGIN_SECRET_HOSTS` | `plugins/segreti`, chiamato **dai plugin** | a quali host può andare un segreto |
| `PLUGIN_SECRET_TEAMS` | hook `prima` in `services/flow/stato.go` | quale team può usare un segreto |
| `NETGUARD_BLOCK_PRIVATE`, netguard | `plugins/netguard`, proxy dell'host | reti vietate alle connessioni |
| Perimetro dei team | `services/accesso`, `controller/perimetro.go` | cosa vede e lancia una persona |
| `accesso.NodiDiTutti` | lista scritta a mano | quali nodi leggono i dati di tutti |
| `targets` del nodo agente | `services/agent/targets.go` | dove può puntare l'AI |
| Controlli di `nlbuilder` | `services/nlbuilder/controlli.go` | bersagli e segreti di una bozza dell'AI |
| `approval-gate` | un nodo del workflow | se serve il sì di una persona |

In più, **tre liste diverse** decidono quali campi sono un bersaglio:
`campiHost` (flow), `chiaviBersaglio` (agente) e `paroleBersaglio`
(nlbuilder).

Le chiamate che l'agente fa agli strumenti vanno al registry direttamente
(`services/agent/executor.go`) e **non passano dall'hook `prima`**. L'AI ha
quindi controlli propri, paralleli a quelli dei nodi normali. Oggi i due
insiemi coincidono quasi del tutto, perché l'agente rifiuta i campi `*_env`.
Ma ogni regola nuova va scritta due volte, e prima o poi una delle due copie
resta indietro.

Ogni caso d'uso che manca (bersagli autorizzati, finestre di manutenzione,
runner remoti) aggiungerebbe un'altra riga a questa tabella.

## 2. Obiettivi e non obiettivi

**Obiettivi**

- Una sola funzione decide se un'esecuzione può partire. La chiamano tutti
  quelli che fanno partire un plugin: engine, agente, trigger, runner remoto.
- I plugin dichiarano cosa fanno. Le regole ragionano sulle capacità, non
  sui nomi dei plugin.
- Le regole stanno nel DB, si modificano dalla console e finiscono
  nell'audit log. Le variabili d'ambiente di oggi restano valide come
  configurazione di partenza.
- La decisione è deterministica e spiegabile: ogni rifiuto dice quale
  regola lo ha causato.

**Non obiettivi**

- Un linguaggio di policy generico (Rego, Cedar). Le regole sono poche e
  hanno una forma sola: se un giorno non bastano, si valuta un motore esterno.
- Spostare in policy il perimetro di lettura dei dati (liste, ID). Resta in
  `services/accesso`: è una questione di query, non di esecuzione.

## 3. Il modello

```
Decidi(Richiesta) → Decisione

Richiesta {
  Soggetto   { tipo: persona | token | trigger | agente | runner,
               nome, ruolo, team, perTeam }
  Workflow   { id, team }            // team "" = comune
  Nodo       { pluginID, capacità }   // dal manifest
  Bersagli   []Bersaglio              // host, IP, URL, CIDR, asset
  Segreti    []string                 // nomi delle variabili
  Quando     time.Time
  Origine    manuale | cron | asset-trigger | agente | api
}

Decisione {
  Esito   consenti | nega | approvazione
  Regola  string    // l'ID della regola che ha deciso
  Motivo  string    // leggibile, senza valori dei segreti
}
```

Il soggetto `agente` porta con sé il soggetto che ha lanciato il run: l'AI
non ha mai più permessi di chi l'ha avviata (vedi §8).

### 3.1 Capacità nel manifest

Nuovo campo di `plugincontract.Manifest`:

```go
// Effects dichiara cosa fa il plugin fuori dal suo processo. L'host lo
// usa per le regole di policy; un plugin che fa di più di quanto dichiara
// viene fermato da netguard e dal sandbox, non da questo campo.
Effects []Effect `json:"effects,omitempty"`
```

| Effetto | Significato | Oggi |
|---|---|---|
| `net:public` | si collega a host pubblici | quasi tutti gli scan |
| `net:private` | si collega a reti private | `nmap-scan`, `ssh-host-inventory`… |
| `intrusive` | può disturbare il bersaglio (carico, login, exploit) | `nuclei-scan`, `content-discovery`, `nmap-scan` con script |
| `reads:all-data` | legge i dati di altri workflow | `accesso.NodiDiTutti` |
| `writes:external` | scrive su sistemi esterni (ticket, PR, notifiche) | `jira-ticket`, `remediation-pr`, `notify` |
| `secrets` | legge segreti indicati in `*_env` | `NomiNellaConfig` |

`accesso.NodiDiTutti` diventa "i plugin con `reads:all-data`". Il test di
coerenza che c'è oggi in `test/teams_api_test.go` resta, ma confronta il
manifest invece di una lista.

Un plugin senza `effects` si tratta come `net:public` + `net:private` +
`intrusive`, cioè in modo prudente. Così un plugin di terzi non ottiene meno
controlli solo perché non dichiara nulla.

### 3.2 I bersagli si dichiarano nello schema

Le tre liste di nomi si sostituiscono con un'annotazione nel `ConfigSchema`:

```json
"host": {"type": "string", "x-target": "host"},
"cidrs": {"type": "array", "items": {"type": "string"}, "x-target": "cidr"}
```

Un solo vocabolario (`services/policy/bersagli.go`) sostituisce le tre
liste. Per i plugin che non usano ancora `x-target` si riconosce un campo dal
nome, in due modi:

- **stretto**, per l'agente: il nome intero o la sua ultima parola;
- **largo**, per nlbuilder: una parola qualunque del nome.

Alcune parole (`asset`, `resolver`, `sni`, `addr`, `uris`) valgono solo nel
modo stretto. In nlbuilder darebbero falsi allarmi su campi che sono
etichette o hanno default che la richiesta non nomina.

I campi host degli ingressi sono `policy.CampiDato`, con confronto esatto.
Fatto nel passo 1. Il controllo dei bersagli del passo 6 ne legge di più
(`CampiIngresso`, i campi dei `*_path`, senza maiuscole) e i tipi di
`x-target` sono quelli di `policy.TipiBersaglio` (§6, passo 6).

### 3.3 Le regole

Le regole hanno una forma sola: a chi si applicano, cosa permettono o
vietano, e con quale esito.

```json
{
  "id": "web-solo-suoi-domini",
  "team": "web",
  "match":  { "effects": ["net:public", "net:private"] },
  "targets": { "allow": ["*.web.example.com", "203.0.113.0/24"] },
  "effect": "consenti"
}
{
  "id": "niente-invasivi-in-orario",
  "team": "*",
  "match":  { "effects": ["intrusive"] },
  "when":   { "deny": ["lun-ven 08:00-19:00 Europe/Rome"] },
  "effect": "nega"
}
{
  "id": "rete-interna-con-approvazione",
  "team": "*",
  "match":  { "effects": ["net:private"], "origin": ["agente", "api"] },
  "effect": "approvazione"
}
```

**Valutazione**

1. Si raccolgono le regole del team del workflow più quelle `*`.
2. Basta una regola `nega` che corrisponde per rifiutare (vince sempre).
3. Una regola `approvazione` che corrisponde sospende il nodo: si crea una
   richiesta come quelle di `approval-gate`, con lo stesso flusso e gli
   stessi link firmati.
4. Per gli effetti di rete, ogni bersaglio deve stare nell'`allow` di
   almeno una regola `consenti`. Senza regole `consenti` per un team vale
   la modalità di compatibilità (§6).

Per confrontare un bersaglio con un modello si usano le funzioni che ci sono
già: `segreti.Corrisponde` e il `Perimetro` dell'agente, che rifiuta reti
più larghe di /16. Si portano in `services/policy` e i vecchi package le
richiamano da lì.

Le regole sui segreti (`PLUGIN_SECRET_HOSTS`, `PLUGIN_SECRET_TEAMS`) hanno
la stessa forma, con `secrets` al posto di `effects`.

Nel passo 6 la valutazione dei bersagli (punto 4) vale solo per l'effetto
`net:private`, si accende per team con una modalità (`off`, `registra`,
`applica`) invece di dipendere dall'esistenza di regole `consenti`, e una
regola `consenti` è solo `team` + `targets` (§6, passo 6). Dal passo 6b gli
stessi ambiti arrivano a netguard, che li applica alle connessioni vere del
plugin (§6, passo 6b).

Le finestre del secondo esempio, nel passo 7, sono un campo piatto come
`effects` e `origins`: `"windows": ["lun-ven 08:00-19:00 Europe/Rome"]`, una
condizione in più in AND, con `"outside_windows": true` per il contrario
(la regola vale fuori da tutte le finestre). Solo nelle regole `nega` e
`approvazione` (§6, passo 7).

Il terzo esempio (punto 3) è fatto nel passo 7: una regola `approvazione` ha
la forma di una `nega` (`"outcome": "approvazione"`). Fra il punto 2 e il 3
c'è il controllo dei bersagli quando nega (in `applica`): resta una
negazione, perché un'approvazione non porta un bersaglio dentro gli ambiti.
Le richieste non hanno link firmati (§6, passo 7).

## 4. Dove si applica

| Punto | Oggi | Dopo |
|---|---|---|
| Nodo dell'engine | hook `prima` (solo segreti per team) | `policy.Decidi` nell'hook `prima` |
| Strumento chiamato dall'agente | `targets` + chiavi bloccate | `policy.Decidi` **più** `targets`, che resta un restringimento in più |
| Bozza di `nlbuilder` | `controlli.go` | stesso estrattore; `Decidi` in modalità "spiega", che non blocca ma avvisa |
| Lancio da trigger sugli asset | nessun controllo sul bersaglio | `Decidi` prima di creare il run, per non creare run destinati a fallire |
| Runner remoto | non esiste | `Decidi` sul server prima di dare il job, e di nuovo sul runner (§7) |

Il plugin continua a chiamare `segreti.Legato` per conto suo: è una difesa
in più, non un sostituto. La lista gliela passa l'host, derivata dalle
regole.

## 5. Dati e API

- Tabella `policy_rules` con id, team, JSON della regola, abilitata,
  versione, autore e date. Ogni modifica va nell'audit log come le altre.
- Le API stanno sotto `/api/admin/policy` (CRUD solo admin) e
  `/api/policy/explain`. La seconda risponde, per un workflow e un nodo,
  cosa deciderebbe la policy e perché. Chi lavora per team la usa sui suoi
  workflow.
- La console ha una pagina Impostazioni → Policy e una spia sul nodo
  nell'editor: "questo nodo verrebbe rifiutato dalla regola X".
- Il run registra la decisione di ogni nodo (regola ed esito) accanto
  all'esito del nodo, per l'evidence pack.

## 6. Migrazione

Ogni passo si può rilasciare da solo e lascia la suite verde.

1. **`services/policy` con l'estrattore dei bersagli e i matcher.**
   Spostamento puro: agente, nlbuilder e flow usano il package nuovo, il
   comportamento non cambia. I test di oggi coprono già i casi.
2. **`Effects` nel manifest** dei plugin inclusi. `NodiDiTutti` si ricava
   dal manifest. Si aggiunge un test che fallisce se un plugin incluso non
   dichiara gli effetti. **Fatto**, con queste scelte:
   - `plugincontract.Effect` con le costanti `Effect*` (più `none`, per le
     trasformazioni pure, che non si combina con altri), `EffettiNoti`,
     `Effect.Known`, `Manifest.EffectsDeclared` e `Manifest.HasEffect`. Il
     default prudente di `HasEffect` è `net:public` + `net:private` +
     `intrusive`; non dà mai `reads:all-data`, `writes:external` né
     `secrets`, che passano da controlli che non si fidano del manifest.
   - `pluginhost.SanitizeManifest` toglie gli effetti sconosciuti e i
     doppioni, tiene l'ordine e scarta `none` insieme ad altri. Un elenco
     di soli valori sconosciuti diventa vuoto, cioè prudente.
   - Nodi integrati: `reads:all-data` per findings-report, sla-breaches,
     evidence-pack, exposure-graph e asset-meta-sync; `none` per
     finding-events e approval-gate (non mandano nulla da sé, lo fa
     notify); `net:public` + `net:private` + `intrusive` + `secrets` per
     agent (endpoint del modello scelto dall'amministratore, strumenti
     verso destinazioni anche private, scansioni attive, chiave del
     modello). Le chiavi derivate dell'host (link firmati, firma delle
     evidenze) non contano come `secrets`.
   - `accesso.NodiDiTutti()` è una funzione: parte dalla lista scritta a
     mano di prima (fail-closed) e l'avvio la sostituisce con
     `accesso.ImpostaNodiDiTutti`, dai plugin dell'elenco completo (nodi
     integrati compresi) che dichiarano `reads:all-data`. Il registry
     richiama l'avvio a ogni `Register` e `Unregister`
     (`Registry.AlCambio`), così installazioni e rimozioni lo aggiornano.
     Un plugin di terzi che dichiara `reads:all-data` finisce nell'elenco:
     ottiene più restrizioni, non più dati.
   - Il test `TestEffettiDeiPluginInclusi` in `plugins/manifestcheck`
     legge con `go/parser` i letterali `plugincontract.Manifest{...}` di
     ogni `plugins/<nome>` e chiede un `Effects` non vuoto di sole
     costanti note. `cmd/plugin-new` genera `net:public` + `net:private`
     con un rimando alla documentazione.
3. **`policy.Decidi` nell'hook `prima`**, con le sole regole ricavate dalle
   variabili d'ambiente (`PLUGIN_SECRET_TEAMS` per primo). È una modalità
   di compatibilità: senza regole `consenti` sui bersagli si consente tutto
   come oggi, ma la decisione si registra già nel run. **Fatto**, con
   queste scelte:
   - `services/policy`: `Richiesta`, `Decisione`, `Regola`, `Insieme`,
     `DaAmbiente` e `Decidi`. Una regola `nega` per ogni nome di
     `PLUGIN_SECRET_TEAMS` (ID `env:PLUGIN_SECRET_TEAMS:<NOME>`, origine
     `env`), che esclude i team a cui è concesso; il motivo è il testo
     dell'errore di `segreti.AmmessoAlTeam`, e un test confronta i due su
     molte liste. Senza rifiuti si consente con la regola `compatibilita`.
     Nessuna regola dà ancora `approvazione` (dal passo 7 sì); l'hook ferma
     un esito che non conosce invece di far partire il nodo.
   - L'hook `prima` (`services/flow/stato.go`, `policy.go`) rilegge
     l'ambiente a ogni nodo, come prima, e costruisce la richiesta senza
     query in più: team e workflow dal run del contesto; plugin e nodo dal
     nodo; effetti da `Manifest.HasEffect` per ogni costante nota, dal
     registry (default prudente se il plugin non li dichiara o non c'è
     più); segreti da `segreti.NomiNellaConfig`; bersagli dai campi della
     config riconosciuti da `CampoBersaglio` o dichiarati con `x-target`
     (tranne `email`), anche annidati e con più voci in una stringa, e
     dagli host degli ingressi (`HostDegliIngressi`, la stessa visita
     limitata dei metadati degli asset, fatta una volta sola per i due
     usi). Ogni host passa da `HostOf` e `NormalizzaHost`; se ne
     raccolgono al massimo 1000 e la richiesta ne tiene
     `policy.MaxBersagli` (256): quanti restano fuori lo dice il motivo
     registrato. Il nodo negato fallisce con lo stesso errore di prima.
     L'estrazione dei bersagli si fa solo se una regola li guarda
     (`Insieme.GuardaBersagli`, oggi sempre falso): su 100.000 finding in
     ingresso costava 30–70 ms e decine di MB per nodo, per un campo che
     nessuna regola di oggi legge. La visita degli ingressi resta quindi
     solo per chi chiede i metadati degli asset, come prima.
   - **Soggetto e Origine** arrivano nel contesto (`runctx.Lancio`,
     copiato in `runctx.Run.Lancio`) e dal passo 6b si salvano anche nel
     run (`WorkflowRun.Lancio`, JSON, sotto).
     `POST /api/workflows/:id/run`, `POST /api/runs/:id/resume` e
     `POST /api/workflows/:id/run-assets` li ricavano dal Principal: una
     sessione SSO è `persona` con origine `manuale`, un token della
     console è `apikey` e `API_TOKEN`/`ADMIN_TOKEN` sono `token`, entrambi
     con origine `api`; ruolo, team e `perTeam` sono quelli della
     credenziale. Un trigger cron è `trigger` ("trigger N") con origine
     `cron`, un trigger sugli asset lo stesso con `asset-trigger`.
   - **Cosa manca**: senza credenziali (loopback senza autenticazione)
     soggetto e origine restano vuoti; una ripresa ha il soggetto di chi
     riprende (quello del run ripreso solo se il contesto non ne ha uno).
     Un run che prosegue dopo un'approvazione lo ritrova dal passo 6b
     (`WorkflowRun.Lancio`). Il token `API_TOKEN`/`ADMIN_TOKEN` non ha nome. Nessun
     lancio ha ancora origine `agente`: arriva con il passo 4 (fatto: è
     l'origine delle chiamate dell'agente, non di un lancio).
   - **Registro**: la decisione va in `NodeRun.Policy` (JSON `{esito,
     regola, motivo}`, colonna senza tipo come `Output`), per nodo e giro
     del ciclo, anche quando nega. L'hook la mette in una mappa del run
     protetta da mutex con chiave nodo + iterazione, e il service la
     ritrova quando salva l'avanzamento e l'esito finale. Un nodo riusato
     da una ripresa non ne ha; un run che prosegue dopo una pausa tiene
     quelle dei nodi eseguiti prima. La pulizia dei run vecchi la lascia.
     La risposta del run la espone come `policy` (assente se vuota) e la
     console la mostra nel dettaglio del nodo.
4. **Le chiamate dell'agente passano da `Decidi`.** Questo chiude la
   doppia strada descritta in §1. **Fatto**, con queste scelte:
   - La costruzione della richiesta sta in `services/policy/nodo`
     (`Chiamata`, `Richiesta`, `Effetti`, `Bersagli`, `MotivoConTetto`),
     che importano sia `services/flow` sia `services/agent`: l'agente non
     può importare flow (flow importa i nodi integrati), e
     `services/policy` resta di sola libreria standard. Il package ha i
     tetti `MaxBersagli` (1000), `MaxVisite` e `MaxProfondita`, che flow
     riusa per `HostDegliIngressi`, rimasta in flow con la visita degli
     ingressi. `decidiNodo` ed `esitoDelNodo` restano in flow, e il
     comportamento del flow non cambia.
   - Nell'agente (`services/agent/policy.go`, chiamata da `stato.chiama`)
     la decisione viene **dopo** `verificaArgomenti`: `targets` resta un
     restringimento in più (§4), e la policy decide solo su chiamate già
     dentro il perimetro. La richiesta ha il soggetto del lancio
     (`runctx.Run.Lancio.Soggetto`), mai uno più ampio; origine `agente` al
     posto di quella del lancio; team e workflow dal run; il nodo agente da
     `runctx.NodoDi` (l'engine lo mette nel contesto di ogni nodo); plugin
     ed effetti dello strumento; segreti da `segreti.NomiNellaConfig` sugli
     argomenti (di solito nessuno, perché i `*_env` sono bloccati); bersagli
     dalle destinazioni già lette da `verificaArgomenti`, solo se una regola
     li guarda. Senza run nel contesto (test, `POST /api/plugins/execute`)
     soggetto e team restano vuoti, come per il flow. Le regole sono
     `policy.DaAmbiente(helper.GetEnv)`, rilette a ogni chiamata.
   - Una chiamata negata, o con un esito che l'agente non gestisce
     (l'approvazione), non parte: il modello riceve un errore con il motivo
     fra i delimitatori dei dati non fidati, come per un argomento fuori
     perimetro, e il passo è `rifiutato` e conta fra i rifiuti. La
     decisione (`{esito, regola, motivo}`, la forma di `NodeRun.Policy`) va
     nel campo `policy` del passo della traccia per ogni chiamata che arriva
     alla policy, anche consentita; i passi rifiutati prima (JSON non
     valido, limite di chiamate, perimetro) non ne hanno. La console la
     mostra nel passo e segna "rifiutato dalla policy" quello negato.
   - **Test**: con `PLUGIN_SECRET_TEAMS` il percorso intero non si può
     percorrere (il modello non può indicare segreti), quindi lo coprono
     un test della funzione di decisione dell'agente con un `*_env` negli
     argomenti e un test dell'esecuzione intera con una regola fatta
     apposta (`policy.Nuovo`), passata da un campo non esportato
     dell'`Executor` che solo i test del package possono impostare.
   - **Cosa manca**: le chiamate dell'agente non hanno un registro proprio
     fuori dalla traccia (nessuna riga nel run oltre al `NodeRun` del nodo
     agente, che ha la decisione sul nodo stesso). Nessuna regola guarda
     ancora l'origine `agente`: arriva con le regole nel DB (passo 5).
5. **Regole nel DB e pagina della console.** Le variabili d'ambiente
   diventano regole in sola lettura marcate `origine: env`. **Fatto il
   backend**, con queste scelte (la pagina della console è il passo dopo):
   - `policy.Regola` ha in più `Effetti` (si applica se il plugin ne ha
     almeno uno, con il default prudente di `Richiesta.Effetti`),
     `Origini` (se l'origine del lancio è una di queste; un'origine vuota
     non ne soddisfa nessuna), `AncheComuni` (con `Team` `*`, anche i
     workflow comuni, che nessuna regola toccava), `Nome` e `Descrizione`.
     Una regola si applica quando valgono tutte le condizioni non vuote.
     L'ordine fra più regole che negano resta: team preciso prima di `*`,
     poi le env prima delle db, poi l'ID. Le regole di
     `PLUGIN_SECRET_TEAMS` non cambiano (stesso ID, motivo ed esito, i
     test di equivalenza passano invariati, anche con regole db che non si
     applicano unite a quelle env).
   - Il motivo di una regola del DB lo compone l'host: `la regola "<nome>"
     nega l'effetto intrusive: <descrizione>` (o `la variabile X`,
     `l'origine agente`: il primo effetto della regola che il plugin ha,
     altrimenti il segreto, altrimenti l'origine). Nome e descrizione sono
     dati citati, su una riga: l'agente li riceve fra i delimitatori dei
     dati non fidati come ogni motivo.
   - Tabella `policy_rules` (`model.PolicyRule`): `id`, `name` (100),
     `description` (500), `team`, `except_teams`, `secrets`, `effects`,
     `origins` (liste separate da virgole come `APIKey.Teams`),
     `include_shared`, `outcome`, `enabled`, `created_by`, `updated_by`,
     `created_at`, `updated_at`. È nel backup, dopo `api_keys` e prima di
     `settings`. La versione delle regole è la riga `policy_rules_version`
     di `settings` (sotto).
   - Validazione (`services/policystore`): nome 1-100 e descrizione fino a
     500 caratteri senza caratteri di controllo; team `*` o un nome di team
     valido; `except_teams` nomi di team; effetti noti tranne `none`;
     origini note; segreti con la forma dei nomi di variabile
     (`segreti.NomeValido`, al massimo 25); almeno una condizione fra
     segreti, effetti e origini (negare tutto a un team si scrive con gli
     effetti, non per omissione); `include_shared` solo con team `*`; esito
     solo `nega` (`approvazione` è arrivata con il passo 7, `consenti` con le
     regole sui bersagli del passo 6); al massimo 200 regole. Le liste si
     salvano senza doppioni, effetti e origini nell'ordine del
     vocabolario.
   - **Cache.** Lo store tiene in memoria le regole abilitate (un
     `policy.Insieme` dietro un `atomic.Pointer`): l'hook dei nodi e
     l'agente chiamano `Insieme(getenv)`, che rilegge le variabili come
     prima e vi unisce le regole del DB senza query (`policy.Unisci`).
     Ogni scrittura scrive, nella stessa transazione, una versione nuova
     (12 byte casuali in esadecimale) nella riga `policy_rules_version`,
     e ricarica subito le regole sull'istanza che scrive. Un controllo in
     background ogni 30 s legge solo quella riga e ricarica le regole se è
     cambiata. Si è scelta una riga di versione invece di `count` e
     `max(updated_at)`: non dipende dagli orologi delle istanze né dalla
     risoluzione dei timestamp, e una cancellazione cambia la versione come
     una modifica. La versione si legge prima delle regole, così una
     scrittura che arriva in mezzo lascia in memoria regole più nuove della
     versione (si ricaricano al giro dopo), mai più vecchie. Una riga
     cambiata a mano nel DB, senza versione, si vede solo al prossimo
     avvio o alla prossima scrittura.
   - **Uso.** `flow.Service.UsaPolicy` e `agent.Executor.Policy` ricevono
     lo store dall'avvio (`policy.Fonte`); senza (i test),
     `policy.RegoleDa` dà le sole variabili come prima.
   - **API.** `GET/POST /api/admin/policy/rules`, `PUT/DELETE
     /api/admin/policy/rules/:id` (`:id` è il numero della riga o `db:N`;
     un ID `env:…` risponde 409), solo admin e tutte nell'audit log con
     l'attore (`OpsAdmin`, come i token API); `created_by`/`updated_by`
     sono l'attore. La lista dà prima le regole env (`source: env`,
     `read_only`), poi quelle del DB anche disabilitate. Al posto di
     `/api/policy/explain` (§5) la previsione è `GET
     /api/workflows/:id/policy?origine=manuale`, sotto il workflow così che
     il perimetro dei team sia quello della sua lettura (`PerimetroTeam`):
     per ogni nodo `node_id`, `node_name`, `plugin_id`, `esito`, `regola`,
     `motivo`, con il soggetto di chi chiede e la config salvata con i
     parametri ai default, senza ingressi; il motivo comincia con
     "previsione, …". Per il nodo agente è la decisione sul nodo, non sulle
     chiamate che farà (quelle hanno origine `agente`: chiedere la
     previsione con `?origine=agente` dice cosa succederebbe a uno
     strumento con quel plugin).
   - **Cosa manca**: la pagina della console e la spia nell'editor; una
     regola non può ancora dare `approvazione`; le regole env non si
     possono disattivare dalla console (si cambiano nell'ambiente).
6. **Bersagli autorizzati per team** (caso 28): si attivano per team,
   uscendo dalla compatibilità con un interruttore per team. In modalità
   "solo registra" si vede cosa verrebbe rifiutato prima di applicarlo.
   **Fatto il backend**, con queste scelte (la pagina della console è il
   passo dopo). Il controllo preventivo da solo era un **avviso**: due
   review lo hanno aggirato (vedi **Limiti** sotto), e `applica` è rimasto
   spento finché gli ambiti non sono arrivati a netguard (passo 6b, sotto):
   - **Interruttore di applica.** `policystore.ApplicaDisponibile`
     (costante) dice se lo store accetta `applica`: `false` nel passo 6,
     `true` dal passo 6b. A `false`, `PUT /api/admin/policy/modes/:team`
     con `applica` risponde 400 con `applica non è disponibile in questa
     versione: …` (`policystore.ErrApplicaNonDisponibile`), e una riga
     `applica` letta dal DB vale `registra`, con un avviso nel log. `GET
     /api/admin/policy/modes` dà `applica_disponibile`, e la console non
     offre `applica` se è falso.
   - **Ambiti autorizzati.** Sono regole del DB con `outcome: "consenti"`
     e una colonna nuova `targets` (lista separata da virgole, senza tipo
     esplicito come `NodeRun.Output`: 256 voci non entrano in un varchar).
     Hanno solo `team` (`*` per tutta l'azienda, o un team) e `targets`,
     da 1 a 256 voci lette con `policy.OpzioniPerimetro` (le stesse del
     perimetro dell'agente: niente `*`, reti al massimo /16 e /112, nomi
     validi, niente link-local, multicast o non specificati) e salvate
     normalizzate, senza doppioni e in ordine; `secrets`, `effects`,
     `origins`, `except_teams` e `include_shared` vuoti. Una regola `nega`
     non può avere `targets`. In `policy.Regola` sono `Bersagli
     []Modello`, già analizzati; una voce che non si legge (una riga
     cambiata a mano) si salta e si logga, perché un ambito in meno
     restringe.
   - **Modalità per team.** Tabella `policy_target_modes`
     (`model.PolicyTargetMode`: `id`, `team` unico, `mode` fra `off`,
     `registra` e `applica`, `updated_by`, `updated_at`). Il team `*` è la
     modalità dei team senza una riga propria; nessuna riga è `off`
     ovunque, cioè il comportamento di prima. Le modalità stanno nel
     backup (dopo `policy_rules`, prima di `settings`) e nella stessa cache
     delle regole, con la stessa versione: ogni scrittura di una modalità
     scrive una versione nuova. Una modalità sconosciuta scritta a mano
     vale `registra` (prima valeva `applica`), con un avviso nel log: chi
     l'ha scritta voleva accendere il controllo, ma `applica` non si dà
     senza averlo scelto. Nell'`Insieme` sono una mappa team → modalità
     (`ConModalita`), che `Unisci` porta nell'unione.
   - **API.** `GET /api/admin/policy/modes` → `{items: [{team, mode,
     updated_by, updated_at}]}` in ordine di team; `PUT
     /api/admin/policy/modes/:team` con `{mode}` (`*` o un nome di team
     valido, normalizzato; `applica` è 400 finché non è disponibile),
     `DELETE /api/admin/policy/modes/:team` (404 se non c'è). `GET` dà
     anche `applica_disponibile`. Solo admin e nell'audit log come le altre
     rotte sotto `/api/admin/`. La lista delle regole dà anche `targets`.
   - **Decisione** (`services/policy/ambiti.go`), in quest'ordine:
     1. le regole `nega` (env e DB) come prima: se una si applica, nega;
     2. il controllo dei bersagli vale solo se la richiesta ha l'effetto
        `net:private` (per il passo 2 vuol dire "si collega a host scelti
        dalla config o dagli ingressi": i plugin solo `net:public` parlano
        con API a host fisso e i loro campi `host` sono etichette), il
        workflow è di un team, o è un workflow comune lanciato da chi
        lavora per team (vedi **Workflow comuni** sotto), e la modalità
        del team, o di `*`, non è `off`;
     3. i bersagli autorizzati sono l'unione dei `Bersagli` delle regole
        `consenti` abilitate del team e di `*`; ogni bersaglio della
        richiesta deve stare in almeno un modello: `Modello.Corrisponde`
        per un host o un indirizzo (anche IPv4-mapped),
        `Modello.CorrispondeRete` per una rete scritta in un campo (una
        rete IPv4-mapped si riporta a IPv4). Il confronto è sul testo,
        senza DNS, come il perimetro dell'agente;
     4. `Richiesta.BersagliIncompleti` dice che chi l'ha costruita non ha
        potuto raccogliere tutti i bersagli; `policy.MaxBersagli` sale a
        1000, lo stesso tetto della raccolta di `services/policy/nodo`,
        così un nodo con qualche centinaio di host si verifica per intero.
        `Richiesta.BersagliAmbigui` sono i valori ambigui (vedi **Valori
        ambigui** sotto), al massimo `policy.MaxAmbigui` (20), descritti
        per il motivo (`"10.0.0.*" (host)`, `un numero (ip)`); oltre, la
        richiesta è anche incompleta;
     5. con bersagli fuori, ambigui o incompleti: in `applica` nega con regola
        `bersagli:<team>` e motivo `il bersaglio X non è negli ambiti
        autorizzati del team "T"` (`i bersagli X, Y… (e altri N)` per più
        d'uno, al massimo 5 elencati in ordine; `, che non ne ha` se il
        team non ha ambiti), `valori che non indicano in modo univoco un
        host, un indirizzo o una rete (…): "10.0.0.*" (host), …` o
        `troppi bersagli per verificarli tutti (oltre 1000): dividi
        l'ingresso`, uniti con `; `; in `registra` consente con
        `Decisione.SoloRegistra` e motivo `solo registra: avrebbe negato:
        <motivo>`. Altrimenti consente con regola `bersagli:<team>` e
        motivo `N bersagli negli ambiti autorizzati`, o, senza bersagli,
        `nessun bersaglio dichiarato nella config o negli ingressi`.
     `Insieme.GuardaBersagli` è vero se c'è almeno una modalità diversa da
     `off`: flow e agente estraggono i bersagli solo allora.
   - **Valori ambigui** (fail-closed). Un controllo sul testo vale solo se
     la policy e il plugin leggono lo stesso host. Con
     `plugincontract.HostOf` non era così: `ok.example.com:1@evil.com` era
     `ok.example.com` per la policy (`net.SplitHostPort` non guarda la
     porta) ed `evil.com` per un plugin web (`url.Parse("https://"+v)`), e
     i valori che `HostOf` non leggeva (`10.0.0.*`, `a.com|b.com`,
     `10.1.0.5%eth0`, `workflow`) sparivano senza rendere la richiesta
     incompleta. Ora c'è un parser solo, `policy.BersaglioDi(v, tipo)
     (host string, rete bool, ok bool)` (`services/policy/bersaglio.go`),
     senza DNS, usato dal flow, da `nodo.Bersagli` e dal perimetro
     dell'agente (`HostOf` resta per i metadati degli asset, che non sono
     un controllo). In `registra` e `applica` ogni valore di un campo
     bersaglio (config, `x-target`, campi letti dagli ingressi) che
     `BersaglioDi` non riduce a **un** host, indirizzo o rete è ambiguo e
     rende la richiesta non verificabile: mai scartato in silenzio. Le
     stringhe vuote si ignorano. Dopo aver tolto gli spazi agli estremi
     `BersaglioDi` ammette:
     - un hostname di almeno due etichette (lettere, cifre, `-`, `_`; al
       più 63 byte l'una e 253 in tutto; l'ultima non di sole cifre né
       `0x…`), o `localhost`;
     - un IPv4 in quattro ottetti decimali, un IPv6 (anche `[v6]`);
       un IPv4-mapped vale come IPv4;
     - `host:porta` e `[v6]:porta` con porta di sole cifre fra 1 e 65535;
     - una rete CIDR con un indirizzo (`10.1.0.0/24`, ridotta alla rete);
     - una URL con uno schema noto (`http`, `https`, `ws(s)`, `ldap(s)`,
       `ssh`, `sftp`, `smtp(s)`, `imap(s)`, `pop3(s)`, `ftp(s)`, `tcp`,
       `udp`, `tls`, `rdp`, `vnc`, `smb`, `snmp`, `ntp`, `dns`, i database,
       `amqp(s)`, `mqtt(s)`, `kafka`, `git`, `rtsp`, `sip`, `docker`,
       `oci`), senza credenziali, con un host come sopra e la porta
       numerica; `mailto:utente@dominio` vale il dominio;
     - senza schema, `host[:porta]` seguito da un percorso, solo se
       `url.Parse("https://"+v)` legge lo stesso host e nessuna
       credenziale.

     Rifiuta: caratteri di controllo, spazi interni e byte non ASCII (un
     nome internazionalizzato si scrive in punycode: `。` è un punto per
     IDNA, non per la policy); `\`, `|`, `*` (i modelli con `*` stanno
     negli ambiti, che non passano di qui), `"`, `<`, `>`, `^`, `` ` ``,
     `{`, `}`; `@` fuori da `mailto:` (e dai campi `email`, che non si
     leggono); `%` nell'host o nella porta (le zone IPv6); `nome/N` (nmap
     scansiona la rete /N intorno all'IP del nome) e reti che non si
     leggono (`/33`); uno schema sconosciuto (`file`, `gopher`); una porta
     non numerica, vuota, 0 o oltre 65535; un nome di una sola etichetta
     (`workflow`, `intranet`: il resolver gli aggiunge il dominio di
     ricerca, che la policy non conosce; `localhost` no, perché si risolve
     sempre in loopback); gli IP in forme non canoniche (`2130706433`,
     `0x7f.1`, `10.1.5`, `010.1.0.5`: per `inet_aton` sono indirizzi, per
     la policy sarebbero nomi). I test `TestStessoHostDellaPolicy`
     (`plugins/httpheaders`) e `TestStessoBersaglioDellaPolicy`
     (`plugins/nmapscan`) verificano che, per i valori che entrambi
     accettano, il plugin si colleghi a ciò che la policy ha controllato.
   - **Tipi di `x-target`** (`policy.TipiBersaglio`): `host` (il default),
     `url`, `cidr`, `hostport`, `domain` e `registry` si leggono tutti come
     sopra (il tipo dice cosa il plugin si aspetta, ma uno stesso valore
     non si legge in due modi in due campi); `email` è un destinatario,
     non un bersaglio di rete, e la policy lo ignora come prima
     (l'agente ne confronta il dominio col perimetro); `image` è un
     riferimento a un'immagine `[registry/]repository[:tag][@digest]`, e
     il bersaglio è il registry: il primo segmento se contiene `.` o `:` o
     è `localhost` (letto come `host[:porta]`), altrimenti `docker.io`
     (`policy.RegistryPredefinito`). Un tipo sconosciuto si legge come
     `host`. Senza `x-target` il tipo viene dal nome
     (`policy.TipoDelCampo`): `image`, `images` e `*_image` sono `image`,
     `registry`, `registries` e `*_registry` sono `registry` (parole
     nuove del vocabolario, solo nella lettura stretta), il resto `host`.
     `origins` di edge-shield non entra nel vocabolario (darebbe un
     bersaglio anche a `max_origins`, un numero, e l'agente rifiuterebbe
     la chiamata): lo dichiara il plugin con `x-target`.
   - **Ingressi** (`nodo.ValoriDegliIngressi`). Si leggono come campi
     bersaglio, a qualunque profondità e senza badare alle maiuscole, le
     chiavi di `policy.CampiDato` (`asset`, `host`, `ip`, `target`,
     `hostname`), di `policy.CampiIngresso` (`url`, `urls`, `address`,
     `addr`, `repo_url`, `subdomains`: `url` è quello che js-secrets legge,
     `repo_url` quello che repo-scan legge in `source`) e, per il nodo,
     l'ultimo segmento che non è un indice di ogni valore dei campi
     `*_path` della sua config (sintassi di `xform.Lookup`: `host_path`
     `risultato.addr` fa leggere `addr`; il segmento si tiene con gli
     spazi, come lo cerca `xform.Lookup`, e senza: `r. h` legge la
     chiave ` h`); poi le stringhe direttamente su
     una porta il cui nome è un bersaglio (`host`, `url`, `target`,
     `image`…, con `policy.CampoBersaglio`), o in liste su quella porta.
     In quei campi una stringa si divide in voci come nella config e ogni
     voce passa da `BersaglioDi` con il tipo del campo; un numero (anche
     `167772161`, che `xform.ToString` passa a nmap), un booleano o un
     oggetto è ambiguo. Le stringhe nelle liste fuori da quei campi si
     guardano come prima: un host si controlla, il resto (etichette, testo)
     si ignora. `HostDegliIngressi` resta solo per i metadati degli asset.
     Nella config un oggetto dentro una chiave bersaglio
     (`"targets":[{"host":…}]`) è ambiguo; un numero o un booleano no
     (`max_origins: 5`).
     Il confronto dei nomi dei campi è `strings.EqualFold`, come quello di
     `encoding/json` fra le chiavi e i campi di una struct: `hoſt` (U+017F)
     arriva al campo `host` del plugin e la policy lo legge come `host`
     (prima, con `strings.ToLower`, non lo vedeva).
     Gli ingressi si leggono solo per i plugin che **non** dichiarano
     `writes:external`: ticket, SIEM, notifiche e `http-call` si collegano
     al loro `base_url` (o `url`) della config, che resta controllato, e i
     loro ingressi sono finding da inoltrare, non bersagli. Leggerli dava
     "fuori ambito" a ogni catena scansione → ticket. `name` e `domain` non
     sono in `CampiIngresso` anche se subtakeover e adldapaudit li leggono
     dall'ingresso: `name` è il nome di pacchetti, prodotti e regole in
     decine di uscite, `domain` quello degli IOC e delle vittime nelle fonti
     di threat intel e dei domini AD di una sola etichetta (ambigui). Li
     coprirà netguard, alla connessione.
   - **Chiavi canoniche** (`nodo.ChiaviCanoniche`,
     `services/policy/nodo/chiavi.go`). `encoding/json` abbina una chiave
     al campo di una struct con `strings.EqualFold` se non ce n'è una
     identica: `HOST`, `hoſt` (U+017F) o `K` Kelvin (U+212A) arrivavano al
     campo `host` del plugin, mentre la policy, che legge la config come
     mappa, non le vedeva. Prima della policy e del plugin l'host riporta
     ogni chiave che corrisponde con `EqualFold` a una proprietà dello
     schema del manifest (`ConfigSchema`, seguendo `properties` e `items`,
     a ogni livello) al nome della proprietà; se nello stesso oggetto c'è
     già la chiave canonica (o due varianti della stessa), il nodo fallisce
     con `la chiave "hoſt" è un altro modo di scrivere "host", che c'è già:
     tienine una sola`. Le chiavi senza corrispondenza restano come sono;
     con uno schema assente o che non si legge la config non cambia. Una
     config con altri dati dopo il primo valore JSON
     (`{"target":"http://evil.org"} {}`) è un errore, con o senza schema:
     nuclei-scan e `consegna.LeggiConfig` la leggono con un `json.Decoder`,
     che si ferma al primo valore, mentre la policy con `json.Unmarshal` la
     trovava illeggibile e la trattava come una config senza bersagli
     (`consenti`). Ora `ChiaviCanoniche` la rifiuta (`ci sono altri dati
     dopo il primo valore JSON`), e se una config illeggibile arriva
     comunque a `nodo.Bersagli` la raccolta è incompleta
     (`BersagliIncompleti`), che in `applica` nega. Si
     chiama nell'hook `prima` del flow (prima della policy e degli
     ingressi), nella previsione (una chiave doppia è `nega` con regola
     `config`), sugli argomenti delle chiamate dell'agente (prima del
     perimetro e della policy) e in `POST /api/plugins/execute` (400).
   - **Workflow comuni.** Un workflow comune (team `""`) lanciato da chi
     lavora per team (`Soggetto.PerTeam`, una persona SSO o un'apikey con
     team) si controlla: con gli ambiti dell'unione dei team di chi lancia
     (`Soggetto.Team`, separati da virgole) più quelli di `*`, e con la
     modalità più severa fra quelle dei suoi team (`applica` > `registra`
     > `off`; un team senza modalità propria ha quella di `*`, e senza
     team vale quella di `*`). La regola della decisione è
     `bersagli:lancio:<team1,team2>` (team in minuscolo e in ordine) e il
     motivo dice `non è negli ambiti autorizzati dei team di chi lancia il
     workflow comune (blu,rosso)`. Senza, chi lavora per team usciva dai
     suoi ambiti lanciando un workflow comune con i parametri che voleva.
     Un comune lanciato da un amministratore, da un token senza team
     (`API_TOKEN`, `ADMIN_TOKEN`) o da un trigger resta fuori dal
     controllo come prima: lo scrive e lo programma un amministratore. Il
     soggetto viene dal lancio (`runctx.Lancio`), quindi vale per il
     lancio dalla console e dall'API, la previsione e le chiamate
     dell'agente nel run.
   - **Il controllo è preventivo.** Guarda i bersagli
     dichiarati nella config e negli ingressi, non le connessioni: un
     plugin che segue un redirect, un link o un host scoperto durante la
     scansione va dove vuole, e lo ferma solo netguard, che dal passo 6b
     riceve l'elenco degli ambiti. Un nodo senza bersagli dichiarati si
     consente: il motivo lo dice, e le sue connessioni le giudica netguard.
   - **Limiti** trovati dalle due review, per cui `applica` ha aspettato
     netguard. Chiusi qui: lo stesso valore letto in due modi da policy e
     plugin (`ok.example.com:1@evil.com`, `nome/N`, zone, nomi di una
     etichetta: `BersaglioDi`), i valori che sparivano senza rendere la
     richiesta incompleta, i campi letti dai `*_path`, i workflow comuni
     lanciati da un team, le chiavi della config scritte con altre
     maiuscole o lettere equivalenti (chiavi canoniche). Aperti: un plugin
     legge dall'ingresso campi che la policy non conosce (`name` e `key`
     dei finding di edge-shield e subtakeover, `domain` di adldapaudit,
     qualunque chiave di un oggetto se il plugin le prova tutte), o un
     valore in un formato suo (`git@host:repo`, un numero passato a nmap):
     elencarli plugin per plugin non finisce mai, e ogni campo in più dà
     falsi positivi altrove. Restano anche le connessioni decise a runtime e
     il DNS (§9). netguard vede la connessione vera, a qualunque campo
     risalga.
   - **Raccolta.** `nodo.Bersagli(config, schema, altri []nodo.Valore,
     altriIncompleti)` ritorna una `nodo.Raccolta` (`Bersagli`, `Ambigui`,
     `Fuori`, `ForseAltri`), che `Raccolta.Nella` mette nella richiesta:
     `BersagliIncompleti` è `Fuori > 0 || ForseAltri` (`nodo.Incompleti`).
     `ForseAltri` vale anche quando la visita della config si ferma a
     `MaxVisite`, `MaxProfondita` o al suo tetto di voci, quando chi ha
     letto gli ingressi si è fermato (`ValoriDegliIngressi`: il tetto
     delle visite, un valore non scalare oltre la profondità, più di 4000
     valori distinti, un valore Go troppo grande da riportare a JSON) e
     con più di 20 valori ambigui. Nell'agente i bersagli sono le
     destinazioni di `verificaArgomenti`, già lette con `BersaglioDi` e
     confrontate col perimetro (il dominio per un campo `email`, il
     registry per un'immagine), passate con `nodo.Host`; oltre 1000 sono
     incompleti.
   - **Perimetro dell'agente.** `estraiDestinazione(valore, tipo)` usa
     `BersaglioDi` con il tipo del campo (`x-target`, o `TipoDelCampo`):
     `targets` rifiuta gli stessi valori ambigui (`nome/N`, credenziali,
     porte non numeriche, zone, nomi di una sola etichetta, IP non
     canonici). Un `@` vale come indirizzo email solo in un campo `email`;
     un'immagine o un registry sono bersagli e devono stare nel perimetro
     (`docker.io` per le immagini di Docker Hub).
   - **Registro.** `SoloRegistra` va nel JSON della decisione come
     `solo_registra` (assente se falso): `NodeRun.Policy`,
     `dto.PolicyDecision` e il passo della traccia dell'agente. La console
     lo mostra accanto alla decisione nel run e nella traccia.
   - **Previsione.** `GET /api/workflows/:id/policy` controlla i soli
     bersagli della config, e per la regola `bersagli:<team>` il motivo
     finisce con `(gli ingressi si controllano al lancio)`.
   - **Cosa manca**: la pagina della console per ambiti e modalità; gli
     `x-target` nei manifest dei plugin inclusi (edge-shield `origins`, i
     campi `*_path` letti come URL…); un modo per scartare i soli bersagli fuori ambito
     invece di negare il nodo (§9). `applica` e l'elenco degli ambiti a
     netguard sono il passo 6b, sotto.

   **Passo 6b: gli ambiti a netguard. Fatto**, con queste scelte:
   - **Come fanno rete i plugin.** 89 pacchetti di `plugins/` (plugin e
     librerie comuni) usano netguard: `Client` e `Transport` (HTTP; i redirect
     ridialogano dal Dialer), `Dialer(...).DialContext` (TCP e UDP: banner,
     SSH, SMB, SNMP, NTP…), il `net.Dialer` nei client DNS e TLS,
     `Verifica` sugli IP che risolvono da sé prima di lanciare uno
     strumento o mandare un pacchetto. trivy, nuclei, ZAP e Chromium
     passano dal proxy netguard dell'esecuzione (`netguard_proxy`); nmap e
     i socket raw no. Un subprocess è **persistente**: un processo per
     plugin, una chiamata alla volta (`SubprocessRunner.turno`), riavviato
     solo se muore. Un `.so` gira nel processo dell'host, con chiamate in
     parallelo. L'ambiente (`PLUGIN_ENV_ALLOW`, `PLUGIN_SECRET_HOSTS`)
     arriva all'avvio del processo: non è per esecuzione.
   - **Il canale.** Per questo gli ambiti viaggiano nella richiesta, non
     nell'ambiente: `plugincontract.Input.NetScope` (`{mode, targets}`),
     che scrive solo l'host. L'SDK (`plugincontract/serve`) li dà a
     netguard per la durata di `Execute` (`netguard.UsaAmbito`: una
     variabile del processo, che a fine chiamata torna com'era) e lo dice
     nell'handshake (`Handshake.NetScope`). Una variabile d'ambiente
     avrebbe voluto un processo per esecuzione, e sarebbe arrivata anche
     agli strumenti lanciati dal plugin (con centinaia di voci, oltre il
     limite di 128 KiB di una variabile in `execve`).
     - Un `.so` non riceve gli ambiti (`SoRunner.ApplicaAmbiti` è falso):
       una variabile del processo dell'host varrebbe per tutte le
       esecuzioni insieme. Lo stesso per un subprocess che non usa l'SDK,
       o lo usa in una versione che non li conosce (l'handshake non lo
       dice). `pluginhost.Entry.SenzaAmbiti` lo porta alla policy
       (`Richiesta.SenzaAmbiti`): in `applica` il nodo è negato con la
       regola `bersagli:fuori-da-netguard`, in `registra` parte con
       `solo_registra`. `Registry.Execute` lo rifiuta comunque, per chi
       chiama senza passare dalla policy.
     - Lo stesso per un plugin che chiede il proxy netguard
       (`Manifest.NetguardProxy`: container-scan, sbom-generate, iac-scan,
       image-trust, zap-baseline, web-screenshot) quando l'operatore l'ha
       spento con `PLUGIN_NETGUARD_PROXY=0`: trivy, cosign, ZAP e Chromium
       uscirebbero senza ambiti. `Entry.SenzaAmbiti` è vero anche in questo
       caso (`senzaProxyNetguard`, letto alla registrazione), quindi la
       previsione e la decisione lo mostrano con la stessa regola;
       `Registry.Execute` in `applica` lo rifiuta (`chiede il proxy
       netguard per gli strumenti che lancia, ma è spento`), in `registra`
       lo esegue e lo scrive nel log. Un plugin che dichiara anche
       `raw_network` (nuclei-scan) resta fuori: la policy lo fa già partire
       solo con il controllo preventivo pulito.
     - Le voci sono `Decisione.Netguard` (`Modalita`, `Voci`): i
       `Bersagli` delle regole `consenti` dei team del controllo e di `*`,
       come `Modello.String`, senza doppioni e in ordine, cioè gli stessi
       ambiti del controllo preventivo. netguard le legge con
       `policy.ParseModello(…, OpzioniPerimetro)`: `services/policy` è
       solo libreria standard e non importa netguard, quindi netguard lo
       importa senza cicli (i plugin lo importavano già, attraverso
       `plugins/segreti`), e una voce ha un significato solo. Una voce che
       non si legge si salta (restringe).
     - Il flow le mette in `Input.NetScope` dopo la decisione dell'hook
       `prima` (`nodo.NetScope`), l'agente nella chiamata allo strumento;
       `NodeRun.Policy` e la traccia dicono `netguard: applica|registra`.
       `POST /api/plugins/execute` non passa dalla policy e non ne manda.
   - **Cosa fa netguard con un ambito.** `netguard.Dialer` ritorna un
     `DialerControllato` (un `net.Dialer` con `DialContext`, `Dial` e
     `DialTLSContext` suoi):
     - `DialContext` confronta l'host dell'indirizzo **prima della
       risoluzione**: un nome con `Modello.Corrisponde` (esatto, o
       `*.dominio`, che non comprende il dominio), un IP letterale con
       indirizzi e reti (anche IPv4-mapped). Fuori, in `applica`, la
       connessione fallisce con un errore che avvolge `ErrBloccato`
       (`connessione a X rifiutata: fuori dagli ambiti autorizzati`), e lo
       stesso testo va su stderr, cioè nel log dell'host, una volta per
       host e per esecuzione (al massimo 100 host);
     - poi resta il controllo di sempre sull'indirizzo risolto
       (`Verifica`): un nome autorizzato che si risolve in un indirizzo
       vietato (metadata, link-local, `NETGUARD_BLOCK_PRIVATE`) resta
       vietato;
     - e, sull'indirizzo risolto, un nome autorizzato può andare su
       qualunque IP pubblico, ma su un IP **non pubblico** (privato
       RFC 1918, loopback, link-local, CGNAT `100.64.0.0/10`, ULA
       `fc00::/7`, `0.0.0.0/8`, multicast, anche dietro NAT64) solo se
       l'IP sta anche in una voce IP o rete dell'ambito. Altrimenti, in
       `applica`, `connessione a IP rifiutata: NOME risolve verso un
       indirizzo privato fuori dagli ambiti: aggiungi l'IP o la rete`; in
       `registra` passa e il log dice `NOME -> IP (indirizzo privato)`.
       Senza questa regola chi controlla il DNS di un nome autorizzato
       (`x.example.com → 10.99.0.10`), o un resolver scelto nella config,
       porterebbe lo scanner nella rete interna: movimento laterale. Vale
       anche per il proxy dell'esecuzione (CONNECT e forward per nome) e
       per `PerNome`;
     - una connessione che non passa da `DialContext` (il `net.Dialer`
       interno, `Net()`, dato a una libreria) confronta con l'ambito l'IP
       risolto: un nome autorizzato si rifiuta se il suo IP non è negli
       ambiti. Meglio un errore che una connessione non controllata; i
       plugin che passavano il `net.Dialer` a `tls.Dialer`, a
       `tls.DialWithDialer` o a go-ldap (tls-check, change-watch, notify,
       cmdb-import) ora aprono la connessione con `DialContext` o
       `DialTLSContext`;
     - `PerNome(ctx, nome, ips...)`: un plugin che risolve un nome da sé e
       si collega all'IP (subdomain-takeover, tls-deep, dangling-dns) dice
       per quale nome e quali IP ha risolto; uno di quegli IP è ammesso se
       lo è il nome, alle stesse condizioni di un nome risolto da netguard
       (un IP non pubblico vuole anche la voce IP o rete). Un IP che non è
       fra quelli indicati (un redirect a un IP letterale) si confronta per
       quello che è; senza IP `PerNome` non ammette nulla;
     - `Transport`, `Client` e i redirect passano dal Dialer;
       `LimitaRedirect` rifiuta prima un redirect verso un host fuori
       (`redirect verso X rifiutato: …`);
     - il proxy dell'esecuzione (`OpzioniProxy.Ambito`, dall'host con
       `Input.NetScope`) applica lo stesso ambito a CONNECT e forward (403
       con lo stesso motivo); non usa mai l'ambito del processo, perché
       vive nell'host.
   - **Host sempre ammessi: solo i resolver di sistema.** La regola è la
     più semplice che non apre buchi: gli ambiti valgono per **ogni**
     connessione del nodo, verso i bersagli e verso le API fisse. L'unica
     eccezione sono i resolver di `/etc/resolv.conf` sulla porta 53: li
     sceglie l'operatore, e sono gli stessi a cui il resolver di sistema
     chiede ogni nome senza passare da netguard. Valgono anche se privati
     (`127.0.0.53`, il resolver della LAN). Limite: l'eccezione vale per
     qualunque connessione sulla porta 53 verso quegli IP, non solo per il
     client DNS: i plugin che interrogano il resolver di sistema lo fanno
     sia con `Net()` sia con `DialContext` (subdomain-takeover, dns-mail
     con un resolver), e netguard non distingue una query DNS da un altro
     protocollo sulla 53. Restringerla vuol dire un'opzione esplicita del
     Dialer per il client DNS. Le alternative scartate:
     - l'ambito ai soli plugin senza `net:public`: tutti i plugin inclusi
       che si collegano a host scelti dichiarano anche `net:public`, e non
       lo riceverebbe nessuno;
     - aggiungere gli host dei `base_url` della config verificati dalla
       policy: sono già negli ambiti, o il controllo preventivo avrebbe
       negato il nodo;
     - un elenco di host fissi dichiarato nel manifest: lo scrive il
       plugin, non l'amministratore, e un host lì dentro (un feed, un
       registry pubblico) sarebbe raggiungibile da ogni team.

     Le API fisse (NVD, GitHub, i feed, un LLM esterno), un resolver
     scelto nella config e i nameserver autoritativi che i plugin DNS
     interrogano vanno quindi negli ambiti del team (o di `*`). Per
     trovarli c'è `registra`.
   - **Registra.** In `registra` il plugin riceve gli ambiti in modalità
     `registra`: netguard non blocca e scrive nel log `solo registra:
     connessione a X fuori dagli ambiti autorizzati, lasciata passare`; il
     proxy le conta e le scrive a fine esecuzione. È il modo di vedere,
     prima di `applica`, a quali host i plugin del team si collegano
     davvero.
   - **`raw_network`.** `plugincontract.Manifest.RawNetwork` dichiara che il
     plugin fa rete anche fuori da netguard (socket raw, nmap, strumenti
     senza il proxy). Con il team in `applica` il nodo parte solo se il
     controllo preventivo è pulito (nessun bersaglio fuori, nessun
     ambiguo, raccolta completa); altrimenti è negato con la regola
     `bersagli:fuori-da-netguard` e il motivo `il plugin fa rete anche
     fuori da netguard (raw_network), che non può fermarne le connessioni:
     …; <motivo del controllo>`. In `registra` parte con `solo_registra`
     e lo stesso motivo. Fra i plugin inclusi lo dichiarano nmap-scan,
     nuclei-scan, lan-discovery e hello-scan. Un plugin `raw_network` senza bersagli dichiarati
     parte anche in `applica` (il controllo è pulito): le sue connessioni
     fuori da netguard non le guarda nessuno.
     - nuclei-scan è `raw_network` e con il controllo pulito parte, ma un
       host in ambito che risponde con un redirect porterebbe nuclei fuori.
       Con `Input.NetScope` in `applica` (ogni modalità che non è
       `registra`, come in netguard) il plugin ignora `follow_redirects` e
       passa sempre `-disable-redirects`; il result lo dice
       (`follow_redirects: false`, `follow_redirects_note`) e la nota va su
       stderr, cioè nel log dell'host. Vale anche con `netguard_proxy`.
       nmap-scan non ha opzioni analoghe: non lancia script NSE (niente
       `-sC` né `--script`), e `-sV` non segue redirect.
   - **Applica di nuovo disponibile** (`policystore.ApplicaDisponibile =
     true`): l'API accetta `applica`, la console lo offre. In `applica`
     restano il controllo preventivo (che nega i bersagli fuori e gli
     ambigui come prima) e in più gli ambiti a netguard.
   - **Test.** netguard (nomi, `*.dominio`, IP, reti, IPv4-mapped,
     redirect e TLS fuori, `Net()`, `PerNome` solo per gli IP indicati,
     nomi su IP non pubblici con e senza la voce IP o rete, resolver di
     sistema, proxy
     CONNECT e forward, registra, nessun ambito); pluginhost (due processi
     in parallelo vedono ciascuno i suoi ambiti, la chiamata dopo nessuno;
     il rifiuto di chi non li applica; il rifiuto in `applica` di chi
     chiede il proxy netguard spento; il proxy con gli ambiti); nuclei-scan
     (`-disable-redirects` forzato in `applica`, non in `registra`); flow e
     policy (`Netguard` nella decisione, `raw_network`, `.so`); in `test/`
     un plugin vero, compilato nel test, che segue una URL che la policy
     non legge: in `applica` la connessione fallisce, in `off` e
     `registra` passa, e l'esecuzione dopo non eredita l'ambito.
   - **Il lancio si salva nel run.** Prima la prosecuzione dopo
     un'approvazione (`approvals` chiama `Prosegui` con
     `context.Background()`, l'avvio del server lo stesso) non sapeva più
     chi aveva lanciato il run: `lancioDelRun` ricadeva sul trigger, il
     controllo di un workflow comune lanciato da chi lavora per team non
     valeva più (`teamDelControllo` falso) e i nodi dopo il gate partivano
     senza controllo dei bersagli e senza `NetScope`. Ora il lancio si
     salva quando il run nasce, in `WorkflowRun.Lancio` (JSON `{tipo,
     nome, ruolo, team, per_team, origine}`, `{}` se chi lancia non si
     sa; colonna creata dall'automigrazione e portata dal backup con le
     altre del run), e `lancioDelRun` guarda in quest'ordine: il lancio
     salvato del run che prosegue, il segno nel contesto, il lancio
     salvato del run che una ripresa riprende, il trigger. La
     prosecuzione tiene quindi anche l'origine del lancio. **I team del
     soggetto sono quelli del lancio** e non si rileggono: chi viene tolto
     da un team mentre il suo run aspetta un'approvazione resta
     controllato con gli ambiti di quel team fino alla fine del run, come
     se il run non si fosse fermato (rileggerli vorrebbe dire risalire da
     `Nome` a un utente o a un token che può non esserci più, e il token
     `API_TOKEN`/`ADMIN_TOKEN` non ha nome). Un run salvato prima della
     colonna prosegue come prima, con il solo trigger. Test:
     `TestLancioDopoLApprovazione` (flow: comune lanciato da una persona
     del team rosso in `applica`, gate, prosecuzione con contesto vuoto:
     il nodo fuori ambito è negato, quello dentro riceve `NetScope`).
   - **Limiti.** netguard è cooperativo: vale per le connessioni che il
     plugin apre con netguard, e il plugin non ha un namespace di rete
     suo. Un plugin che usa `net.Dial` o un `http.Client` suo, uno
     strumento che ignora il proxy, un socket raw (dichiarato o no con
     `raw_network`) escono dagli ambiti. `Verifica` non guarda l'ambito
     (si usa sugli IP risolti da un nome, che l'ambito darebbe fuori): i
     plugin che mandano pacchetti da sé dopo `Verifica` (lan-discovery,
     net-block-recon) restano coperti solo dal controllo preventivo. Le
     goroutine di un plugin che sopravvivono a `Execute` usano l'ambito
     della chiamata dopo, e un client HTTP tenuto fra una chiamata e
     l'altra può riusare una connessione aperta prima (nessun plugin
     incluso lo fa: i client si creano per esecuzione). Con
     `PLUGIN_NETGUARD_PROXY=0` i plugin che chiedono il proxy non partono
     in `applica` (sopra): chi ha un proxy aziendale obbligatorio deve
     scegliere fra i due. `senzaProxyNetguard` legge la variabile alla
     registrazione per la policy e a ogni `Execute` per il rifiuto: cambiarla
     senza riavviare l'host non è previsto. I template `network`, `ssl` e
     `dns` di nuclei non passano né dal proxy né dagli ambiti: con
     i redirect spenti restano sul bersaglio dichiarato, controllato solo
     dal controllo preventivo (un DNS rebinding fra controllo e scansione
     non lo vede nessuno). Chiusi dalla terza review, negli ingressi del
     controllo preventivo: una config con dati dopo il primo valore JSON
     (rifiutata da `ChiaviCanoniche`, e incompleta per `nodo.Bersagli`) e
     i nomi dei campi degli ingressi confrontati con `strings.EqualFold`
     come fa `encoding/json` (`hoſt`); test `TestChiaviCanonicheDatiDopo`,
     `TestConfigIllegibile` e i casi "s lunga" di
     `TestBersagliDegliIngressi`. Gli strumenti dell'agente ricevono gli ambiti del
     team, non anche il perimetro `targets` dell'agente, che resta un
     controllo preventivo.
7. **Finestre** (caso 29) e **approvazione da policy** (riusa
   `services/approvals`).

   **Finestre temporali. Fatto**, con queste scelte:
   - **Sintassi** (`services/policy/finestre.go`, solo libreria standard):
     `<giorni> HH:MM-HH:MM <fuso IANA>`. I giorni sono `lun`…`dom` o
     `mon`…`sun` (senza badare alle maiuscole), un intervallo `lun-ven`
     (anche a cavallo della domenica: `ven-lun`), un elenco `sab,dom`,
     `lun-mer,ven`, o `*`. Le ore sono a due cifre; la fine è esclusa e
     `24:00` vale solo come fine; inizio e fine uguali si rifiutano (il
     giorno intero è `00:00-24:00`). Una finestra con la fine prima
     dell'inizio (`22:00-06:00`) attraversa la mezzanotte e il giorno è
     quello di inizio: `ven 22:00-06:00` va dal venerdì alle 22 al sabato
     alle 6. Al massimo 100 caratteri. `ParseFinestra` la legge,
     `Finestra.String` la riscrive nel testo canonico (giorni in italiano da
     lunedì, tre o più di fila come intervallo, `*` se tutti), che lo store
     salva e il motivo cita.
   - **Il fuso è obbligatorio.** Senza, una finestra dipenderebbe dal fuso
     della macchina (quasi sempre UTC in un container), e `Local` per lo
     stesso motivo non si accetta; nemmeno percorsi (`..`, `/`), che
     `time.LoadLocation` leggerebbe come file. Il nome va scritto
     esattamente (`leggiFuso`): parti che cominciano con una maiuscola
     separate da una sola `/` (`^[A-Z][A-Za-z0-9_+\-]*(/[A-Z][A-Za-z0-9_+\-]*)*$`),
     e il fuso caricato deve ripetere lo stesso nome (`loc.String()`). Su
     macOS, con un filesystem che non distingue le maiuscole, `LoadLocation`
     carica anche `europe/rome`, `utc`, `./Europe/Rome` o `Europe//Rome`, che
     poi su Linux non si rileggono: una regola salvata da una macchina non
     varrebbe sull'altra. La regex non basta per le maiuscole sbagliate a
     metà (`Europe/ROME`, `EUROPE/Rome`, `America/New_york`), che hanno la
     forma giusta e che `LoadLocation` su macOS carica ripetendo il nome:
     `nomeFusoEsatto` rifà la ricerca distinguendo le maiuscole nelle stesse
     fonti di `time` (`$ZONEINFO`, `/usr/share/zoneinfo` e le altre cartelle
     di Unix, `zoneinfo.zip` di GOROOT), elencando le voci delle cartelle
     (`os.ReadDir` le dà come sono scritte) e i nomi delle voci dello zip,
     invece di aprire il file per nome. Il nome va se una fonte lo ha
     esatto, non va se una fonte lo ha solo con altre maiuscole; se nessuna
     fonte leggibile lo ha in nessuna forma, il fuso è venuto dai dati
     incorporati di `time/tzdata`, che si cercano per nome esatto, e va. Si
     è scelto di elencare invece di confrontare con un elenco fisso dei
     fusi (`time/tzdata` non lo esporta, e un elenco nel codice
     invecchierebbe con i dati IANA) o di leggere solo lo zip di GOROOT
     (manca in un binario distribuito senza la toolchain). I nomi ammessi si
     ricordano (`fusiEsatti`), così le regole rilette a ogni nodo non
     rielencano le cartelle. Resta scoperto solo il caso di una cartella dei
     fusi che si attraversa ma non si elenca (permesso `x` senza `r`) su un
     filesystem che ignora le maiuscole. Si rifiutano anche i nomi che ingannano chi li
     scrive: `Etc/GMT+N` e `Etc/GMT-N` (segno POSIX invertito: `Etc/GMT+1` è
     UTC-1), `Factory`, `posixrules` e le abbreviazioni senza `/` (`EST`,
     `CET`, `GMT`, `GMT0`, `MST7MDT`…), che hanno un offset fisso o regole
     che non sono quelle di un luogo; il messaggio chiede il nome IANA del
     luogo. `UTC` (e `Etc/UTC`) si ammette. Il main del server importa
     `time/tzdata`: i dati dei fusi stanno nel binario anche in un container
     senza `/usr/share/zoneinfo` (circa 450 KB). Non lo importa
     `services/policy`, che arriva anche ai plugin.
   - **Cambi d'ora.** L'orario si confronta con l'ora che segna l'orologio
     del fuso in quell'istante (`time.Time.In`). Le ore che non esistono non
     ci sono: in Europe/Rome il 29 marzo 2026 `02:00-03:00` è vuota e
     `02:30-03:30` dura mezz'ora. Le ore doppie valgono due volte: il 25
     ottobre 2026 `02:00-03:00` dura due ore. Una finestra non ha quindi una
     durata fissa, ma un istante è dentro o fuori in un modo solo.
   - **Nella regola.** `Regola.Finestre` è una condizione in più, in AND con
     le altre: la regola si applica quando l'ora cade in almeno una
     finestra. `Regola.FuoriFinestre` (`outside_windows`) la capovolge: la
     regola vale quando l'ora non cade in nessuna, per scrivere "si nega
     sempre tranne che in manutenzione" senza elencare il complemento. Le
     finestre non bastano da sole come condizione: serve ancora almeno una
     fra `secrets`, `effects` e `origins` (per un blackout di tutto, gli
     effetti). Il motivo composto dall'host aggiunge, dopo la parte fissa,
     `(finestra <testo>)` o `(fuori dalle finestre <testo>; <testo>)`.
   - **L'ora.** È `Richiesta.Quando`, il campo che c'era già. La imposta chi
     costruisce la richiesta: `nodo.Chiamata.Ora`, che `nodo.Richiesta`
     mette in UTC (zero = adesso). Il flow la prende dal suo orologio
     (`Service.orologio`, `time.Now` se nil) e l'agente dal suo
     (`Executor.orologio`): i test li sostituiscono. Se `Decidi` riceve una
     richiesta con `Quando` zero usa `time.Now()`: una richiesta senza ora
     non deve saltare una regola `nega` che vale adesso.
   - **Quando si valuta.** All'ora in cui il nodo parte davvero, nell'hook
     `prima`, non a quella del lancio: un run lanciato fuori orario che
     aspetta un'approvazione e prosegue in orario ha i nodi dopo il gate
     negati (`TestFinestraDopoLApprovazione`); una ripresa vale lo stesso.
     L'agente valuta l'ora di ogni chiamata a uno strumento, non quella in
     cui è partito il suo nodo. Un trigger cron che cade in una finestra
     lancia il run come sempre: i nodi negati falliscono con il motivo e il
     run fallisce. Non c'è rinvio, e un nodo già partito non si ferma quando
     una finestra si apre.
   - **Previsione.** `SpiegaPolicy` valuta le finestre all'ora della
     richiesta e, se qualche regola ne ha, ogni motivo finisce con
     `NotaFinestre` (`(finestre valutate alle <data ora> UTC, l'ora della
     previsione: al lancio conta l'ora in cui parte il nodo)`).
   - **Store.** Colonna `windows` (varchar 2100, le finestre canoniche
     separate da `;`, perché i giorni hanno virgole) e `outside_windows`;
     API `windows` e `outside_windows`. La validazione chiede finestre
     leggibili con un fuso che esiste, al massimo `MaxFinestre` (20), senza
     doppioni (nell'ordine dato), solo nelle regole `nega` (il punto è
     pronto per `approvazione`: le finestre non valgono per `consenti`, che
     è un ambito autorizzato), e `outside_windows` solo con finestre. Una
     finestra cambiata a mano nel DB che non si legge restringe: senza
     `outside_windows` la regola vale sempre, con `outside_windows` si salta
     quella finestra (e si logga con `ATTENZIONE`). Vale lo stesso per una
     riga salvata prima che il fuso si controllasse com'è ora
     (`europe/rome` da un server macOS, `Etc/GMT+1`, `CET`): al caricamento
     non si legge, restringe e il log chiede di riscriverla con il nome
     IANA; non c'è una migrazione che la corregga da sola, perché `CET` o
     `Etc/GMT+1` non dicono quale luogo intendeva chi l'ha scritta.
   - **Console.** Nel form delle regole un campo con le finestre, una per
     riga, con l'aiuto sulla sintassi e la casella "vale fuori dalle
     finestre"; le finestre sono chip nella lista. Il controllo del client è
     leggero (forma, giorni, ore, forma del fuso con le stesse esclusioni
     del server); quello vero, con il fuso che deve esistere, è nel server.
   - **Test.** Parser (buone e cattive, testo canonico che si rilegge),
     valutazione (dentro, fuori, mezzanotte, fusi diversi, Europe/Rome a fine
     marzo e fine ottobre minuto per minuto), `Decidi` (motivo, fuori dalle
     finestre, ora zero), `nodo.Richiesta` (ora iniettata e zero), store
     (validazione, round trip DB, righe illeggibili, righe con fusi ora
     rifiutati), fusi non ammessi (`TestFusiNonAmmessi`, con le maiuscole
     sbagliate a metà; `TestNomeFusoEsatto` con una cartella e uno zip
     finti, che vale anche su Linux), API
     (`TestFinestrePolicyAPI`), flow con un orologio finto (nodo negato
     dentro e consentito fuori, dopo l'approvazione, previsione), agente
     (chiamata dentro e fuori).
   - **Cosa manca**: il rinvio di un run o di un nodo che cade in una
     finestra (oggi fallisce); fermare un nodo già partito quando la
     finestra si apre; il limite di banda per bersaglio del caso 29; le
     regole delle variabili d'ambiente non hanno finestre; le righe salvate
     con un fuso ora rifiutato si vedono solo nel log, non nella console.

   **Approvazione da policy. Fatto**, con queste scelte:
   - **Regola.** `outcome: "approvazione"` nello store, con la forma e la
     validazione di una `nega`: almeno una fra `secrets`, `effects` e
     `origins`, più `team`, `except_teams`, `include_shared` e le finestre
     (`windows`, `outside_windows`); niente `targets`. Il motivo composto
     dall'host dice `la regola "<nome>" chiede un'approvazione per
     l'effetto net:private (finestra …): <descrizione>`.
   - **Precedenza** (`Insieme.Decidi`): una `nega` che si applica vince
     sempre (anche con team `*` contro un'approvazione del team preciso);
     poi il controllo dei bersagli se nega (in `applica`: un bersaglio fuori
     dagli ambiti resta una negazione); poi la regola `approvazione` più
     specifica (stesso ordine delle `nega`); poi il consenso dei bersagli o
     la compatibilità. Una decisione `approvazione` porta gli ambiti del
     controllo dei bersagli (`Netguard`, `SoloRegistra`, e in `registra` il
     motivo del controllo fra parentesi): approvato, il nodo parte con
     quelli. Senza regole `approvazione` ogni decisione è quella di prima
     (`TestSenzaApprovazioniNullaCambia`).
   - **Flow.** Nell'hook `prima`, con `EsitoApprovazione` il nodo non parte:
     `approvazioneDelNodo` calcola l'impronta e chiede a
     `approvals.Servizio.ChiediPerPolicy` (collegato con
     `Service.UsaApprovazioni`; senza, il nodo fallisce con il motivo) di
     ritrovare o aprire la richiesta. Aperta: l'hook ritorna un
     `approvals.Attesa`, il nodo è WAITING e il run va WAITING come con
     approval-gate; la decisione lo fa proseguire con `Prosegui`, che rifà
     l'hook: **la decisione della policy si rifà** (regole cambiate, ora
     della finestra), e solo se dà ancora approvazione si guarda la
     richiesta. Approvata: il nodo parte; rifiutata: fallisce con `la
     richiesta di approvazione N chiesta dalla policy (regola db:5) è stata
     rifiutata da X: <commento>`; scaduta: fallisce. Se alla prosecuzione la
     policy consente (regola tolta o disattivata) il nodo parte senza
     chiedere e la richiesta aperta si annulla; se nega, nega (e la
     richiesta aperta si annulla), anche con un'approvazione già data.
   - **A cosa vale l'approvazione.** A un run (non alla catena delle
     riprese: una ripresa è un run nuovo, chiede di nuovo e annulla le
     richieste ancora aperte dei run che riprende), un nodo, un giro del
     ciclo (`Approval.Iterazione`) e un'impronta (`Approval.InputHash`):
     sha256 di workflow, nodo, plugin, versione del plugin e impronta del
     suo manifest (`improntaManifest`: versione dell'API, effetti,
     `raw_network`, `netguard_proxy`, `requires`, `capabilities`, `context`
     e schema della config canonico; descrizione, esempi, porte e UI no),
     giro, config canonica (chiavi in
     ordine, senza spazi, dopo `ChiaviCanoniche`) e bersagli raccolti
     (`nodo.Bersagli`, gli stessi del controllo dei bersagli, ambigui
     compresi); gli ingressi interi entrano solo per un plugin
     `writes:external` (i cui ingressi sono ciò che scrive) o quando la
     raccolta dei bersagli è incompleta. Così un ingresso ricalcolato con
     un orario diverso non chiede di nuovo, un bersaglio in più sì, e un
     plugin aggiornato (un'altra versione, un effetto in più, uno schema
     diverso) chiede una nuova approvazione. Nell'impronta ci sono anche lo
     sha256 del binario installato (`InstalledPlugin.Checksum`) e le
     capability Linux concesse, in ordine: services/plugins li passa al
     registry (`Registry.RegisterBinario`, `pluginhost.Entry.Binario`, fuori
     dal JSON) all'installazione, al caricamento all'avvio e alla
     concessione delle capability. Così un binario reinstallato con la
     stessa versione e lo stesso manifest, o una capability concessa mentre
     la richiesta aspetta, chiede di nuovo. Un plugin che non passa
     dall'installazione (nodi integrati, caricati da `PLUGIN_DIR`) li ha
     vuoti. Con un'impronta diversa la
     richiesta aperta si annulla e se ne apre una nuova.
   - **Validità.** Approvata, la richiesta vale `ValiditaPolicy` (24 ore)
     da `decided_at`: il nodo parte se il gancio la ritrova entro quel
     tempo. Oltre (un run rimasto WAITING su altri giri o altre richieste,
     una prosecuzione arrivata tardi) se ne apre una nuova e la vecchia
     resta approvata, per l'audit: chi ha approvato ieri non ha approvato
     ciò che il nodo fa domani. Dentro le 24 ore, lo stesso nodo nello
     stesso giro dello stesso run (un ciclo che riparte da capo alla
     prosecuzione) la riusa. I bersagli si raccolgono anche quando nessun controllo dei
     bersagli è acceso: sono ciò che si approva.
   - **Richiesta.** `model.Approval` ha `Kind` (`policy`; vuoto per
     approval-gate, che non vede quelle della policy sullo stesso nodo),
     `Iterazione`, `Rule` e `RequestedBy` (colonne nuove con default, le
     righe vecchie restano del gate). Titolo `Policy: <nodo> (<plugin>)[,
     giro N]`, messaggio il motivo, riassunto JSON con regola, motivo, nodo,
     plugin, giro, chi ha lanciato, origine, config (troncata a 1500 byte) e
     i primi 50 bersagli con il totale, mascherato come gli output. Decide
     un `operator` o un `admin` (`approver_role` fisso), entro 72 ore
     (`ScadenzaPolicy`, la scadenza predefinita del gate), poi il nodo
     fallisce (`on_timeout fail`). La pagina Approvazioni, l'API e
     `daApplicare`/`Controlla` sono quelli del gate.
   - **Niente link firmati.** Un link firmato decide per chiunque lo
     riceva, quindi non può applicare la regola sotto; e la richiesta non
     ha un nodo `notify` a valle a cui consegnarli (il nodo è una scansione,
     non un gate). Chi vuole l'avviso con i link mette un approval-gate nel
     workflow. È l'unico punto in cui il §3.3 ("gli stessi link firmati")
     non vale.
   - **Niente auto-approvazione.** Non c'era una regola sull'auto-approvazione
     (il gate ha solo ruolo ed elenco di email): c'è ora per le richieste
     della policy. Le identità stanno in `services/identita`: una persona
     con subject ed email dell'IdP, un token API con ID e nome della chiave
     (`Principal.KeyID`), un token statico, `ignoto`. Il lancio le porta in
     `runctx.Lancio.Richiedenti`, salvate nel run (`richiedenti` nel JSON di
     `WorkflowRun.Lancio`, campo facoltativo: un lancio salvato prima le
     ricava dal soggetto, `identita.DiSoggetto`, con il nome della persona
     che vale come subject e come email). `Approval.RequestedBy` è
     `identita.Codifica`: identità separate da virgole,
     `persona:sub=<subject>;email=<email>` (email in minuscolo, il campo che
     manca non c'è), `apikey:id=<ID>;nome=<nome>`, `token`, `ignoto`, con
     `%`, `;`, `=` e `,` dei valori scritti `%25`, `%3B`, `%3D`, `%2C`; i
     campi sono troncati (255 e 320 byte, 100 il nome) allo stesso modo per
     chi lancia e per chi decide, e un'identità sta sempre nei 2000
     caratteri della colonna. Il controller dà a chi decide la stessa forma
     (`identitaDi`, dal Principal, in `Decisore.Identita`) e `puoDecidere`
     risponde 403 se è una dei richiedenti (`identita.Fra`), per approvare e
     per rifiutare. Il confronto: due persone sono la stessa se coincide il
     subject **o** l'email, così una persona per cui l'IdP manda l'email una
     volta e un'altra no (o che cambia email) resta riconosciuta; due token
     API se coincide l'ID (rinominare la chiave non basta, un'altra chiave
     con lo stesso nome decide), per nome solo se uno dei due non ha l'ID
     (lancio salvato prima); i token statici sono tutti uguali (non hanno
     nome, chi ne usa uno non si distingue da chi ha lanciato); `ignoto` e
     nessuno non coincidono mai. Chi approva quindi: per un lancio di una
     persona, un'altra persona (altro subject e altra email) o un token con
     il ruolo; per un token API, chiunque altro con il ruolo tranne chi
     l'ha creato; per un token statico, una persona SSO o un token API, mai
     un token statico; per un lancio senza credenziali (loopback), chiunque
     abbia il ruolo.
   - **Chi ha creato il token API.** `APIKey.CreatedBy` (scritto da
     `attoreDi` alla creazione: l'email o il subject dell'admin SSO, `token
     admin` per ADMIN_TOKEN, l'accesso locale) arriva nel Principal
     (`KeyCreatedBy`, dalla ricerca del token all'avvio) e `richiedentiDi`
     lo aggiunge ai richiedenti dei lanci e dei trigger fatti con il token
     (`identitaDelCreatore`): l'utente SSO vale come subject e come email
     (`identita.DiSoggetto`, non si sa quale dei due sia), ADMIN_TOKEN come
     `token` (quindi nessun token statico decide i run di una chiave creata
     con ADMIN_TOKEN), l'accesso locale o un valore vuoto come nessuno. Chi
     crea un token non approva così i nodi che lancia con il token.
   - **Ripresa.** Una ripresa (`POST /api/runs/:id/resume`) ha come
     richiedenti chi la riprende e, dopo, i richiedenti del lancio salvato
     del run ripreso (`conRipreso` in `lancioDelRun`; per un lancio salvato
     prima delle identità, ricavati dal soggetto). Il lancio salvato di ogni
     ripresa li porta tutti, quindi una ripresa di una ripresa ha l'intera
     catena. Senza, chi ha lanciato un run rifiutato lo riprendeva con
     un'altra credenziale (un token API, anche altrui) e approvava la
     richiesta nuova, che aveva come richiedente solo quella credenziale.
     Soggetto e origine restano quelli di chi riprende: la policy guarda
     lui. Oltre i 2000 caratteri di `RequestedBy` le identità più vecchie
     della catena restano fuori.
   - **Trigger.** Un trigger (cron o sugli asset) risponde a nome di chi
     l'ha creato: `Trigger.CreatedBy` (identita.Codifica, colonna nuova con
     default) lo scrive il controller di `POST /api/workflows/:id/triggers`
     dal Principal, e `fire` mette nel lancio (`lancioDelTrigger`) il
     soggetto `trigger` con quell'identità come richiedente: chi crea un
     trigger non approva da solo i nodi dei suoi run. I trigger non si
     modificano (si creano e si cancellano), quindi non c'è un `UpdatedBy`:
     una modifica, se arriverà, dovrà salvare chi l'ha fatta ed escludere
     entrambi. Un trigger creato prima del campo, o senza credenziali, ha
     `CreatedBy` vuoto e il richiedente è `ignoto`: la richiesta la decide
     chiunque abbia il ruolo, compreso chi l'aveva creato, e la pagina
     Approvazioni lo dice ("richiedente ignoto"). Chi vuole chiudere il
     buco ricrea i trigger vecchi. Il backup porta la colonna con il resto
     del trigger, e la risposta dei trigger ha `created_by`.
   - **Cicli.** Un'approvazione della policy può stare dentro un ciclo
     (approval-gate no): l'attesa dice `AttesaNeiCicli`, e l'engine tiene il
     giro WAITING invece di farlo fallire. Un ciclo con un giro in attesa è
     incompleto, i suoi collettori non girano (raccoglierebbero un ciclo a
     metà, e i nodi a valle lavorerebbero su dati parziali) e il run è
     WAITING. Alla prosecuzione il ciclo riparte da capo, con gli elementi
     dell'iteratore riusato, come in una ripresa: ogni giro rifà la policy e
     ritrova la sua richiesta. Perché un ciclo da N giri non si rifaccia a
     ogni decisione, il servizio delle approvazioni fa proseguire un run
     solo quando non restano richieste aperte su giri in attesa
     (`giriInAttesa`, controllato in `avvia` prima di ogni prosecuzione:
     vale anche per una decisione di un gate fuori dal ciclo nello stesso
     run).
   - **Nodi in parallelo.** Ogni nodo apre la sua richiesta e il run è
     WAITING finché ne resta una aperta. Una decisione fa proseguire il run:
     il nodo approvato parte, quello ancora in attesa ritrova la sua
     richiesta (senza aprirne un'altra) e il run torna WAITING; alla
     decisione dopo, il nodo già partito si riusa.
   - **Run che finisce senza attesa.** Se un altro nodo fallisce mentre uno
     aspetta, il run è FAILED (come con il gate) e le richieste della
     policy ancora aperte si annullano: una decisione non farebbe
     proseguire niente, e una ripresa chiede di nuovo.
   - **Registro.** `NodeRun.Policy` ha in più `approvazione` (`{id, stato,
     decisa_da, scade}`, assente negli altri esiti): `pending` con il nodo
     WAITING, `approved` con il nodo partito, `rejected`/`expired` con il
     nodo fallito. `dto.PolicyDecision` resta compatibile (campo in più,
     facoltativo). L'errore del nodo WAITING è quello dell'attesa (`in
     attesa di approvazione (richiesta N, scade …)`).
   - **Agente.** Una chiamata a uno strumento con esito approvazione non
     può sospendere il turno: è rifiutata come una negazione, con `<motivo>:
     la chiamata richiede un'approvazione, che l'agente non può aspettare:
     lancia il plugin in un workflow, dove il nodo attende la decisione`, e
     la traccia ha la decisione con esito `approvazione`.
   - **Previsione e console.** `SpiegaPolicy` dà `approvazione` con la
     regola e il motivo (senza aprire richieste); la spia dell'editor dice
     "Chiederebbe un'approvazione". Il form delle regole ha l'esito (nega o
     chiede un'approvazione) e la lista una chip `approvazione`; nel
     dettaglio del run il nodo ha la chip "attende approvazione (policy)" e
     la riga della decisione lo stato della richiesta con il link alla
     pagina Approvazioni, che per queste richieste dice regola, giro e chi
     non le può decidere.
   - **Test.** `policy` (precedenze con nega, bersagli in applica e
     registra, specificità, origini e finestre, nulla cambia senza regole
     approvazione), store (validazione, round trip, nega che vince),
     `approvals` (richiesta per run/nodo/giro/impronta, ripresa, scadenza,
     validità di 24 ore dalla decisione,
     auto-approvazione per ogni tipo di lancio, prosecuzione che aspetta i
     giri, gate che ignora la policy), flow con approvals e SQLite
     (sospende, approva → parte, rifiuta → fallisce, scade → fallisce,
     regola tolta → parte senza chiedere, regola diventata nega → nega,
     bersaglio cambiato nel ciclo → chiede di nuovo, impronta che cambia con
     versione, effetti, `raw_network` e schema del plugin, con il binario e
     con le capability concesse ma non con la descrizione né con l'ordine
     delle capability, giri di un ciclo, ripresa con i richiedenti della
     catena e ripresa con un token API che anna non approva
     (`TestApprovazionePolicyRipresaAltraCredenziale`),
     nodi in parallelo, run fallito, senza servizio, previsione, trigger con
     e senza autore, lancio salvato prima delle identità), `identita`
     (forma stabile e rilettura con i separatori nei valori, troncamenti,
     confronto per subject o email, per ID della chiave), agente (chiamata
     negata con la traccia), API (`TestApprovazioneDaPolicyAPI`: persona,
     anche rientrata senza email o con la stessa email da un altro account,
     e token statico che non decidono la propria richiesta;
     `TestAutoApprovazioneTriggerEChiaviAPI`: `created_by` del trigger,
     chiave API riconosciuta dall'ID e non dal nome, chi ha creato la
     chiave, SSO o ADMIN_TOKEN, che non approva i run e i trigger della
     chiave; `TestRipresaNonCambiaIRichiedentiAPI`: ada lancia, bea
     rifiuta, un token riprende e ada non approva), controller
     (`TestRichiedentiDelTokenAPI`, le forme di `CreatedBy`), registry
     (`TestRegistryBinario`), backup (`CreatedBy` ripristinato).
   - **Cosa manca**: un avviso per le richieste della policy (oggi si
     vedono nella pagina Approvazioni e nel badge, nessuna notifica: serve
     un gate per Slack o email); ruolo minimo, scadenza ed esito alla
     scadenza per regola (oggi fissi: operator, 72 ore, fallisce); la
     validità dell'approvazione per regola (oggi 24 ore per tutte) e un
     uso solo (dentro le 24 ore lo stesso nodo e giro dello stesso run la
     riusa); un
     approvatore indicato per nome; le regole delle variabili d'ambiente
     non danno approvazione; un ciclo che prosegue riesegue anche i giri già
     partiti (come una ripresa); un nodo con ingressi che cambiano a ogni
     esecuzione dentro un ciclo (bersagli diversi) chiede di nuovo a ogni
     prosecuzione; una persona con due account dell'IdP (subject ed email
     diversi) approva con l'altro, e un token creato prima che si salvasse
     `CreatedBy` (o dall'accesso locale) non esclude nessuno oltre a sé; un
     admin che crea un token per un collega resta escluso dai lanci del
     collega con quel token (si esclude chi l'ha creato, non chi lo usa);
     una ripresa con una catena oltre i 2000 caratteri perde i richiedenti
     più vecchi; chi modifica il workflow di un trigger
     altrui (il workflow non salva chi l'ha modificato) ne può approvare i
     nodi; i trigger vecchi hanno un richiedente ignoto finché non si
     ricreano.

I passi 1–4 non cambiano niente per chi usa il sistema e tolgono il debito.
I passi 5–7 sono le funzioni nuove.

## 7. Runner remoti (dopo la policy)

Qui ci sono solo i punti che la policy deve già prevedere. Il design dei
runner avrà un suo documento.

- Un runner è un **soggetto** (`tipo: runner`) con nome, team e le reti che
  raggiunge, dichiarate e firmate quando lo si registra.
- **Dove gira un nodo** è una decisione deterministica: si sceglie un
  runner che raggiunge tutti i bersagli del nodo, ha il plugin installato
  ed è del team del workflow o comune. Se nessuno va bene, il nodo fallisce
  con il motivo. Se ce n'è più di uno, vince quello meno carico.
- Il runner riceve un job firmato (nodo, config, bersagli, regole che lo
  autorizzano) e ricontrolla la policy in locale prima di eseguirlo: un
  server compromesso non deve poter usare un runner per altro.
- I segreti dei segmenti stanno **sul runner**, non sul server: il server
  conosce solo i nomi.

## 8. Il ruolo dell'AI

La domanda è se dove gira un nodo, e quale nodo far girare, possa deciderlo
un'AI che orchestra tutto. La risposta di questo design ha tre parti.

**Dove gira un nodo: no.** La scelta del runner dipende da raggiungibilità,
plugin installati, team e carico. È un problema di scheduling con una
risposta giusta: un algoritmo semplice la trova sempre, in modo
riproducibile e spiegabile. Un modello non aggiunge nulla, e se sbaglia
manda un job nel segmento sbagliato.

**Se un nodo può girare: mai.** L'autorizzazione resta la policy
deterministica di §3. Il motivo è concreto: l'AI legge l'output dei plugin
(banner, pagine, header), e chi controlla un host scansionato lo scrive a
piacere. `llm_router` e l'agente lo trattano già come dato non fidato, con
delimitatori e soglie deterministiche. Se l'AI decidesse anche
l'autorizzazione, un banner ben scritto basterebbe ad allargare il
perimetro.

**Quale nodo far girare: sì, come proposta.** È il terreno dove l'AI vale
davvero:

- scegliere il prossimo controllo dopo un risultato (una porta 445 aperta
  porta a `smb-audit`, un login trovato porta al DAST autenticato);
- costruire un piano per un asset nuovo, partendo dalla sua classe e dalla
  sua criticità;
- dare la priorità ai finding e raggrupparli per causa (`llmtriage`,
  `llmrootcause`);
- tradurre una richiesta in un workflow (`nlbuilder` lo fa già).

L'AI è quindi un **soggetto della policy come gli altri**:

1. agisce con i permessi di chi l'ha avviata (persona, token o trigger) e
   mai oltre;
2. ogni sua azione passa da `policy.Decidi`, come quella di un nodo
   normale (passo 4 della migrazione);
3. le regole possono riferirsi all'origine `agente`: per esempio, "tutto
   quello che è `intrusive` o `net:private` e viene proposto da un agente
   richiede un'approvazione";
4. il piano e la traccia vanno nel run e nell'audit log, come oggi la
   traccia dell'agente.

Un orchestratore "globale" che guarda tutti gli asset è solo un agente con
un trigger e un soggetto di servizio (un token API comune). Questo design
non lo vieta. Lo rende sicuro per costruzione, perché l'unico modo per
allargare quello che fa è scrivere una regola, cosa che solo un
amministratore può fare e che finisce nell'audit log.

## 9. Questioni aperte

- **Bersagli che arrivano dagli ingressi.** Un nodo che scansiona l'output
  di `subdomain-enum` riceve i bersagli a runtime. La policy li controlla
  nell'hook `prima`, quando ci sono già, e scarta solo quelli fuori regola
  oppure rifiuta il nodo. Il passo 6 rifiuta il nodo: scartare vuol dire
  riscrivere gli ingressi del plugin (finding, righe, liste su più porte),
  e un ingresso riscritto male passerebbe un bersaglio fuori ambito. La
  modalità `registra` serve a vedere prima quali workflow di discovery ne
  soffrirebbero. Resta la proposta di scartare e segnalare, da rivalutare
  con un formato degli ingressi che lo renda sicuro.
- **DNS.** Il confronto è sul testo, senza risoluzione, sia nel controllo
  preventivo sia in netguard (passo 6b), che confronta il nome prima di
  risolverlo: un nome non autorizza i suoi indirizzi, e un indirizzo non
  autorizza i nomi che vi puntano. Se un nome autorizzato punta a una rete
  vietata, lo ferma netguard sull'indirizzo risolto; se punta a un
  indirizzo non pubblico, netguard lo ammette solo con la voce IP o rete
  nell'ambito. Un nome autorizzato può invece andare su qualunque IP
  pubblico: chi controlla il DNS di quel nome sceglie dove si collega lo
  scanner su Internet. Le due difese vanno tenute insieme e documentate
  insieme. Un plugin che risolve da sé e si collega all'IP lo dice con
  `netguard.PerNome`, con gli IP risolti.
- **Host sempre ammessi (passo 6b).** Solo i resolver di sistema sulla
  porta 53, per qualunque connessione su quella porta e non solo per il
  client DNS. Le API fisse dei plugin (NVD, GitHub, i feed, un LLM esterno) e
  i nameserver autoritativi vanno negli ambiti: per i plugin DNS e di
  threat intel vuol dire ambiti lunghi o un team che resta in `registra`.
  Se l'esercizio lo chiede, si può aggiungere un elenco di "servizi fissi"
  scritto dall'amministratore, separato dagli ambiti dei bersagli, che
  netguard ammette per tutti: va deciso chi lo scrive e come si vede nei
  run.
- **Plugin fuori da netguard.** Un `.so` in `applica` non parte; un plugin
  `raw_network` parte solo con il controllo preventivo pulito; un plugin
  che fa rete fuori da netguard senza dichiararlo esce dagli ambiti. Un
  namespace di rete per plugin, con il proxy come unica uscita, li
  coprirebbe tutti: è l'evoluzione del sandbox (§7).
- **Prestazioni.** `Decidi` gira per ogni nodo e per ogni iterazione. Le
  regole si tengono in memoria con una versione, e si ricaricano quando la
  versione cambia (anche con più istanze). Fatto nel passo 5: subito
  sull'istanza che scrive, entro 30 s sulle altre.
- **DB che non risponde (fail-open o fail-closed).** Scelta del passo 5:
  - a un ricaricamento fallito si tengono **le ultime regole note** e si
    logga (una volta per serie di errori): la policy non si allarga né si
    restringe per un guasto del DB;
  - se all'avvio le regole del DB non si caricano, **mancano** (valgono le
    sole variabili d'ambiente) e l'errore è nel log come "ATTENZIONE
    policy". È un fail-open limitato: con il DB giù un run non parte
    comunque (il run e i suoi nodi si scrivono nel DB prima di girare), e
    finché le regole non sono caricate ogni decisione riprova a caricarle
    (al massimo una volta al secondo) oltre al controllo ogni 30 s. Così
    il caso pericoloso, un DB che torna su e un nodo che parte prima che
    le regole siano lette, si chiude alla prima decisione che riprova:
    la finestra è al più un secondo dall'ultimo tentativo fallito, e un
    tentativo che fallisce lascia partire senza regole del DB anche il
    nodo che l'ha fatto. Il tentativo si segna alla fine, così chi aspetta
    una query lenta non la ripete in fila. Un fail-closed
    (negare tutto ai workflow di team finché le regole non si leggono)
    fermerebbe anche i workflow che nessuna regola tocca, per un guasto
    che di solito ferma già tutto il resto.
  - **Con gli ambiti autorizzati (passo 6).** Le modalità si caricano con
    le regole e con la stessa versione. A un ricaricamento fallito si
    tengono le ultime regole **e modalità** note: un team in `applica`
    resta in `applica` con i suoi ambiti, uno in `off` resta in `off`.
    Mancare una regola `consenti` restringe, quindi qui le ultime note
    sono la scelta sicura in tutti e due i versi.
  - **Mai caricate (avvio con il DB giù).** Non si sa quale team è in
    `applica`. Negare i nodi `net:private` dei workflow di team sarebbe il
    fail-closed, ma fermerebbe anche i team in `off`, che prima del passo 6
    giravano. La scelta: la decisione su quei nodi è un **consenti in sola
    registrazione** (`bersagli:<team>`, `solo_registra`, motivo "le
    modalità del controllo dei bersagli non sono state lette dal DB, i
    bersagli non si sono controllati"), così ogni nodo partito senza
    controllo resta visibile nel run; l'errore è nel log come "ATTENZIONE
    policy"; ogni decisione riprova a caricare (al massimo una volta al
    secondo). È la più sicura che non blocca i team in `off`: la finestra
    è la stessa delle regole `nega` (un run non parte senza DB, e la
    prima decisione dopo che il DB torna carica tutto). Chi vuole il
    fail-closed per un team in `applica` deve oggi fermare lo scheduler
    finché le regole non si leggono; un fail-closed vero richiede di
    sapere senza DB quali team sono in `applica` (per esempio una
    variabile d'ambiente), da valutare con i primi team in esercizio.
- **Finestre e rinvii (passo 7).** Un nodo negato da una finestra fallisce,
  e con lui il run: per un cron questo vuol dire un run fallito a ogni
  scatto in orario, finché qualcuno non sposta il cron. Un rinvio
  ("riprova alla fine della finestra") è possibile, perché la fine della
  finestra si calcola, ma cambia il modello del run (uno stato in attesa
  di un orario, come `WAITING` per un'approvazione) ed è da decidere con i
  primi utenti. Allo stesso modo un nodo lungo partito prima della finestra
  continua dentro: fermarlo vuol dire interrompere un plugin a metà.
- **Approvazioni della policy (passo 7).** Tre scelte da rivedere con
  l'uso: le richieste non hanno link firmati né notifica (la regola
  sull'auto-approvazione non si può applicare a un link, e il nodo non ha un
  `notify` a valle), quindi chi deve decidere le trova solo nella pagina
  Approvazioni; ruolo, scadenza ed esito alla scadenza sono fissi (operator,
  72 ore, il nodo fallisce); dentro un ciclo la prosecuzione riparte dal
  primo giro, come una ripresa, e la prosecuzione aspetta che siano decisi
  tutti i giri in attesa. Un'alternativa per i cicli è riprendere un ciclo
  a metà, che oggi l'engine non sa fare.
- **Storia delle regole.** L'audit log registra chi ha scritto, non il
  contenuto: dopo un `PUT` o un `DELETE` la versione precedente di una
  regola non resta da nessuna parte, e su SQLite (e MySQL prima della 8.0,
  dopo un riavvio) l'ID della regola più alta cancellata può essere
  riusato, quindi un `db:N` nei run vecchi può indicare un'altra regola.
  Da risolvere con una cancellazione logica o una tabella delle versioni.
- **Tetto delle regole.** `MaxRegole` (200) vale alla creazione, ma non è
  garantito sotto creazioni concorrenti né dopo un ripristino: per questo
  caricamento ed elenco non lo applicano, e una regola in più si vede e
  conta.
- **Nomi.** Il codice usa identificatori italiani. Se `policy` e
  `Effects` diventano l'API per i plugin di terzi, conviene decidere prima
  la lingua dell'SDK pubblico.
