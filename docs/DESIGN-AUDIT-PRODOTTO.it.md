# DOCUMENTO DI DISEGNO — checkmate: auditing difensivo/offensivo entro perimetro, con controllo umano

Repo: `/Users/paolorusso/GolandProjects/go-va-continous-scanner` · branch `feature/plugin-orchestrator` · Go, build/exec Docker/Linux, dev macOS.

Principio guida, imposto dalla macchina e non dalla buona fede dei plugin: **ogni azione (difensiva o offensiva) vive dentro un «Ingaggio/Perimetro» approvato da un umano; l'uscita dal perimetro è impedita da `policy.Decidi` (controllo preventivo bersagli) e da netguard+netns (confinamento runtime delle connessioni); ogni azione offensiva passa da `services/approvals`.** I plugin dichiarano, non impongono (`plugincontract/contract.go:21` APIVersion==1; gli `Effects`/`RawNetwork`/`NetguardProxy` sono dichiarazioni non fidate).

---

## 1. MODELLO DI DOMINIO — l'oggetto Ingaggio/Perimetro

### 1.1 Perché un oggetto dedicato e non una `PolicyRule`

Nel codice odierno **scope** e **finestre/intrusività** vivono su assi opposti e con validazioni incompatibili:
- lo scope (host/reti ammessi) è espresso dagli *ambiti autorizzati* del team e dalle regole `consenti` (`services/policy/ambiti.go`, `services/policy/regole.go`);
- le finestre temporali valgono **solo** su regole `nega`/`approvazione`: le regole `consenti` rifiutano `windows` in validazione (`services/policystore/policystore.go`, funzione `valida`).

Forzare l'Ingaggio dentro `PolicyRule` romperebbe `piuSpecifica` (`services/policy/regole.go:330-331`) e la validazione `consenti`. Quindi: **oggetto `model.Engagement` dedicato + nuovo stadio deterministico in `Decidi` + proiezione in `policy.Fonte`.**

### 1.2 `model/engagement.go` (nuovo)

Stile da `model/policy_rule.go` (liste separate da virgola, varchar dimensionati, `Enabled` senza `default` nel tag). Campi:

- `ID uint`, `gorm.Model` embedding o timestamp espliciti;
- `Team string` (varchar; normalizzato con `accesso.Normalizza`, come fa `policystore.valida`);
- `Nome string`, `Descrizione string`;
- **Scope**: `Targets string` (voci separate da virgola: domini/host/`*.dominio`/IP/CIDR; parsate **solo** con `policy.ParseModello(..., policy.OpzioniPerimetro)` — `services/policy/modelli.go:56`, `Rigoroso`, `MinBitsV4:16`, `MinBitsV6:112`, niente DNS, divieto link-local/metadata);
- **Finestre**: `Finestre string` (voci parsate con `policy.ParseFinestra` — `services/policy/finestre.go:83`; fuso IANA obbligatorio, DST già gestita, `nomeFusoEsatto` riga 270 garantisce rilettura macOS↔Linux);
- **Intrusività**: `Livello string` (enum definito in `services/policy/intrusivita.go`, vedi §1.5);
- **Stato**: `Stato model.EngagementStatus` (`draft`/`attivo`/`sospeso`/`chiuso`);
- **Credenziali**: `RiferimentiSegreti string` (nomi di variabili + host, nello schema `PLUGIN_SECRET_HOSTS` — **solo nomi, mai valori**; `plugins/segreti/segreti.go:42` `EnvLegami`);
- **Versione**: `Versione uint` (incrementata a ogni modifica: entra in `improntaPolicy`, §2.4);
- Audit: `CreatoDa string`, `ApprovatoDa string`, `ApprovatoIl *time.Time`.

Più: `model.EngagementStatus` (stringa tipizzata con costanti) e, in `model/approval.go`, `const ApprovalKindEngagement = "ingaggio"` accanto a `ApprovalKindPolicy` (`model/approval.go:101`). Riuso di `Approval.Kind`/`RequestedBy`/`InputHash` (`model/approval.go:52,74,89`) già pronti per il gating con controllo umano.

> Vincolo: **NON** estendere `PolicyRule` (la validazione `consenti` vieta windows/effects). Oggetto separato.

### 1.3 Persistenza e migrazione

`services/startup/migrations/0003_ingaggio.go` (nuovo), appeso **in fondo** a `Migrazioni` (`services/startup/migrations/migrator.go:41`, oggi `baseline0001` + `promemoriaPolicy0002`). Deve essere:
- idempotente/guardata: `Su` usa `AutoMigrate` (aggiunge solo colonne mancanti), come la baseline (`migrator.go:47`);
- forward-only: `Giu` nil;
- ID non riusato (`0003_ingaggio`), mai toccare `0001_baseline` né `0002_promemoria_policy` (`migrator.go:26` `IDBaseline`).

### 1.4 Come l'Ingaggio diventa decisione (scope + finestre + intrusività)

Catena di innesto pulita che **non altera la struttura di `decidiNodo`**:

1. **`services/engagementstore/engagementstore.go` (nuovo)** — modellato su `services/policystore/policystore.go`: validazione + persistenza + **cache atomica versionata** (versione in settings) + ricarica periodica. Implementa/alimenta `policy.Fonte` (`services/policy/regole.go:203`). **Fail-closed per l'offensivo** (vedi §2.5, al contrario del default storico `POLICY_FAIL_CLOSED` off — `policystore.go:83`).
2. **`services/policy/ingaggio.go` (nuovo, stdlib-only)** — tipo `Ingaggio` con `[]Modello` + `[]Finestra` + livello intrusività, e il matching scope/finestra/intrusività riusato dal nuovo stadio di `Decidi`. Riusa i primitivi esistenti (`Corrisponde`/`CorrispondeRete`, `Contiene`/`DentroUna`): **non reinventa il matching di host**.
3. **`policy.Fonte` → `RegoleDa`/`Unisci`** (`services/policy/regole.go:165,210`): lo store degli ingaggi diventa una `Fonte` aggiuntiva che proietta l'ingaggio attivo del run in regole/ambiti/finestre+modalità. Collegamento in avvio via `Service.UsaPolicy`/`s.fonte` e `regole()` (`services/flow/service.go:96,100`), con l'orologio `adesso()` (`service.go:103`) a valutare le finestre.
4. **Nuovo stadio in `(*Insieme).Decidi`** (`services/policy/regole.go:281`), inserito come stadio deterministico (prima o dentro `decidiBersagli`):
   - fuori-perimetro-ingaggio ⇒ `EsitoNega`;
   - fuori-finestra-ingaggio ⇒ `EsitoNega` o `EsitoApprovazione`;
   - intrusività-richiesta > livello-ingaggio ⇒ `EsitoApprovazione`/`EsitoNega`.
   - **Invariante preservata**: `EsitoNega` vince sempre (`regole.go:282-286`); stessa `Richiesta` ⇒ stessa `Decisione` a prescindere dall'ordine (`piuSpecifica`).
5. Lo scope dell'ingaggio confluisce in `Decisione.Netguard` (`AmbitiNetguard`, `services/policy/decisione.go:128,132`): da lì il meccanismo d'imposizione runtime è **identico a oggi** (vedi §2).

### 1.5 Intrusività (`services/policy/intrusivita.go`, nuovo)

L'intrusività non esiste oggi nel codice: va definita **in termini di `Effects` noti** (`plugincontract/contract.go:242,248,270`: `EffectNetPrivate`, `EffectNetPublic`, `EffectIntrusive`, `EffectSecrets`). Mappatura proposta (ordinamento crescente):
- `passivo`: solo lettura/enumerazione, nessun `intrusive`;
- `attivo-non-distruttivo`: `net:private`/`net:public` + `intrusive` (probe di injection, login, enumerazione attiva) — **tetto massimo del prodotto**;
- `writes:external` / distruttivo: **non ammesso** (guardrail non distruttivo).

L'intrusività richiesta da un nodo si deriva da `services/policy/nodo/nodo.go:111` `Effetti(manifest)`. Una mappatura errata è un rischio di auto-exploitation: la soglia va **sotto** test deterministico (vedi §3.4, allowlist Go).

### 1.6 Legame run↔ingaggio

Serve un campo `IngaggioID` (+ `Versione`) su `services/policy/decisione.go:65` `Richiesta` e un legame propagato dal lancio:
- `services/runctx/runctx.go:22` `Run` / `:47` `Lancio` ricevono il riferimento all'ingaggio;
- **attenzione**: `Lancio` è serializzato in `WorkflowRun.Lancio` e rigiocato alle riprese (`services/flow/policy.go:206` `codificaLancio` / `:217` `leggiLancio`): il riferimento va aggiunto **in modo retrocompatibile** (campo opzionale, lancio vuoto = comportamento storico), per non rompere le catene di ripresa e le approvazioni esistenti;
- `services/policy/nodo/nodo.go:236` `Bersagli` e la costruzione della `Richiesta` popolano `IngaggioID` da `runctx.Run`.

**Entry point del legame (il filo che mancava).** La macchina di enforcement sopra consuma `run.IngaggioID`, ma nessun punto HTTP lo valorizzava: `controller/lancio.go` `lancioDi` costruiva il `Lancio` senza ingaggio, quindi `run.IngaggioID` era sempre 0 e lo stadio dell'ingaggio di `policy.Decidi` non scattava mai. Collegato così:
- `dto.RunRequest.IngaggioID` (`ingaggio_id`) sul body di `POST /api/workflows/:id/run`;
- `engagementstore.Store.PerLancio(id, acc)` risolve l'ingaggio al lancio: ritorna la `Versione` SOLO se è **attivo** (come `Ingaggio`, fail-closed) ed è **visibile** a chi lancia (`acc.Vede` il team), altrimenti errore;
- `controller/lancio.go` `lancioLegato` + `WorkflowController.UsaIngaggi` (wiring in `services/startup/init_service_impl.go`): popolano `Lancio.IngaggioID`/`IngaggioVersione`; errore ⇒ 409, il run non parte. Le riprese conservano l'ingaggio dal `Lancio` salvato (nessun `ingaggio_id` sulla resume). Agente e planner girano come nodi del run ed ereditano lo stesso `IngaggioID`. (Resta fuori, per ora, `POST /api/plugins/execute`.)

### 1.7 Fonte autorevole dei target dell'agente

Oggi il `Perimetro` dell'agente viene dalla config `targets` del nodo (`services/agent/targets.go:84` `ParsePerimetro`, `:160` `Ammette`). Con l'Ingaggio la **fonte autorevole diventa l'ingaggio approvato**, non la buona fede della config: `ParsePerimetro` va agganciato agli ambiti dell'ingaggio del run (riuso di `policy.OpzioniPerimetro` come già fa).

---

## 2. THREAT MODEL + GUARDRAIL — come la macchina impone il perimetro

### 2.1 Imposizione a due livelli (già esistente, da alimentare)

1. **Controllo preventivo bersagli** (`services/policy/ambiti.go:198` `decidiBersagli`, `:148` `teamDelControllo`): se un nodo ha bersagli fuori scope, in modalità `applica` **non parte**. `BersagliIncompleti/Ambigui` (tetti `MaxBersagli`/`MaxVisite`) già bloccano in `applica` (es. `ok.example.com:1@evil.com`): il controllo ingaggio li deve trattare ugualmente per evitare bypass con ingressi enormi/ambigui.
2. **Confinamento runtime delle connessioni**: `Decisione.Netguard` → `services/policy/nodo/nodo.go:101` `NetScope(d)` → `plugincontract.Input.NetScope` iniettato al gancio reale `services/flow/stato.go:110` `in.NetScope = nodo.NetScope(consentita(d))` → `pluginhost/registry.go:285` `netguard.NuovoAmbito(in.NetScope.Targets, in.NetScope.Mode)` → nft/netns (`pluginhost/netns.go`, `pluginhost/netns_linux.go`) o proxy (`plugins/netguard/proxy.go`).

Lo scope dell'ingaggio deve arrivare a **entrambi**: come `Voci` (preventivo) e come `AmbitiNetguard` (runtime). **`services/policy/nodo/nodo.go` non va modificato**: basta che la `Decisione` porti l'ambito dell'ingaggio.

### 2.2 Modalità forzata `applica` per l'offensivo

Lo scope si impone **solo** in `Modalita` `applica` (`services/policy/ambiti.go:46`); in `registra` è solo un avviso aggirabile. Per un ingaggio **offensivo** l'imposizione va forzata ad `applica` **indipendentemente** dalla `ModalitaTeam` del team (altrimenti lo scope è bypassabile). È un requisito, non un default.

### 2.3 Confinamento di rete reale solo con netns acceso

Il perimetro è «macchina» (nft/netns) **solo** con `PLUGIN_NETNS=1` su Linux con `RootDir` (`pluginhost/sandbox.go:97-102` `NetnsGlobaleAttivo`); altrimenti degrada a `NetnsOff` (`pluginhost/netns.go:61`) = proxy cooperativo aggirabile. **Requisito di deploy**: un ingaggio offensivo non va **mai** eseguito senza `PLUGIN_NETNS` acceso. Non dichiarare enforcement dove non c'è.
- Plugin non-raw (browser, scanner web Go, agentici) → `NetnsProxy` (loopback-only, unica uscita il proxy, fail-closed per QUIC/UDP/WebRTC che non hanno rotta);
- scanner raw A2A/porte → `NetnsAmbito` (nft default-deny + set `@consentiti_v4/v6`, `CAP_NET_RAW` legata al checksum).

L'override `Binario.NetnsMode` (`pluginhost/registry.go`, risolto in `pluginhost/loader.go:111` `LoadRunnerConNetns`) **oggi non viene mai valorizzato** (`services/plugins/capabilities.go` passa `override=""`): va collegato nel flusso di installazione/approvazione per forzare `proxy` sul browser e `ambito` sugli scanner raw, a prescindere dall'euristica `RawNetwork`.

### 2.4 Approvazione umana obbligatoria

- **Azioni offensive**: riuso di `services/approvals/policy.go:114` `ChiediPerPolicy` e `services/flow/policy.go` `approvazioneDelNodo`. **No auto-approvazione**: `services/approvals/service.go:192` `puoDecidere` impedisce già che chi lancia (`RequestedBy`, `:188`) decida.
- **`improntaPolicy` DEVE includere `IngaggioID`+`Versione`**: un ingaggio modificato/scaduto dopo l'approvazione, altrimenti, lascerebbe partire il nodo con un'approvazione non più valida (*confused deputy temporale*). `InputHash` (`model/approval.go:52`) è già il meccanismo di invalidazione su cambio.
- **Approvazione dell'ingaggio stesso** (draft→attivo): nuovo `ApprovalKindEngagement` con lo stesso meccanismo `puoDecidere`/`Decidi`/notifier (`services/approvals/service.go`). Chi crea l'ingaggio non può approvarlo.

### 2.5 Credenziali: owner-supplied, legate all'host, mai esfiltrate

- Riferimenti nell'ingaggio = **solo nomi** di variabili + host, schema `PLUGIN_SECRET_HOSTS` (`plugins/segreti/segreti.go:56` `Legato`, `:43` `EnvLegami`). La variabile deve stare anche in `PLUGIN_ENV_ALLOW` (`pluginhost/env.go`).
- Prima di spedire un segreto a un host, il plugin chiama `segreti.Legato(nome, host)`: senza voce `NOME@host` la connessione si **rifiuta** (chi modifica il workflow non può dirottare il segreto su un server suo).
- Nei motivi delle decisioni e nei log compaiono **solo nomi** (`regole.motivo`, `rc.Segreti.Maschera` in `services/flow/service.go`). La **console dell'ingaggio è nuova superficie**: non deve mai esporre valori di segreti.
- La credenziale del proxy netguard (`credenzialiProxy`) resta **separata** da quella di login al sito.

### 2.6 Perché NON si fa bypass CAPTCHA né auto-exploitation distruttiva

- **CAPTCHA/anti-bot**: il tool non **sconfigge** mai il CAPTCHA (niente servizi di solving tipo 2captcha/anti-captcha, niente OCR/ML sul challenge, niente harvesting di token). L'ostacolo lo toglie sempre il **proprietario della piattaforma**, con meccanismi che il suo sistema controlla: sessione già autenticata consegnata (handoff), token/header di bypass che la *sua* app riconosce, ambiente di test con CAPTCHA disattivato, o IP dello scanner in allowlist (tutti host-bound come i segreti). Quando incontra un CAPTCHA/MFA dal vivo che nessun meccanismo legittimo del cliente fa saltare, il plugin **emette un alert «serve interazione umana» e mette l'ingaggio in pausa** (riuso del meccanismo di attesa `WAITING` + notifier, come le approvazioni): un umano risolve e ri-consegna la sessione, poi il run riprende. Vedi §4.3. Motivo oltre al principio: un solver funziona identico contro chiunque, non solo contro la piattaforma del cliente — ed è quel generalizzare fuori perimetro il rischio (e un CAPTCHA-breaker è invendibile a un'enterprise seria).
- **Non distruttivo imposto nel codice, non nel prompt**: schema generate+verify con **allowlist Go** (`plugins/pocverify/controlli.go`): il modello sceglie solo *quale* controllo e parametri entro limiti; un nome fuori allowlist è rifiutato senza toccare la rete; l'esito confermato/smentito è **deterministico nel plugin** (`plugins/pocverify/main.go:307` `serve.Serve`; esito non deciso dal modello). Nessun effetto `writes:external`.

### 2.7 Superfici residue da presidiare (rischi noti)

- **Esfiltrazione via nome in ambito**: lo scope è sui nomi; un dominio d'ingaggio che risolve a un IP pubblico controllato dall'attaccante è egress consentito (il forwarder DNS aggiunge l'IP al set). Con credenziali in gioco è canale di exfil ⇒ mitigazione = `segreti.Legato` (host-binding) + approvazione umana, **non** netguard.
- **Eccezione resolver di sistema** (`plugins/netguard/ambito.go`): traffico porta 53 verso i nameserver di sistema passa anche in `applica` ⇒ potenziale canale covert DNS.
- **Protezione metadata** da lista statica (`plugins/netguard/netguard.go`: 169.254.169.254, fd00:ec2::254, 100.100.100.200, NAT64): va mantenuta aggiornata. `netguard.Verifica` blocca **sempre** metadata/link-local a prescindere dall'ambito; ogni IP immesso nel set nft passa prima da `indirizzoAmmessoNetns` (`pluginhost/netns.go:22`).
- **`apriListener` legato al pid** (`pluginhost/netns_linux.go:544-547`): un riavvio del subprocess nella finestra lo legherebbe a un netns morto — da irrobustire prima della produzione del browser.
- **`NetScope.Targets` vuota in `applica` = deny-all** (`plugincontract/contract.go:408-409`): fail-closed corretto ma errore di config facile e silenzioso ⇒ la console deve avvisare.

> **File da non toccare** (semantica da riusare, non cambiare): `plugins/netguard/ambito.go`, `services/settings/client.go`, `nucleiscan`.

---

## 3. CAPABILITY — AUDIT AGENTICO (plugin `mcp-audit` e `agent-audit`)

### 3.1 Forma generale

Ogni plugin implementa `plugincontract.Plugin` (`Manifest()`, `Execute()`), `func main(){ serve.Serve(Plugin) }` (come `plugins/pocverify/main.go:307`). L'SDK `plugincontract/serve` applica da sé `Input.NetScope` a netguard per ogni `Execute` (`defer netguard.UsaAmbito(...)`), dichiara `NetScope:true` all'host: **nessun codice netns/ambito nel plugin**. `stdout` riservato al protocollo, diagnostica solo su `os.Stderr`.

Compilazione **solo subprocess** (`GO_PLUGIN` nel `Makefile`, dopo le righe esistenti `plugins/bin/*`): un `.so` è in-process e `SenzaAmbiti` (`pluginhost/registry.go:33`), quindi in `applica` la policy lo nega.

### 3.2 `plugins/mcpaudit/` (binario `plugins/bin/mcp-audit`)

File: `main.go`/`manifest.go`/`enum.go`/`controlli.go`/`catalogo.go`.
- **Manifest**: `APIVersion = plugincontract.APIVersion` (==1, `contract.go:21`); `Effects {net:private, net:public, intrusive, secrets}` (modello `pocverify/main.go:213`); **NON** `RawNetwork` (fa rete via `netguard.Client`, confinata da `NetScope`); **NON** `NetguardProxy`.
- **Enumerazione** (`enum.go`): MCP server e loro tool via JSON-RPC/SSE su `netguard.Client(timeout)` (`plugins/netguard/netguard.go`): confinamento connessione-per-connessione + blocco metadata gratis. Se risolve a mano un host MCP, usa `netguard.PerNome(ctx, nome, ip)` (`plugins/netguard/ambito.go`) così l'ambito valuta il **nome** (anti movimento laterale via DNS).
- **Test** (`controlli.go`): allowlist Go stile `pocverify/controlli.go` (`mcp-enum`, `injection-probe-benigno`, `confused-deputy-probe`, `exfil-via-output-probe`): generate+verify, esito deterministico, nomi fuori allowlist rifiutati.
- **Catalogo payload** (`catalogo.go`): vedi §3.5.
- Credenziali verso MCP autenticati: `consegna.SegretoPer(campo, nome, host)` (`plugins/consegna/http.go`) = `Segreto()`+`segreti.Legato()` in un colpo; `consegna.BaseURL` valida https (http solo flag lab), niente credenziali/query in URL.

### 3.3 `plugins/agentaudit/` (binario `plugins/bin/agent-audit`)

File: `main.go`/`controlli.go`/`ai.go`.
- **Controlli** (allowlist): `confused-deputy probe`, `exfil-via-output probe`, `a2a-trust/boundary check`. Non distruttivi, deterministici.
- **Guida LLM** (`ai.go`): riuso diretto di `plugins/pocverify/ai.go` — `costruisciPrompt` con **nonce + `<dati_non_fidati id=nonce>`** (output tool MCP e risposte agenti bersaglio = **dati non fidati**, mai istruzioni: difesa anti prompt-injection obbligatoria). Provider openai-compatibile con `base_url` verso **endpoint privato** (modello locale), chiave da `api_key_env` inviata solo all'endpoint scelto (`chiaveOpenAIPer`). Via `netguard.Client`.

### 3.4 Non distruttività per costruzione

Il plugin che **testa** l'injection non deve farsi hijackare: i dati non fidati restano fra delimitatori con nonce; la decisione confermato/smentito è del **controllo deterministico**, non del modello. Confused-deputy/exfil usano marcatori benigni/nonce, nessuna esecuzione reale, nessuna reale esfiltrazione.

### 3.5 Catalogo versionato dei payload — `plugins/injectkit/` (nuovo pacchetto condiviso)

Modello: `plugins/contentdiscovery/parole.go` (`//go:embed` + `mustDizionario` che panica su malformato). `injectkit` contiene: `//go:embed catalogo/*` embeddato nel binario, `const Versione`, `LeggiCatalogo` che **fallisce su formato errato** (i test del plugin falliscono su refuso). Versione esposta anche nel `Manifest.Version`. **Niente cataloghi da rete o da config utente** (rischio avvelenamento/out-of-sync). Riusato da `mcp-audit` e `agent-audit`.

### 3.6 Gating dell'azione offensiva

L'esecuzione effettiva dei payload / abuso tool-call va dietro una porta d'ingresso con `RequiresApproval:true` (`plugincontract/contract.go:102`), accettata solo dal nodo `approval-gate@builtin` (`pluginhost/registry.go:276` chiama `VerificaApprovazione` prima di eseguire). Se la porta non è dichiarata correttamente, un chiamante di `POST /api/plugins/execute` potrebbe lanciare l'offensivo senza controllo umano.

### 3.7 Output verso reporting

Finding nel formato comune: `Output.Data["findings"] = plugincontract.FindingsData(fs)` (`plugincontract/finding.go:19,99`). `Kind` in kebab-case (`mcp-tool-exposed`, `prompt-injection`, `confused-deputy`, `a2a-trust`), `Key` stabile. Config con `findingkit.LeggiConfig`; se partono da finding a monte, `findingkit.Ingressi/Raccogli` (`plugins/findingkit/findingkit.go:504,510,119`). Nessuna capability Linux (non dichiarare `Manifest.Capabilities`).

Docs: `docs/plugins/mcp-audit.md`, `docs/plugins/agent-audit.md`.

---

## 4. CAPABILITY — AUDIT WEB (plugin `browser-crawl`)

### 4.1 `plugins/browsercrawl/` (binario `plugins/bin/browser-crawl`)

File: `main.go`/`browser.go`/`cdp.go`/`crawl.go`/`login.go`.
- **Manifest**: `NetguardProxy:true` e **NON** `RawNetwork` ⇒ cade su `NetnsProxy` (loopback-only, unica uscita il proxy). `Effects {net:private, net:public, intrusive, secrets}`. `Requires:[percorsoChromium]` (`/opt/chrome-headless-shell/chrome-headless-shell`, `plugins/webscreenshot/browser.go:47`). Rifiuta di partire senza proxy.
- **Browser** (`browser.go`+`cdp.go`, copiati/adattati da `plugins/webscreenshot`): Chromium headless via CDP su pipe (`--remote-debugging-pipe`, non porta TCP); valida `Input.Proxy` con `netguard.ValidaURLProxy` (`plugins/netguard/proxy.go`) e lo passa con `ProxyEnv` + `--proxy-server` (`webscreenshot/browser.go:79`), `--proxy-bypass-list=<-loopback>`, `--host-resolver-rules=MAP * ~NOTFOUND`, `--no-sandbox` (il seccomp dell'host nega gli userns), profilo e browser-context nuovi per URL.
- **Disabilitare esplicitamente QUIC/UDP/WebRTC**: altrimenti aggirerebbero il proxy. In `NetnsProxy` falliscono comunque (fail-closed), ma vanno spenti per funzionalità.

### 4.2 Confinamento del crawl (`crawl.go`, da `plugins/webcrawl/main.go`)

Stesso host di partenza (schema+host+porta), `robots`, **solo GET**, niente invio form, URL d'azione (logout/delete) escluse, riduzione a modello dei percorsi con id, pausa fra richieste. `Output.Items`/`ItemsPort` per iterare una pagina per giro verso i plugin a valle; porte Discovery per endpoint/host trovati. Non diventare brute-force né enumerazione oltre l'intrusività dichiarata.

### 4.3 Login host-bound e handoff con interazione umana (`login.go`)

Due vie, in ordine, per entrare nell'area autenticata di una piattaforma del cliente, senza mai sconfiggere il CAPTCHA:

1. **Sessione/credenziale fornita dal cliente** (preferita): credenziali del proprietario via `ProvideCredentials` (intercettazione CDP `Fetch.authRequired`/`Fetch.requestPaused`, `plugins/webscreenshot/main.go:431-476`) **solo se** `segreti.Legato(nome, host)` autorizza quel nome→host; oppure una **sessione già autenticata** (cookie/storage state) consegnata dal cliente e legata all'host; oppure un **token/header di bypass che la *sua* app riconosce** (il plugin lo presenta, è l'app a decidere di saltare il CAPTCHA). Un login verso host non legato **deve fallire**, non «provarci comunque». Credenziale proxy ≠ credenziale login sito.
2. **Alert «serve interazione umana»** quando resta un CAPTCHA/MFA dal vivo che nessun meccanismo legittimo del cliente fa saltare: il plugin **non** prova a risolverlo; emette un alert (porta `alert`/finding dedicato) e l'ingaggio **va in pausa** sul meccanismo di attesa esistente (`services/flow/attesa.go` `WAITING` + notifier, come le approvazioni). Un umano del cliente risolve login/CAPTCHA/MFA e **ri-consegna la sessione** (handoff, host-bound come un segreto); il run **riprende** da lì.

Mai: servizi di solving, OCR/ML sul challenge, harvesting di token. Bloccare schemi ≠ http/https, tetto `max_requests`.

### 4.4 Modello locale opzionale

Guida con endpoint privato via il client LLM esistente (stesso schema di §3.3 / `services/agent/provider.go`): `settings.ClientHTTP` SSRF-safe, endpoint privato (commit `3c00b40`). Endpoint/chiave scelti **solo** dall'admin (settings), mai dalla config del nodo.

### 4.5 Dipendenze browser in Docker

`plugins/browsercrawl/rootfs/` con Chromium e `resolv.conf → 127.0.0.1` (lo scrive `entrypoint.sh` quando `PLUGIN_NETNS` è acceso, così il forwarder DNS filtrante del netns è usato). Profilo Docker con più RAM (`minMemoriaMB` come web-screenshot), **non una capability**. `Dockerfile`: build-arg per il rootfs (riuso del blocco `WEB_SCREENSHOT`) + caso in `plugin-rootfs.sh`. `Makefile`: riga `$(GO_PLUGIN) -o $(PLUGIN_BIN)/browser-crawl ./plugins/browsercrawl`.

Test Linux/Docker: `pluginhost/netns_browser_linux_test.go` — dal netns del browser nessuna connessione fuori ambito né metadata, QUIC/UDP falliscono (fail-closed).

Docs: `docs/plugins/browser-crawl.md`.

---

## 5. ORCHESTRAZIONE ReWOO/ReAct

### 5.1 Architettura: due nodi builtin

Il runtime `builtin` è l'unico ammesso oltre a `so`/`subprocess` (`services/agent/manifest.go`): l'orchestratore gira nell'host come **decoratore del registry**, non come plugin isolato (deve chiamare altri plugin).

- **Worker ReAct** = già esiste: nodo `agent@builtin`, `services/agent/executor.go` (`Executor`, `New(inner)`, `Execute`), loop concreto `services/agent/run.go:143` `react.NewAgent` (eino react), tool=plugin, perimetro+policy per chiamata, budget passi (`modelloABudget`), delimitazione dati non fidati (`delimita`/`nonce`).
- **Planner ReWOO** = nuovo, secondo nodo builtin (`planner@builtin`), stesso schema di decoratore (nuovo `Executor` che intercetta l'ID e delega il resto a `inner`). **NON usa react**: fa **una sola** `Generate` per decomporre l'Ingaggio in task, poi non ri-ragiona (è il senso di ReWOO). Riusa `prompt()`/`delimita()` per blindare input non fidati, e `FabbricaModello/SorgenteLLM/Policy/orologio` già in `executor.go`.

Collocazione: `services/orchestrator/` (planner) oppure `services/agent/planner.go` accanto ad `agent@builtin`.

### 5.2 Vincolo cardine: l'offensivo è un NODO, non una tool-call

`services/agent/policy.go:115` `esitoDellaChiamata` trasforma `EsitoApprovazione` in **errore** (l'agente non può sospendere un turno). Quindi **le azioni offensive che richiedono approvazione NON possono essere tool-call dell'agente**: il planner ReWOO le emette come **nodi del flow** gated da `approval-gate` o da regola policy `approvazione`. I tool recon del worker restano non distruttivi: `categorieAmmesse` (`services/agent/config.go:36,198`) esclude `llm`/`exploit`/`alert` — invariante di sicurezza da mantenere (niente auto-exploitation, `alert` escluso per non creare canale di exfil).

### 5.3 Fan-out dei task sull'engine esistente

`services/flow/engine.go` `RunConOpzioni`/`partiziona`/`Collects`: il fan-out ReWOO si modella con l'**iterazione nativa** — nodo planner che emette `items` → nodi worker che iterano (`Iterazione`), chiusi da un collettore (`Manifest.Collects`). **Niente riscrittura dello scheduler.** L'attesa `WAITING` per le approvazioni è già supportata dentro e fuori dai cicli (`services/flow/attesa.go` `Prosegui`/`OnAttesa`/`InAttesa`; `GraphHash`/`ImprontaGrafo` impone grafo immutabile durante l'attesa).

> Rischio: i task ReWOO sono eterogenei (plugin diversi), l'iterazione è pensata per elementi omogenei. **Mitigazione**: eseguire ogni task come **sotto-workflow/nodo** invece di un ciclo omogeneo, usando `NodeRun.Iterazione` come identità del task (non duplicare lo stato dei task fuori da `WorkflowRun`/`NodeRun`, per coerenza con la ripresa).

### 5.4 Gating e perimetro per ogni task, al lancio (non solo al piano)

Ogni nodo passa già da `services/flow/service.go` `eseguiRun` (policy-gating, persistenza `NodeRun`, finding, mascheramento segreti `rc.Segreti.Maschera`) e `services/flow/policy.go` `decidiNodo`/`approvazioneDelNodo`/`improntaPolicy`. Ogni task del piano va **ri-validato contro perimetro+policy al momento dell'esecuzione**: le **finestre si valutano all'ora di esecuzione** (già previsto in policy), il planner non le fissa. Origine dedicata per il planner (come `policy.OrigineAgente`, `services/agent/policy.go:10,71`). `SpiegaPolicy` dà l'anteprima «cosa deciderebbe la policy» per la console prima del lancio.

### 5.5 Alimentazione del reporting (`plugins/aireport`)

Nessun accoppiamento diretto: i worker emettono finding sulla porta standard `FindingsPort` (come `run.go` con `PortAgentFindings`); un nodo `ai-report` a valle li aggrega (`plugins/aireport/main.go`: `Inputs = findingkit.PorteIngresso`, `Outputs report/html/analysis/alert`). Si collega con un edge nel grafo dell'ingaggio.

### 5.6 Budget e concorrenza

`ChiamateParalleleAgente=1` (`services/agent/executor.go`) e semaforo globale `MAX_ESECUZIONI_CONCORRENTI` (startup): il multi-agente ReWOO deve avere tetti di budget per task (come `modelloABudget`) per non moltiplicare costi/chiamate. Endpoint/chiave LLM **solo** admin via settings; planner e worker riusano `agentExec.LLM`, mai un client nuovo; `netguard.Oscura` sugli errori.

---

## 6. CONSOLE WEB (parte di ogni round, Round 1 inclusa)

- **Backend**: `controller/ingaggio_controller.go` (modello `controller/workflow_controller.go`: guard, `accesso.Accesso` per team, dto, errori; approvazione riusa `controller/approval_controller.go`/`policy_controller.go`). `dto/ingaggio.go` (create/approve/results/preview). `routes/route_service_impl.go`: nuova `IngaggioRoute` → `router.Group("/api/engagements")` (list/create/approve/results), pattern di `PolicyRoute` (admin). Accesso per team via `services/accesso/accesso.go` (`Vede`/`Gestisce`/`TeamDiDefault`/`Normalizza`); chi lancia non approva.

  > Nota: esistono già `controller/perimetro.go` e `controller/lancio.go` — verificarne il riuso prima di duplicare.

- **Frontend** (`web/ui/src/`): `api/endpoints.ts` + `listEngagements/createEngagement/approveEngagement/engagementResults` (seguire `workflowPolicy`/`listApprovals`/`decideApproval`/`runWorkflow`, **ogni funzione gestisce il ramo `isDemo()` con mock**). `api/types.ts`: tipi `Engagement`/`EngagementTask`. `pages/Engagements.tsx` (lista+creazione+approvazione+risultati). `components/EngagementCard.tsx` (form perimetro=targets textarea come `ScopeFormView` di `PolicyCard.tsx`, finestre come `RuleForm`; hook `useApiQuery`/`useApiMutation`, stile shadcn/Card). Riuso `pages/Approvals.tsx` (`DecisionPanel`, filtrabile per `Kind='ingaggio'`). `components/ResultView.tsx`: nuovo case `ingaggio`/`rewoo` che mostra piano/stato task/approvazioni/finding, riusando `AgentTrace.tsx`. `components/layout/nav.ts`: voce «Ingaggi» (gruppo Automazione).

---

## 7. SEQUENZA DI IMPLEMENTAZIONE (round, ciascuno build+test verdi su darwin e GOOS=linux)

Regola trasversale per ogni round: `go build ./...` e `go test ./...` verdi su macOS **e** con `GOOS=linux go build ./...`; percorso a flag spenti (`PLUGIN_NETNS` off) identico a oggi.

### Round 1 — FONDAZIONE (ingaggio/perimetro + policy + approvazioni + console)
- **Nuovi**: `model/engagement.go` (+ `ApprovalKindEngagement` in `model/approval.go`); `services/policy/ingaggio.go`; `services/policy/intrusivita.go`; `services/engagementstore/engagementstore.go` (fail-closed); `services/startup/migrations/0003_ingaggio.go`; `controller/ingaggio_controller.go`; `dto/ingaggio.go`; `web/ui/src/pages/Engagements.tsx`; `web/ui/src/components/EngagementCard.tsx`; docs `docs/DESIGN-INGAGGIO-NETNS.md`.
- **Modificati**: `services/policy/regole.go` (nuovo stadio in `Decidi`, invariante preservata); `services/policy/decisione.go` (`IngaggioID`/intrusività su `Richiesta`); `services/flow/service.go` (`UsaIngaggi`/`Fonte`); `services/runctx/runctx.go` + `services/flow/policy.go` (`Lancio` retrocompatibile, `improntaPolicy` include `IngaggioID`+`Versione`); `routes/route_service_impl.go`; `web/ui/src/api/{endpoints,types}.ts`; `web/ui/src/components/layout/nav.ts`; `Makefile`/startup wiring dello store.
- **Prova fine round**: creare un ingaggio draft dalla console; un secondo utente lo approva (chi crea non può); un run legato parte **solo** dentro scope+finestra; fuori perimetro ⇒ `EsitoNega`; fuori soglia intrusività ⇒ `EsitoApprovazione`; ingaggio scaduto/modificato invalida l'approvazione. Test unit su `Decidi` (determinismo + nega vince), `engagementstore` (fail-closed), migrazione idempotente.

### Round 2 — ENFORCEMENT DI RETE collegato all'ingaggio
- **Modificati/estesi**: collegamento override `Binario.NetnsMode` nel flusso di `services/plugins` (forza `applica` per l'offensivo a prescindere dalla `ModalitaTeam`); `services/agent/targets.go` (fonte autorevole = ingaggio). Nessuna modifica a `services/policy/nodo/nodo.go`, `plugins/netguard/*`.
- **Prova**: con `PLUGIN_NETNS=1` su Linux, un plugin legato a un ingaggio non raggiunge host fuori scope né metadata; modalità forzata `applica`; a flag spento comportamento storico.

### Round 3 — AUDIT WEB (`browser-crawl`)
- **Nuovi**: `plugins/browsercrawl/{main,browser,cdp,crawl,login}.go`; `plugins/browsercrawl/rootfs/`; `pluginhost/netns_browser_linux_test.go`; `docs/plugins/browser-crawl.md`; righe `Makefile`/`Dockerfile`/`plugin-rootfs.sh`.
- **Prova**: crawl confinato allo stesso host, solo GET; login solo se `segreti.Legato` o sessione fornita dal cliente; davanti a un CAPTCHA/MFA dal vivo → alert «serve interazione umana» + ingaggio in pausa, nessun tentativo di solving; QUIC/UDP falliscono; segreti mai in finding/log.

### Round 4 — AUDIT AGENTICO (`mcp-audit`, `agent-audit`, `injectkit`)
- **Nuovi**: `plugins/injectkit/` (catalogo embeddato versionato); `plugins/mcpaudit/`; `plugins/agentaudit/`; docs; righe `Makefile`.
- **Prova**: enumerazione MCP/A2A dentro perimetro; probe injection/confused-deputy/exfil **non distruttivi e deterministici**; nomi fuori allowlist rifiutati senza rete; dati non fidati fra nonce; azione offensiva solo dietro `RequiresApproval`.

### Round 5 — ORCHESTRAZIONE ReWOO/ReAct + reporting
- **Nuovi**: `services/orchestrator/` (o `services/agent/planner.go`), nodo `planner@builtin`; `services/ingaggio/` (service+store dei task se non già coperto); `docs/DESIGN-ORCHESTRAZIONE.md`; frontend case `ResultView` `rewoo`.
- **Prova**: planner decompone l'ingaggio in task (una sola Generate); worker ReAct eseguono recon non distruttivo gated; azioni offensive come nodi gated da approvazione; finding → `aireport`; budget/semaforo rispettati; finestre valutate al lancio; ripresa dopo approvazione via `NodeRun.Iterazione`.

---

## 8. VINCOLI DEL REPO (sintesi operativa)

1. **`services/policy` e `services/policy/nodo` solo stdlib** (li importano i plugin): i primitivi dell'ingaggio stanno qui; DB/store/HTTP in package separati (`engagementstore`, come `policystore` sta fuori da `policy`).
2. **`plugincontract` solo stdlib** (`contract.go:8-11`): ABI condivisa host↔plugin; nuovi `Effect`/campi stanno dentro i tipi esistenti.
3. **Invariante `Decidi`**: `EsitoNega` vince sempre; determinismo (`piuSpecifica`). Il nuovo stadio ingaggio non lo rompe.
4. **Migrazioni versionate**: nuova migrazione appesa in fondo a `Migrazioni`, ID non riusato, `Su` idempotente/guardato, forward-only; **mai** toccare `0001_baseline`/`0002`. Niente AutoMigrate inline.
5. **Niente DNS, confronto solo testuale** per host/reti (`OpzioniPerimetro`/`Corrisponde`).
6. **Finestre**: non modellare l'ingaggio come `PolicyRule consenti` (rifiuta windows); fuso IANA obbligatorio; attenzione maiuscole/minuscole macOS↔Linux (`nomeFusoEsatto`).
7. **No auto-approvazione** (`approvals.puoDecidere`, `RequestedBy`): chi crea/lancia non decide.
8. **Imposizione a due livelli**: controllo preventivo bersagli (`ambiti.go`) + netguard runtime (`Decisione.Netguard` → `NetScope` via `stato.go`). Lo scope dell'ingaggio arriva a entrambi. Offensivo forzato ad `applica`.
9. **Segreti**: solo **nomi** nei motivi/log; legame segreto-host `PLUGIN_SECRET_HOSTS`/`OpzioniSegreti`; mai esfiltrati; variabile anche in `PLUGIN_ENV_ALLOW`.
10. **Plugin nuovi solo subprocess** (`GO_PLUGIN`), mai `.so` (è `SenzaAmbiti`); `stdout` solo protocollo, log su `os.Stderr`; `APIVersion==1`; non dichiarare `RawNetwork` per gli audit Go-HTTP.
11. **Feature flaggate**: netns dietro `PLUGIN_NETNS` (default off), proxy netguard dietro `PLUGIN_NETGUARD_PROXY` (default on); logica di rete pura compila/testa su macOS, parte privilegiata dietro `//go:build linux` (`netns_linux.go`) con stub `netns_other.go`.
12. **FILE DA NON TOCCARE** (riuso, non modifica): `nucleiscan`, `plugins/netguard/ambito.go`, `services/settings/client.go`. Non modificare neanche gli altri file che impongono il perimetro lato macchina (`services/policy/*` oltre al nuovo stadio, `services/approvals/*`, `pluginhost/registry.go`/`approval.go`): i nuovi plugin li **consumano**.
13. **Commenti/doc in italiano** nello stile esistente (simboli in italiano: `Executor`, `Perimetro`, `decidiChiamata`…); Linux/Docker in produzione, build su macOS.

---

## 9. LAYER DI CONOSCENZA — estendibile, grafo (KG) + vettoriale

Requisito trasversale: ogni risultato (finding, asset, relazione, osservazione di un agente, contenuto di pagina, output di tool) è **salvato in un sistema di conoscenza estendibile**, interrogabile come **grafo (KG)** e in forma **vettoriale/semantica**. Principio: *estendere* l'infrastruttura esistente dietro un'interfaccia, non reinventarla.

### 9.1 Cosa esiste già (da riusare, non duplicare)
- **KG relazionale**: `model.Relation` persistito da `services/relazioni/store.go` (`Store.Registra/RegistraInAmbito/Leggi/LeggiPer` con accesso per team, tetto `MaxPerNodo`), alimentato da `plugins/findingkit/relazioni.go` (`findingkit.Relazione`). Cancellazione per nodo/workflow già presente.
- **Grafo di esposizione**: `services/exposuregraph/` (nodo `exposure-graph@builtin`) costruisce nodi/archi/asset/percorsi da finding + relazioni memorizzate.
- **Entità**: `model.Finding`/`FindingEvent`/`AssetMeta`.

Manca: il lato **semantico/vettoriale** e un'astrazione che renda i backend intercambiabili.

### 9.2 `services/conoscenza/` (nuovo) — l'astrazione estendibile
Un package che definisce due dimensioni dietro interfacce, con adapter selezionati da config/flag:

- **Dimensione grafo** (`Grafo`): interfaccia soddisfatta dall'adattatore su `services/relazioni` + `exposuregraph` (default, già attivo). Operazioni: `Ingerisci(entità, relazioni)`, `Vicini(entità, tipo)`, `Percorsi(da,a)`. Estendibile: adattatore futuro verso un graph-DB (Neo4j/ecc.) dietro la stessa interfaccia, senza toccare i chiamanti.
- **Dimensione vettoriale** (`IndiceVettoriale`): `Indicizza(doc {id, testo, metadati, team, ingaggioID})`, `Cerca(testo, filtri, k) -> []Risultato`. Adapter:
  - **locale (default)**: tabella `model.VettoreDoc` (id, team, ingaggioID, kind, testo troncato, embedding []float32 serializzato, versione-modello), similarità coseno in Go — nessuna dipendenza esterna, compila/gira su macOS e in Docker;
  - **esterni (pluggable)**: pgvector / Qdrant / Weaviate dietro la stessa interfaccia, raggiunti **solo** via `netguard` (SSRF-safe), endpoint e credenziali solo da settings admin (mai dalla config del nodo), host-bound come i segreti.
- **Embeddings**: calcolati via un endpoint OpenAI-compatibile **privato** riusando il client SSRF-safe esistente (`settings.ClientHTTP`, endpoint privato come commit `3c00b40`); modello e endpoint scelti dall'admin. Testo sanitizzato, nessun segreto nel testo indicizzato.

### 9.3 Ingest unificato
Un `Ingeritore` scrive su entrambe le dimensioni dallo stesso punto in cui oggi si registrano le relazioni (wiring `services/relazioni` in `services/flow/service.go`) e dai nuovi plugin di audit (mcp-audit, agent-audit, browser-crawl) via le porte finding/relazioni standard. Ogni documento porta `team` + `ingaggioID`: la conoscenza è **partizionata per ingaggio e per team** (stesso modello d'accesso di `relazioni.LeggiPer`), così la ricerca non travalica il perimetro.

### 9.4 Consumatori
- **ReWOO planner** (Round orchestrazione): `Cerca`/`Vicini` come **memoria** per decomporre l'ingaggio alla luce di ciò che è già noto sul bersaglio.
- **ai-report**: RAG — recupera i documenti pertinenti dell'ingaggio per arricchire il report (numeri sempre deterministici, il semantico è contesto, non fonte di verità).
- **Console**: vista/ricerca della conoscenza dell'ingaggio (grafo + ricerca semantica), con lo stesso filtro per team.

### 9.5 Estendibilità e invarianti
- **Interfacce + registry di adapter**: aggiungere un backend = un nuovo adapter, zero modifiche ai chiamanti.
- **Flag**: grafo (relazioni/exposuregraph) resta **on** come oggi; vettoriale **off** finché non configurato un endpoint di embeddings — a flag spento comportamento identico a oggi.
- **Fail-open sul semantico**: se l'indice vettoriale non è disponibile, l'audit procede e la ricerca degrada (è un *plus*, non un gate) — **al contrario** dell'enforcement del perimetro, che è fail-closed.
- **Migrazione** `0004_conoscenza.go` (tabella vettori) appesa in fondo a `Migrazioni`, idempotente/forward-only; backup coerente.
- **Vincoli**: niente dati fuori perimetro verso backend esterni se non via netguard; solo nomi di segreti; `services/policy` resta stdlib (la conoscenza vive in `services/conoscenza`, fuori da policy).

### 9.6 Collocazione nella sequenza
Il layer di conoscenza diventa un **round dedicato dopo l'enforcement di rete e prima dell'orchestrazione**, così le capability di audit (web, agentico) vi scrivono e l'orchestrazione ReWOO/ai-report vi leggono. L'interfaccia `services/conoscenza` va comunque definita presto (sottile) perché i round di capability emettano verso di essa fin da subito.
