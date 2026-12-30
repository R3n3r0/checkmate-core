# Messa in produzione di checkmate

Checklist operativa per portare checkmate in produzione in modo sicuro. Nasce
dalla security review a sei dimensioni (auth, segreti, rete/SSRF, policy, API/console,
deployment). Il prodotto è uno scanner di vulnerabilità multi-team: il suo database
contiene esattamente ciò che un attaccante cerca, quindi la posta in gioco di una
configurazione debole è alta.

Legenda urgenza di ogni voce:
- **[BLOCCANTE]** da sistemare prima di esporre il servizio.
- **[CONSIGLIATO]** da fare prima della produzione, mitiga rischi reali.
- **[SUCCESSIVO]** irrobustimento da pianificare dopo il go-live.

Molte voci bloccanti sono **mitigabili subito via configurazione** (quelle qui sotto):
la correzione definitiva nel codice è tracciata in `docs/SECURITY-REVIEW.md` / nel
riepilogo dei finding, ma l'operatore può chiudere il rischio al deploy impostando le
variabili indicate.

---

## 1. Autenticazione e accesso

- **[BLOCCANTE] `ALLOWED_HOSTS` impostato con i nomi reali del servizio.**
  Protegge da DNS rebinding e da richieste con `Host` falsificato; con bind non-loopback
  senza `ALLOWED_HOSTS` l'avvio è già rifiutato (`middleware/guard.go:389`).
- **[BLOCCANTE] Token API forti e distinti.** `API_TOKEN`, `ADMIN_TOKEN`, `METRICS_TOKEN`
  generati con `openssl rand -hex 24`, tutti diversi fra loro, mai i valori d'esempio.
  L'entrypoint rifiuta token vuoti/d'esempio/<24 caratteri e `ADMIN_TOKEN == API_TOKEN`.
  Perché: i token sono long-lived e danno accesso completo; un token debole o condiviso
  è la via più diretta per bypassare tutto il resto.
- **[BLOCCANTE] Bind loopback o dietro reverse proxy, mai `0.0.0.0` esposto senza auth.**
  La pubblicazione della porta è su `127.0.0.1` di default (`CHECKMATE_BIND`); se la si
  apre verso l'esterno devono esserci TLS esterno + `API_TOKEN`/OIDC + `ALLOWED_HOSTS`.
  Perché: il "tutto aperto" è ammesso solo su loopback.
- **[CONSIGLIATO] SSO/OIDC configurato per gli operatori** (`OIDC_ISSUER`, client id/secret,
  `OIDC_TEAM_GROUP_PREFIX` per il multi-team) invece dei soli token statici.
  Perché: sessioni revocabili, scadenze idle/assolute, ri-controllo periodico con l'IdP;
  i token statici non hanno identità né revoca fine.
- **[CONSIGLIATO] ✅ TLS terminato davanti al server.**
  Perché: evita downgrade/SSL-strip al primo accesso. **Fatto:** il server ora emette
  `Strict-Transport-Security` (`max-age=31536000; includeSubDomains`) sulle richieste servite
  in TLS diretto (`middleware/limits.go`, `SecurityHeaders`). Quando il TLS è terminato da un
  reverse proxy (connessione all'app in chiaro) `c.Request.TLS` è nil e l'header non parte, per
  non vincolare quel deploy: lì l'HSTS va impostato sul terminatore.

## 2. Segreti e cifratura

- **[BLOCCANTE] ✅ `CHECKMATE_SECRET_KEY` o `CHECKMATE_SECRET_KEY_FILE` impostata esplicitamente,
  soprattutto con Postgres/MySQL.** 32 byte base64 (`openssl rand -base64 32`), su percorso
  assoluto e stabile (es. volume `/data/secret.key`).
  Perché: con `DB_TYPE=POSTGRES`/`MYSQL` e chiave non impostata, il percorso è relativo alla
  CWD (`config.DataDir` ritorna `"."`); un riavvio con CWD diversa non trovava il file e
  **ne rigenerava uno nuovo**, rendendo illeggibili tutti i segreti cifrati (chiave LLM, token
  OIDC di sessione, link di approvazione) in modo silenzioso. **Fatto:** fuori da Docker, con
  Postgres/MySQL, nessuna sorgente di chiave esplicita e `secret.key` assente, l'avvio ora **si
  ferma** (`services/startup/init_service_impl.go`, usando `config.DataDirSuCWD`) con un messaggio
  che chiede di impostare `CHECKMATE_SECRET_KEY`/`CHECKMATE_SECRET_KEY_FILE` o una dir dati stabile,
  invece di generare la chiave in silenzio. Nell'immagine Docker è già mitigato
  (`CHECKMATE_SECRET_KEY_FILE=/data/secret.key` + `WORKDIR /data`), quindi lì l'avvio prosegue
  come prima; un `secret.key` già presente nella CWD viene comunque riusato.
- **[BLOCCANTE] `secret.key` incluso nei backup e protetto a `0600`.**
  Perché: perdere la chiave = perdere tutti i segreti cifrati nel DB; il file non viene mai
  rigenerato finché esiste, quindi va conservato come il DB.
- **[CONSIGLIATO] Segreti via `<VAR>_FILE` / docker secrets, mai valori in `.env` committati.**
  La configurazione delle notifiche salva solo **nomi** di variabili d'ambiente, non i valori;
  mantenere questa linea per tutti i segreti operativi.

## 3. Rete, SSRF ed egress

- **[BLOCCANTE in reti condivise] `NETGUARD_BLOCK_PRIVATE=1`.**
  (Costante `EnvBloccaPrivati`, `plugins/netguard/netguard.go:50`.) Di default netguard blocca
  solo metadata cloud e link-local, ma **lascia passare loopback e reti private**.
  Perché: senza, i plugin — inclusi i RawNetwork come nmap/lan-discovery/nuclei — possono
  colpire direttamente la rete interna/management dell'host. Impostarlo a 1 confina l'egress
  alle sole destinazioni pubbliche previste. Valutare l'eccezione solo se lo scanner deve
  davvero raggiungere bersagli interni, e in tal caso restringere con gli ambiti di policy.
- **[CONSIGLIATO] Endpoint LLM solo su HTTPS.**
  Perché: la restrizione "http solo verso loopback/privati" promessa per gli endpoint `http://`
  è attualmente inerte (in `services/settings/client.go:34` si usa `Dialer.Control`, ignorato da
  Go quando è impostato `ControlContext`), quindi un endpoint `http://` verso un IP pubblico
  parte lo stesso e la chiave API LLM viaggia in chiaro. Finché il codice non compone il
  controllo dentro `ControlContext`, usare solo `https://` per l'endpoint dell'agente.
- **[CONSIGLIATO] ✅ Issuer OIDC fidato e su rete controllata.**
  Perché: un documento di discovery ostile potrebbe indirizzare discovery/JWKS/token verso host
  interni o metadata. **Fatto:** il client OIDC passa ora da netguard (`services/auth/oidc.go`,
  `NewProvider` usa `netguard.Transport()`), quindi gli endpoint di metadata cloud e il link-local
  sono bloccati come per gli altri egress server-side. Resta consigliato un IdP fidato e, se
  possibile, una egress allowlist di rete; con `NETGUARD_BLOCK_PRIVATE=1` si bloccano anche gli
  host interni/loopback (l'IdP deve allora essere pubblico o esplicitamente ammesso).
- **[CONSIGLIATO] Destinazioni delle notifiche (webhook/Slack/Teams/PagerDuty/email) verificate.**
  Perché: con `NETGUARD_BLOCK_PRIVATE` spento questi path server-side possono raggiungere la rete
  interna; sono gated da admin, ma se il modello di minaccia include l'admin conviene forzare il
  blocco dei privati o una allowlist.

## 4. Policy e confinamento

- **[BLOCCANTE] ✅ Non avviare run prima che le regole di policy siano caricate; prevedere il
  comportamento a DB assente.**
  Perché: di default all'avvio `Carica()` non è fatale: finché il primo caricamento non riesce,
  `Insieme()` restituisce **solo le variabili d'ambiente, senza alcuna regola `nega`/`approvazione`
  del DB** (`services/policystore/policystore.go`, metodo `Insieme`). Un cron/trigger non presidiato
  che parte in quella finestra gira in compatibilità totale, bypassando le policy.
  **Fatto (opt-in):** impostando `POLICY_FAIL_CLOSED=1` (o `true`/`yes`/`on`) un primo caricamento
  fallito diventa **fatale** e l'avvio si blocca, invece di proseguire nella finestra fail-open
  (`services/startup/init_service_impl.go` + `policystore.FailClosed`). Il default resta spento
  (comportamento storico), per non cambiare i deploy esistenti e perché su un DB non ancora pronto
  al primo istante bloccare l'avvio può essere indesiderato. In alternativa o in aggiunta,
  operativamente: ordinare l'avvio (DB pronto prima dell'app), evitare trigger automatici nei primi
  istanti, e verificare nei log il messaggio "policy: regole del DB caricate".
- **[CONSIGLIATO] Seedare almeno una modalità bersagli (`registra`, meglio `applica` su `*`).**
  Perché: all'installazione pulita nessun team ha modalità → il controllo preventivo dei bersagli
  non gira affatto e, combinato con `NETGUARD_BLOCK_PRIVATE` spento, il sistema scansiona senza
  ambiti. Partire in `registra` accende il confinamento in osservazione senza bloccare.
- **[CONSIGLIATO] Regole admin esplicite** (es. "nega nuclei verso prod", "approvazione per
  scansioni intrusive") caricate e verificate prima di consentire run non presidiati.

## 5. API e console

- **[CONSIGLIATO] ✅ Tetto alle esecuzioni concorrenti / rate limiting sugli endpoint costosi.**
  (`POST /api/plugins/execute`, `POST /api/workflows/:id/run`, `/run-assets`, `/api/runs/:id/resume`,
  `POST /api/settings/llm/test`.) Due controlli:
  - un **semaforo GLOBALE** (`MAX_ESECUZIONI_CONCORRENTI`, default 8, 0 = illimitato) sulle
    esecuzioni di plugin/nodi: avvolge l'esecutore dell'agente prima di passarlo al controller dei
    plugin e al servizio dei workflow (`pluginhost.LimiteConcorrenza`), così il tetto è condiviso fra
    tutti i run, l'agente e l'esecuzione singola; oltre il tetto le esecuzioni aspettano il turno
    rispettando il timeout del nodo. Non avvolge le chiamate dell'agente ai suoi strumenti (già
    limitate dai tetti interni dell'agente), per non bloccarsi con più agenti insieme.
  - un **rate limiter PER PRINCIPAL** (token bucket in memoria, `middleware.RateLimit` dopo Guard)
    sugli endpoint che avviano esecuzioni e sulla prova LLM: `RATE_LIMIT_AVVII_PER_MINUTO` (default
    120, 0 = disattivato) avvii al minuto per principal, con burst `RATE_LIMIT_AVVII_BURST`
    (default = al minuto). Oltre la soglia: `429` con `Retry-After`. Il principal è la chiave del
    token API, la persona SSO, il ruolo del token statico o l'indirizzo del client senza credenziali.
  Perché: senza, lo scanner può diventare un amplificatore di port-scan/DoS verso terzi, saturare
  CPU/subprocess dell'host e moltiplicare il costo del modello. I default sono alti abbastanza da non
  ostacolare l'uso normale né i test; resta utile anche un rate limiting sul reverse proxy. Coperto
  da `middleware.TestRateLimit*`/`TestAvviaEsecuzione` e `pluginhost.TestLimiteConcorrenza*`.
- **[CONSIGLIATO] ✅ Verifica autorizzazioni cross-team sui finding comuni.**
  Il perimetro dei finding ora allinea la scrittura ad asset/trigger/approvazioni: in
  `controller/perimetro.go` il triage e i commenti di un finding (PATCH `/api/findings/:id/triage`,
  POST `/api/findings/:id/comments`) richiedono `acc.Gestisce` oltre a `acc.Vede`, così un finding
  comune lo modifica solo un amministratore (403 per l'operator per-team), mentre la lettura resta a
  chi lo vede. La modifica in blocco (`POST /api/findings/triage`, `services/findings` →
  `TriageBulkPer`/`limitaWorkflowGestiti`) tocca solo i finding dei team gestiti, saltando i comuni e
  quelli di altri team con «finding non trovato». Coperto da `TestTeams` e da
  `services/findings.TestTriageBulkPerTeam`.

## 6. Deployment e container

- **[BLOCCANTE] ✅ TLS verso il DB verificato quando il DB non è loopback.**
  Postgres: `DB_SSLMODE=require` (meglio `verify-full`); MySQL: `DB_TLS=true`.
  Perché: i vecchi default applicativi erano `prefer`/`preferred`: usavano TLS solo se offerto,
  altrimenti **fallback in chiaro**, e **senza verificare il certificato**. Su un DB esterno un MITM
  poteva degradare a plaintext o presentare un certificato qualunque ed esfiltrare password del DB,
  finding e metadati dei segreti. **Fatto (sicuro per default):** con `DB_HOST` non di loopback e
  `DB_SSLMODE`/`DB_TLS` non impostati, `config/database.go` ora alza il default a
  `sslmode=require` (Postgres) / `tls=true` (MySQL) e lo logga; su `DB_HOST` loopback resta
  `prefer`/`preferred`. L'operatore che vuole il vecchio comportamento opportunistico lo mette
  esplicito (`DB_SSLMODE=prefer` / `DB_TLS=preferred`), e può spegnere TLS con `disable`/`false`.
  Resta consigliato `verify-full` quando il DB ha un certificato verificabile. Sulla rete di
  compose interna `disable`/`false` sono impostati esplicitamente (il DB non presenta certificato),
  quindi quei deploy non cambiano.
- **[BLOCCANTE] ✅ `DB_PASSWORD` forte quando `DB_TYPE` è POSTGRES/MYSQL.**
  Generata con `openssl rand -hex 24`. Perché: i plugin girano nella stessa rete di compose e
  raggiungono direttamente `postgres:5432`/`mysql:3306`; una password debole o vuota consente a un
  plugin compromesso di bypassare l'intero strato API/Guard (e un valore vuoto manda l'immagine
  Postgres in crash-loop). **Fatto:** con `DB_TYPE=POSTGRES`/`MYSQL` l'entrypoint ora rifiuta
  l'avvio (e `backup`/`restore`) se `DB_PASSWORD` è vuota o banale (`password`, `postgres`, ...);
  resta da scegliere una password forte via `.env` / `DB_PASSWORD_FILE` / secret docker.
- **[CONSIGLIATO] ✅ Tetti di risorse sul container.** `mem_limit`, `cpus`, `pids_limit` sul servizio
  `checkmate`. Perché: i limiti esistenti sono per-plugin e larghi
  (`PLUGIN_MEMORY_MB=2048`, `FLOW_MAX_PARALLEL=4`); 4 nodi pesanti in parallelo possono mandare in OOM
  l'host e i servizi co-locati (incluso il DB). **Fatto:** il compose include i tre tetti (commentati,
  con valori di partenza ragionevoli): vanno tarati sulla RAM/CPU dell'host e su `FLOW_MAX_PARALLEL`,
  poi decommentati (un tetto troppo basso ferma nuclei/trivy).
- **[CONSIGLIATO] Mantenere l'hardening del container già presente.** `cap_drop: ALL` + sole cap
  necessarie, `no-new-privileges`, niente `--privileged`, plugin come `nobody`, proxy fidati
  disabilitati (`SetTrustedProxies(nil)`). Perché: è la base del sandbox dei plugin; non allentarla.
  L'unica eccezione prevista è `CAP_NET_ADMIN`, da aggiungere **solo** se si attiva il network
  namespace per esecuzione (`PLUGIN_NETNS=on`, [DESIGN-SANDBOX-RETE.md](DESIGN-SANDBOX-RETE.md)):
  serve all'host per confinare la rete dei plugin, non la riceve alcun plugin, e non amplia i
  privilegi oltre `SYS_ADMIN` già presente (strettamente più potente). Senza la cap, con il flag
  acceso l'entrypoint ripiega da sé sul comportamento attuale e lo segnala. Default: flag spento,
  cap non aggiunta — il server tiene solo le cap di sandbox.
- **[SUCCESSIVO] ✅ Escludere i file `.env` annidati dal contesto di build.** Aggiungere `**/.env` /
  `**/.env.*` a `.dockerignore` (oggi `test/.env` con `DB_PASSWORD=password` entra nel layer di
  build, pur non raggiungendo l'immagine finale). **Fatto:** `.dockerignore` esclude ora `.env` e
  `.env.*` anche annidati, mantenendo la sola eccezione `.env.example`.

## 7. Backup e ripristino

- **[BLOCCANTE] Backup regolare di DB + `secret.key` + `plugins/` insieme.**
  Perché: `secret.key` senza il DB è inutile e il DB senza `secret.key` è illeggibile per le parti
  cifrate; vanno sempre ripristinati in coppia.
- **[CONSIGLIATO] Ripristino provato almeno una volta** su ambiente di staging, verificando che la
  chiave LLM si decifri e le sessioni OIDC funzionino. Perché: conferma che chiave e DB sono coerenti.
- **[SUCCESSIVO] Cadenza di aggiornamento dei template nuclei e del DB trivy** pianificata
  (vedi `docs/OPERATIONS.md`). Perché: uno scanner con feed vecchi perde copertura.

## 8. Osservabilità

- **[CONSIGLIATO] ✅ Rotazione dei log del container.** `logging: {driver: json-file, options:
  {max-size, max-file}}` sul servizio. Perché: col default i log crescono illimitati fino a riempire
  il disco → DoS. **Fatto:** il servizio `checkmate` nel compose ruota i log (`max-size: 10m`,
  `max-file: 5`).
- **[CONSIGLIATO] `/metrics` protetto da `METRICS_TOKEN` e scrapato in rete interna.**
  Perché: è fuori da `/api` ma gated da `MetricsAuth`; non esporlo pubblicamente.
- **[CONSIGLIATO] ✅ Evitare segreti nei log applicativi.** Perché: il logger HTTP di gin registra il
  path con la query string, e sulle route OIDC lì passano `code`/`state` del callback. **Fatto:**
  `main.go` usa ora `gin.New()` + `gin.Recovery()` e un logger (`loggerSenzaQueryOIDC`) identico a
  quello di default ma che sulle route `/auth/*` logga il path senza query; la query resta sulle
  altre route, dove è utile.
- **[SUCCESSIVO] Allerta sul messaggio di avviso di policy non caricata** e sul ri-tentativo del
  caricamento regole, così la finestra fail-open (§4) viene notata subito.

---

## Stato attuale (onesto)

### Già a posto (verificato in review)
- **AuthZ/perimetro:** `Guard` montato globalmente, `AdminOnly` copre plugin/settings/admin, IDOR
  cross-team fail-closed su workflow/run/trigger/finding/asset/approvazioni, liste filtrate a query.
- **Token e sessioni:** confronti in tempo costante, token statici fail-closed su bind non-loopback,
  token console 256-bit salvati come SHA-256 con scadenza/revoca, sessioni OIDC con scadenza
  idle+assoluta e ri-controllo con l'IdP, cookie `HttpOnly`/`Secure`/`__Host-`/`SameSite=Lax`.
- **OIDC:** state+nonce+PKCE S256, verifica firma/iss/aud/exp, anti open-redirect post-login.
- **Cifratura segreti:** AES-256-GCM con AAD per-impostazione, nessuna chiave di default, chiave LLM
  mai restituita dall'API, token IdP mai persistiti in chiaro, `secret.key` creato `O_EXCL` 0600 e
  mai sovrascritto.
- **SSRF/netguard:** controllo sull'IP risolto su ogni connect (metadata e link-local sempre bloccati),
  resistente a DNS rebinding, redirect limitati e non seguiti lato server, tutti i ~plugin HTTP usano
  netguard, igiene degli errori (URL/credenziali oscurati).
- **API/console:** SQL injection chiusa (placeholder gorm, sort whitelistato), nessuna command injection
  (exec con slice, mai `sh -c`), niente path traversal in upload/install-repo/serving, CSRF/anti-rebinding,
  niente CORS permissivo, XSS auth-page escape, body limit.
- **Policy (dopo il primo caricamento):** fail-closed, precedenza decisioni deterministica, niente
  auto-approvazione, link firmati solidi, agente senza aggiramento della sospensione e con ambiti enforced.
- **Deploy:** container non privilegiato con cap minime, porta su loopback di default, fail-closed su
  auth, supporto `<VAR>_FILE`/docker secrets, supply chain dei tool con sha256 fissati e firma trivy
  verificata, pool DB con tetto, `.dockerignore` per git/env/key.

### Manca / da decidere (tracciato nei finding)
- **ALTA:** (risolte) fail-open delle policy del DB nella finestra di avvio: ora c'è
  `POLICY_FAIL_CLOSED` (opt-in) per rendere fatale un primo caricamento fallito; default applicativo
  di TLS verso il DB ora sicuro per default (`sslmode=require`/`tls=true` su host non loopback, con
  override esplicito per il vecchio comportamento).
- **MEDIA-ALTA:** default di produzione che non confina nulla (modalità bersagli off + blocco privati off).
- **MEDIA:** (risolti) rate limiting / concorrenza sugli endpoint che lanciano scansioni o chiamano
  l'LLM: semaforo globale `MAX_ESECUZIONI_CONCORRENTI` e rate limiter per principal
  (`RATE_LIMIT_AVVII_PER_MINUTO`/`_BURST`, `429` + `Retry-After`) — vedi §5; restrizione http→privati
  dell'endpoint LLM ora applicata; triage/commenti dei finding comuni ora richiedono `acc.Gestisce` in
  scrittura, come asset/trigger/approvazioni (perimetro + `TriageBulkPer`); `secret.key` sulla CWD con
  MySQL/Postgres — l'avvio fuori da Docker ora si ferma invece di rigenerare la chiave in silenzio;
  validazione `DB_PASSWORD` per POSTGRES/MYSQL nell'entrypoint; tetti di risorse nel compose.
- **BASSA:** (tutte risolte) client OIDC ora dietro netguard; `code`/`state` OIDC non più nei log di
  gin (logger senza query su `/auth/*`); HSTS emesso dal server sulle richieste in TLS diretto;
  `ExecutePlugin` risponde con errore generico (dettaglio solo nel log). (Già risolti in precedenza:
  rotazione log nel compose; `test/.env` escluso dal contesto di build.)
- **Note minori:** `Oscura` non redige la forma `base64("utente:segreto")` di Basic auth; incoerenza
  `MaxUploadBody` (256 MiB) vs `maxPluginSize` (512 MiB); confinamento RawNetwork solo preventivo e solo
  in registra/applica (limite intrinseco).

Le voci ALTA/MEDIA-ALTA e le MEDIA relative a segreti/DB/rete sono tutte **mitigabili al deploy** con le
variabili indicate nelle sezioni 1-6; la correzione definitiva nel codice resta consigliata.
