# checkmate — go-va-continuous-scanner

Sistema di **vulnerability assessment continuo** a plugin, scritto in Go.

Ogni capacità (scansione porte, nmap, raggiungibilità, confronto con un
baseline, allarmi, notifiche, nodo LLM, trasformazioni dei dati) è un
**plugin**. I plugin si compongono in **workflow**: grafi diretti in stile n8n
che si disegnano da una console web, si eseguono a richiesta o si
pianificano con un'espressione cron.

Esempio tipico: `csv` (inventario atteso) → `nmap-scan` → `collect` →
`expect` (confronto con gli attesi) → `alert` → `notify` (Slack/email/webhook).

> 🔒 Di default l'API ascolta **solo su `127.0.0.1`** e accetta solo richieste
> same-origin con `Host` locale, per bloccare CSRF e DNS rebinding. Per
> esporla in rete servono `BIND_ADDR`, `ALLOWED_HOSTS` e un'autenticazione:
> `API_TOKEN` o l'[accesso con SSO](#accesso-con-sso) (OIDC). Il
> sandbox dei plugin ha ancora punti aperti: vedi
> [docs/SECURITY.md](docs/SECURITY.md).

## Indice

- [Avvio rapido](#avvio-rapido) — con Docker: [docs/DOCKER.md](docs/DOCKER.md)
- [Configurazione](#configurazione)
- [Accesso con SSO](#accesso-con-sso)
- [Policy](#policy) — disegno in [docs/DESIGN-POLICY.md](docs/DESIGN-POLICY.md)
- [Architettura](#architettura)
- [API REST](#api-rest)
- [API dei finding](#api-dei-finding)
- [Report](#report) e [report pianificati](#report-pianificati)
- [Plugin](#plugin) — guida completa in [docs/PLUGINS.md](docs/PLUGINS.md)
- [Sviluppo dei plugin](docs/plugin-dev/README.md) — scrivere, provare, impacchettare e installare un plugin (`go run ./cmd/plugin-new`)
- [Operatività](#operatività) — metriche Prometheus, specifica OpenAPI, backup e ripristino: guida in [docs/OPERATIONS.md](docs/OPERATIONS.md)
- [Sicurezza](docs/SECURITY.md)
- [Sviluppo e test](#sviluppo-e-test)

## Avvio rapido

Con Docker, tutti i plugin compresi (nmap, nuclei con i template, trivy) e il
sandbox attivo: guida in [docs/DOCKER.md](docs/DOCKER.md).

```sh
cp .env.example .env    # imposta API_TOKEN, ADMIN_TOKEN, ALLOWED_HOSTS
docker compose up -d    # http://localhost:8080/
```

Dal sorgente. Requisiti: Go 1.26+. Il runtime `.so` funziona solo su Linux/macOS con cgo.
Il sandbox completo (namespace, `/proc`, rlimit) richiede Linux.

```sh
make build          # host (bin/scanner), plugin d'esempio (plugins/bin), CLI di firma (bin/plugin-sign)
make run            # compila i plugin e avvia l'host su :8080
```

- Console web: <http://localhost:8080/>
- Swagger: <http://localhost:8080/docs/index.html>
- Specifica OpenAPI 3.1: <http://localhost:8080/api/openapi.yaml> ([docs/openapi.yaml](docs/openapi.yaml))

Al primo avvio:

- il DB viene migrato e popolato col catalogo dei servizi;
- i plugin in `plugins/bin` vengono caricati automaticamente (seed di sviluppo).

Per i plugin che hanno bisogno di strumenti di sistema (es. `nmap`) va
preparato il rootfs, così lo strumento non viene installato sull'host:

```sh
make rootfs NAME=nmap-scan CMDS=nmap
```

## Configurazione

Variabili d'ambiente, lette anche da un file `.env` nella directory di lavoro.

| Variabile | Default | Significato |
|---|---|---|
| `PORT` | `8080` | Porta HTTP |
| `BIND_ADDR` | `127.0.0.1` | Interfaccia di ascolto. Se non è loopback servono `ALLOWED_HOSTS` e un'autenticazione (`API_TOKEN` o l'SSO con `OIDC_ISSUER`), altrimenti il server non parte |
| `API_TOKEN` | — | Se impostato, `/api/*` richiede `Authorization: Bearer <token>`. La console lo chiede alla prima risposta 401 |
| `ADMIN_TOKEN` | — | Se impostato, upload, `install-repo` e disinstallazione dei plugin, le modifiche alle impostazioni del server (modello LLM dell'agente) e il backup (`/api/admin/*`) accettano solo questo token, che vale anche per il resto dell'API. Deve essere diverso da `API_TOKEN` |
| `METRICS_TOKEN` | — | Token per lo scrape di Prometheus: apre solo `GET /metrics`, non `/api`. Se impostato, `/metrics` lo chiede anche con l'API aperta su loopback. Deve essere diverso da `API_TOKEN` e `ADMIN_TOKEN` ([metriche](docs/OPERATIONS.md#metriche-prometheus)) |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Nomi accettati nell'header `Host`, separati da virgola (`*` disattiva il controllo) |
| `OIDC_ISSUER` | — | Se impostato attiva l'accesso con SSO ([Accesso con SSO](#accesso-con-sso)): URL dell'issuer OIDC, con discovery. Deve essere `https://` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | — | Client registrato sull'identity provider. Il secret può mancare per un client pubblico (il flusso usa comunque PKCE) |
| `OIDC_REDIRECT_URL` | — | URL di callback, `https://<host>/auth/callback`. `http://` solo su loopback (sviluppo). L'host deve essere in `ALLOWED_HOSTS` |
| `OIDC_SCOPES` | `openid profile email` | Scope richiesti, separati da spazi (`openid` obbligatorio) |
| `OIDC_ROLES_CLAIM` | `groups` | Claim con i gruppi dell'utente, nell'ID token o nella userinfo. Ammette percorsi annidati (`realm_access.roles`) e claim stringa (`email`, `hd`) |
| `OIDC_ADMIN_GROUPS`, `OIDC_OPERATOR_GROUPS`, `OIDC_VIEWER_GROUPS` | — | Gruppi (separati da virgola) che danno il ruolo `admin`, `operator` o `viewer`; vince il più alto. Almeno una lista è obbligatoria. Chi non è in nessun gruppo riceve 403 |
| `OIDC_TEAM_GROUP_PREFIX` | — | Accende i team: i gruppi con questo prefisso (`checkmate-team-web` → team `web`) danno i team della persona, e chi non è admin vede solo i workflow e gli asset dei suoi team e quelli comuni. Vedi [Team](#team) |
| `OIDC_ALLOWED_EMAIL_DOMAINS` | — | Se impostato, entrano solo utenti con un'email verificata di questi domini (separati da virgola) |
| `OIDC_INSECURE_ISSUER` | — | `1` ammette un issuer `http://`. **Solo in sviluppo** |
| `SESSION_IDLE` | `8h` | Scadenza della sessione SSO per inattività (durata Go) |
| `SESSION_MAX` | `24h` | Durata massima della sessione SSO dal login, anche se usata |
| `OIDC_REVALIDATE` | `15m` | Ogni quanto una sessione aperta si ricontrolla con l'IdP usando il refresh token: ruolo e team seguono i gruppi di oggi, chi è disabilitato o esce dai gruppi perde la sessione. `off` lo spegne. Serve che l'IdP dia un refresh token (Entra: scope `offline_access`) |
| `OIDC_POST_LOGOUT_REDIRECT_URL` | origine di `OIDC_REDIRECT_URL` + `/` | Dove l'IdP rimanda il browser dopo il logout presso di lui; va registrata nel client dell'IdP |
| `DB_TYPE` | *(vuoto → SQLite)* | `MYSQL`, `POSTGRES` o SQLite |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD` | — | Connessione MySQL/Postgres |
| `DB_NAME` | `checkmate.db` | Nome del DB; con SQLite è il file (`.db` aggiunto se manca) |
| `PLUGIN_DIR` | `plugins/bin` | Plugin caricati all'avvio (seed di sviluppo) |
| `PLUGIN_INSTALL_DIR` | `plugins/installed` | Dove l'API installa i plugin caricati |
| `PLUGIN_KEYS_DIR` | `plugins/keys` | Chiavi pubbliche ed25519 fidate (`*.pub`) |
| `PLUGIN_DEPS_DIR` | `plugins/deps` | Rootfs delle dipendenze di sistema dei plugin |
| `PLUGIN_CLONE_DIR` | `os.TempDir()` | Directory di lavoro per `install-repo` |
| `FILE_STORAGE_TYPE` | `local` | `local` oppure MinIO/S3 |
| `LOCAL_PATH_STORAGE` | `/app/data/` | Root dello storage locale |
| `MINIO_ENDPOINT`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`, `MINIO_BUCKET`, `USE_SSL` | — | Storage MinIO |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL` | — | Provider del plugin `llm-router`. La chiave OpenAI parte solo verso `OPENAI_BASE_URL` o api.openai.com. Il nodo `agent` usa solo `OPENAI_API_KEY` e `OPENAI_BASE_URL`, lette dall'ambiente dell'host (senza `PLUGIN_ENV_ALLOW`), e solo se endpoint e chiave non sono impostati dalla console ([Impostazioni → Modello LLM](docs/plugins/agent.md#modello-llm)) |
| `CHECKMATE_SECRET_KEY` | — | Chiave AES-256 (32 byte in base64, `openssl rand -base64 32`) con cui si cifrano i segreti salvati dalla console (la chiave API dell'agente). Se manca, al primo segreto il server genera `secret.key` (permessi 0600, mai sovrascritto) nella directory dei dati: quella del database SQLite, o la directory di lavoro con MySQL e Postgres. Va conservata: senza, i segreti salvati non si decifrano |
| `RUN_OUTPUT_RETENTION_DAYS` | `30` | Dopo quanti giorni si toglie l'output dei nodi ai run (restano esiti, errori, durate e riepilogo; i finding non si toccano). `0` lo tiene per sempre |
| `RUN_OUTPUT_KEEP_LAST` | `20` | Gli ultimi run di ogni workflow tengono l'output anche se più vecchi |
| `TRIGGER_ASSET_CONCURRENCY` | `4` | Quanti run sugli asset girano insieme, per uno scatto di un trigger o un'esecuzione a mano (1-64) |
| `CHECKMATE_SECRET_KEY_FILE` | `<dati>/secret.key` | Percorso alternativo di `secret.key` |
| `CHECKMATE_PUBLIC_URL` | — | Indirizzo con cui le persone raggiungono la console (`https://checkmate.example.com`), per i link delle notifiche di [approval-gate](docs/plugins/approval-gate.md). Solo `https://`, o `http://` su loopback. Senza, i link alla console sono relativi e i link firmati non sono disponibili. La firma dei link usa una chiave derivata da `CHECKMATE_SECRET_KEY` |
| `PLUGIN_SECRET_TEAMS` | — | Lega i segreti ai team: voci `NOME@team` (o `NOME@*`) separate da virgola. Un segreto elencato lo usano solo i workflow dei team indicati e quelli comuni; uno non elencato lo usano tutti. Vedi [Team](#team) |
| `PLUGIN_ENV_ALLOW` | — | Variabili d'ambiente passate ai plugin, separate da virgola (`NOTIFY_*` per un prefisso). Oltre a queste, i plugin ricevono solo PATH, HOME, LANG, LC_ALL, TZ e TMPDIR |
| `PLUGIN_UID`, `PLUGIN_GID` | `65534` (nobody) | Utente con cui girano i plugin nel rootfs. `0` li lascia root, **tutti**: solo per strumenti che lo richiedono (es. `nmap -O`). Dove basta una capability di rete (`CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`) è meglio concederla al singolo plugin che la dichiara (`PUT /api/plugins/:id/capabilities`, [05-sandbox](docs/plugin-dev/05-sandbox.md#capability-per-plugin)) |
| `PLUGIN_SECCOMP` | attivo | `0` spegne il filtro seccomp dei plugin nel rootfs (mount, namespace, ptrace, moduli del kernel, bpf, io_uring negati). Solo Linux amd64/arm64; altrove va spento |
| `PLUGIN_CGROUP_PARENT` | — | Directory cgroup v2 delegata e senza processi (es. `/sys/fs/cgroup/checkmate/plugins`): ogni plugin vi riceve un cgroup con `pids.max`. Se impostata e il cgroup non si crea, il plugin non parte |
| `PLUGIN_MAX_PIDS` | `256` | `pids.max` del cgroup di ogni plugin (processi più thread). Ha effetto solo con `PLUGIN_CGROUP_PARENT` |
| `PLUGIN_MEMORY_MB`, `PLUGIN_CPU_SECONDS`, `PLUGIN_FILE_SIZE_MB` | `512`, `60`, `1024` | Memoria (`RLIMIT_DATA`), secondi di CPU per processo e dimensione massima dei file di ogni plugin, anche per i comandi che avvia; `0` = nessun limite. nuclei e trivy ne chiedono di più: l'immagine Docker usa `2048`, `600`, `4096` |
| `PLUGIN_ALLOW_UNSANDBOXED` | — | `1` ammette plugin untrusted senza rootfs. **Solo in sviluppo** |
| `PLUGIN_ALLOW_LOCAL_REPOS` | — | `1` ammette percorsi locali e `file://` in `install-repo`, altrimenti solo `https://`. Solo in sviluppo |
| `FLOW_NODE_TIMEOUT` | `10m` | Timeout di un nodo quando chi lancia il workflow non ne fissa uno (durata Go, `0` lo disattiva) |
| `FLOW_MAX_PARALLEL` | `4` | Nodi di un run che eseguono un plugin nello stesso momento, giri dei cicli compresi (da 1 a 64; `1` = un nodo alla volta, nell'ordine topologico) |
| `NETGUARD_BLOCK_PRIVATE` | — | Nei plugin di rete (`http`, `notify`, `reach`, `llm-router`) blocca anche loopback e reti private; nei plugin va autorizzata in `PLUGIN_ENV_ALLOW`. Vale anche per il clone di `install-repo`. Link-local e metadata cloud sono bloccati sempre. netguard ignora `HTTP_PROXY`/`HTTPS_PROXY` |
| `PLUGIN_NETGUARD_PROXY` | acceso | `0` spegne il proxy netguard che l'host avvia per ogni esecuzione dei plugin che lanciano strumenti esterni (`container-scan`, `iac-scan`, `nuclei-scan`): gli strumenti tornano a fare rete da soli, con il solo controllo preventivo del plugin. Serve dove un proxy aziendale è obbligatorio ([05-sandbox.md](docs/plugin-dev/05-sandbox.md)) |
| `DB_SSLMODE` | `prefer` | sslmode di Postgres (`require`, `verify-full`, `disable`…) |
| `DB_TLS` | `preferred` | tls di MySQL (`true`, `skip-verify`, `false`…) |
| `DB_MAX_OPEN_CONNS` | `25` | connessioni aperte al massimo verso MySQL e Postgres |
| `DB_MAX_IDLE_CONNS` | `10` | connessioni inattive tenute nel pool |
| `DB_CONN_MAX_LIFETIME_MIN` | `30` | minuti dopo cui una connessione si riapre |
| `AUDIT_MAX_EVENTS` | `100000` | Eventi tenuti nell'audit log: oltre, i più vecchi vengono eliminati |
| `GIN_MODE` | `release` | `debug` per i log di sviluppo di gin |

I segreti dei plugin (token Slack, password SMTP, chiavi LLM) non vanno nella
config del nodo, che contiene solo il **nome** della variabile d'ambiente da
cui leggerli. Quella variabile va autorizzata in `PLUGIN_ENV_ALLOW`, perché i
plugin non ereditano l'ambiente dell'host. Esempio:
`PLUGIN_ENV_ALLOW=NOTIFY_*,ANTHROPIC_API_KEY`.

## Accesso con SSO

Con `OIDC_ISSUER` le persone entrano nella console con l'account
dell'organizzazione, tramite un qualunque identity provider OpenID Connect
(Keycloak, Entra ID, Google, Authentik…). I token `API_TOKEN` e `ADMIN_TOKEN`
restano validi per l'automazione e per la console («Usa un token API» nella
schermata di accesso).

Il flusso è authorization code con PKCE (S256), `state` legato al browser da
un cookie e `nonce` verificato nell'ID token. Al login il ruolo si decide dai
gruppi nel claim `OIDC_ROLES_CLAIM` (se manca nell'ID token si cerca nella
userinfo):

| Ruolo | Gruppi | Può |
|---|---|---|
| `admin` | `OIDC_ADMIN_GROUPS` | tutto, anche installare e disinstallare plugin e cambiare le impostazioni del server (modello LLM dell'agente) |
| `operator` | `OIDC_OPERATOR_GROUPS` | tutto tranne plugin e impostazioni del server |
| `viewer` | `OIDC_VIEWER_GROUPS` | solo `GET` |

Chi non è in nessuno dei gruppi riceve 403 con il motivo e non ottiene una
sessione. Ruolo e team si ricontrollano con l'IdP ogni `OIDC_REVALIDATE`
(15 minuti) con il refresh token del login, cifrato nel database con la
chiave dei segreti: un cambio di gruppi vale dal ricontrollo successivo, e
chi è disabilitato presso l'IdP o esce da tutti i gruppi di checkmate perde
la sessione. Se l'IdP non risponde la sessione resta com'è fino al giro
dopo. Senza refresh token (IdP che non lo dà, `OIDC_REVALIDATE=off`) ruolo e
team restano quelli del login, al più `SESSION_MAX`. Un amministratore vede
le sessioni aperte e le chiude da Impostazioni → Token API e sessioni
(`GET`/`DELETE /api/admin/sessions`).

Sessioni:

- stanno nella tabella `sessions`, con solo lo sha256 dell'id casuale, e
  scadono dopo `SESSION_IDLE` di inattività o `SESSION_MAX` dal login;
- il cookie è `__Host-checkmate_session` (`HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`). Gli utenti entrati almeno una volta sono nella
  tabella `users` (issuer, subject, email, nome, ruolo, ultimo login);
- **sviluppo**: con `OIDC_REDIRECT_URL` in `http://` su `localhost` o
  `127.0.0.1` (ammesso solo con `BIND_ADDR` su loopback) il browser non
  salverebbe un cookie `Secure`. Il cookie diventa allora
  `checkmate_session`, senza `Secure` né prefisso `__Host-`. Un issuer in
  `http://` (es. Keycloak in un container) richiede anche
  `OIDC_INSECURE_ISSUER=1`.

Il cookie, a differenza del Bearer, il browser lo allega da solo. Per questo
una richiesta che modifica lo stato con la sessione deve essere dichiarata
same-origin dal browser (`Sec-Fetch-Site: same-origin` o un `Origin` uguale
all'host): senza nessuno dei due viene rifiutata, oltre ai controlli che già
valgono per tutti (Origin estranei, `Sec-Fetch-Site` cross-site o same-site,
body non JSON).

Endpoint:

| Metodo e percorso | Descrizione |
|---|---|
| `GET /auth/config` | `{"oidc": true\|false}`, pubblico: la console decide se mostrare la schermata di accesso |
| `GET /auth/login?next=/percorso` | Redirect all'identity provider; `next` è il percorso locale dove tornare |
| `GET /auth/callback` | Ritorno dall'identity provider: apre la sessione e rimanda a `next` |
| `POST /auth/logout` | Chiude la sessione. Solo same-origin. Se l'IdP offre il logout (`end_session_endpoint`) risponde 200 con `logout_url`, dove la console manda il browser per chiudere anche la sessione dell'IdP; altrimenti 204 |
| `GET /api/me` | `{"user","email","role","auth"}`: `auth` è `oidc`, `token`, `apikey` o `none`, `role` il ruolo effettivo; con i team anche `per_team` e `teams`. 401 se serve autenticarsi |

### Team

Con `OIDC_TEAM_GROUP_PREFIX` i ruoli valgono dentro un perimetro. Ogni
workflow e ogni asset ha un `team` (vuoto = comune); i gruppi della persona
con il prefisso danno i suoi team (minuscole, cifre, `-` e `_`, al più 50).
Chi entra con SSO e non è admin lavora per team:

| Risorsa | Del suo team | Comune | Di un altro team |
|---|---|---|---|
| workflow | vede, lancia, modifica, cancella, pianifica | vede e lancia (non se ha findings-report, sla-breaches, evidence-pack, exposure-graph o asset-meta-sync, che leggono i dati di tutti) | non esiste (404) |
| run, trigger, stato dei nodi, versioni | come il workflow | si leggono; trigger e stato li gestisce l'admin | non esistono |
| finding, eventi, triage, report, dashboard | sì | sì | non compaiono |
| approvazioni | sì | sì | non compaiono |
| asset | vede e gestisce | vede | non compaiono |

- Un workflow o un asset nuovo va nell'unico team di chi lo crea; con più
  team va scelto (`"team"` nel body, `?team=` sull'import di un playbook).
  Chi lavora per team non crea risorse comuni né di altri team, e non sposta
  le sue in un altro team.
- Senza nessun team con il prefisso si vede solo ciò che è comune.
- I nodi interni di un workflow di un team restano nel suo perimetro:
  findings-report, sla-breaches, evidence-pack ed exposure-graph leggono i
  finding (e le relazioni) del team e dei comuni; asset-meta-sync scrive solo
  gli asset del team e crea quelli nuovi nel team; i trigger sugli asset
  scelgono fra gli asset del team e quelli comuni; gli host scoperti da un
  run entrano nel team del workflow; i plugin che chiedono i metadati degli
  asset ricevono solo quelli che il team vede.
- Fuori dai team: `POST /api/plugins/execute` (un plugin fuori da un
  workflow non ha un team), l'audit log, `/api/metrics` e l'inventario di
  prima degli asset (`/api/hosts`, `/api/services`, `/api/port-enables`)
  rispondono 403 a chi lavora per team.
- Admin, `API_TOKEN`, `ADMIN_TOKEN` e la console senza autenticazione
  vedono tutto, come senza team. I team si ricontrollano con l'IdP come il
  ruolo (`OIDC_REVALIDATE`).
- I segreti dei plugin sono variabili d'ambiente del server: senza altro,
  un workflow di un team può nominare quelle di un altro (la CMDB, il
  ticketing). `PLUGIN_SECRET_TEAMS` le lega ai team (`NETBOX_WEB@web`):
  prima di ogni nodo l'host guarda i campi `*_env` della config e fa
  fallire il nodo se il segreto non è del team del workflow.
- Le automazioni di un team usano un token API della console creato per
  quel team (sotto).

### Token API della console

Oltre ad `API_TOKEN` e `ADMIN_TOKEN`, un amministratore crea dalla console
(Impostazioni → Token API e sessioni, o `POST /api/admin/api-keys`) un token
per ogni automazione: nome, ruolo `operator` o `viewer`, scadenza (1-366
giorni, default 90) e, se serve, i team entro cui lavora, con lo stesso
perimetro di una persona di quei team. Il token (`cmk_…`) si vede una volta
sola, il server ne tiene lo sha256; si revoca da solo
(`DELETE /api/admin/api-keys/:id`). Nell'audit log compare come
`api-key <nome>`. Le operazioni da amministratore restano ad `ADMIN_TOKEN` e
alle persone admin.

Il proprietario di un asset (`owner`) resta un testo libero per instradare
le notifiche; a decidere chi lo vede è `team`.

Un `GET /api/me` con `API_TOKEN` dà `operator`, ma senza `ADMIN_TOKEN`
`API_TOKEN` può anche installare plugin e cambiare le impostazioni, e il
ruolo effettivo è `admin`.

Con l'SSO un bind pubblico non richiede più `API_TOKEN`; `ALLOWED_HOSTS` sì.
Esempio:

```sh
BIND_ADDR=0.0.0.0
ALLOWED_HOSTS=scanner.example.com
OIDC_ISSUER=https://sso.example.com/realms/acme
OIDC_CLIENT_ID=checkmate
OIDC_CLIENT_SECRET=...
OIDC_REDIRECT_URL=https://scanner.example.com/auth/callback
OIDC_ADMIN_GROUPS=checkmate-admin
OIDC_OPERATOR_GROUPS=secops
OIDC_VIEWER_GROUPS=it-staff
```

### Keycloak

- Client: *Client authentication* attiva, *Standard flow* attivo, *Valid
  redirect URIs* `https://scanner.example.com/auth/callback`; il secret è in
  *Credentials*.
- Issuer: `https://sso.example.com/realms/<realm>`.
- Gruppi: nel client scope dedicato del client, mapper *Group Membership*
  con *Token Claim Name* `groups`, *Add to ID token* attivo e *Full group
  path* spento (altrimenti il valore è `/checkmate-admin`). Va bene il default
  `OIDC_ROLES_CLAIM=groups`.
- In alternativa ai gruppi, i realm role: `OIDC_ROLES_CLAIM=realm_access.roles`,
  con *Add to ID token* (o *Add to userinfo*) attivo sul mapper *realm roles*.

### Entra ID (Azure AD)

- *App registration* → *Authentication* → piattaforma *Web*, redirect URI
  `https://scanner.example.com/auth/callback`; in *Certificates & secrets* un
  client secret.
- Issuer: `https://login.microsoftonline.com/<tenant-id>/v2.0`;
  `OIDC_CLIENT_ID` è l'*Application (client) ID*.
- Gruppi: *Token configuration* → *Add groups claim* → *Security groups*, ID
  token con *Group ID*. Il claim `groups` contiene gli **Object ID** dei
  gruppi: `OIDC_ADMIN_GROUPS=3f2a…-…` (GUID, non il nome).
- Oltre 200 gruppi per utente Entra omette il claim (*group overage*): in quel
  caso conviene usare gli *App roles* (`checkmate-admin`, …) assegnati in
  *Enterprise applications*, con `OIDC_ROLES_CLAIM=roles`.

### Google e Authentik

- Google (`OIDC_ISSUER=https://accounts.google.com`) non mette gruppi nel
  token. Si assegna il ruolo per email (`OIDC_ROLES_CLAIM=email`,
  `OIDC_ADMIN_GROUPS=alice@example.com`) o per dominio Workspace
  (`OIDC_ROLES_CLAIM=hd`, `OIDC_VIEWER_GROUPS=example.com`), meglio insieme a
  `OIDC_ALLOWED_EMAIL_DOMAINS=example.com`.
- Authentik: issuer `https://authentik.example.com/application/o/<slug>/`
  (con la `/` finale, deve coincidere con quello della discovery); lo scope
  `profile` porta già il claim `groups`.

## Policy

Prima di ogni nodo, e di ogni strumento che l'agente chiama, l'host chiede
alla policy se può partire. Le regole sono di due tipi:

- quelle ricavate dalle variabili d'ambiente (oggi `PLUGIN_SECRET_TEAMS`),
  in sola lettura, con ID `env:…`;
- quelle che un amministratore scrive con `POST /api/admin/policy/rules`
  (lista con `GET`, modifica e cancellazione con `PUT`/`DELETE
  /api/admin/policy/rules/:id`), con ID `db:<id>`, nell'audit log.

Una regola del DB nega un nodo quando valgono tutte le sue condizioni:
`team` (`*` o un team) e `except_teams`, e almeno una fra `effects` (gli
effetti del plugin; chi non li dichiara vale `net:public`, `net:private` e
`intrusive`), `secrets` (le variabili dei campi `*_env`) e `origins`
(`manuale`, `cron`, `asset-trigger`, `api`, `agente`). I workflow comuni li
tocca solo una regola con `team: "*"` e `include_shared`. L'esito di queste
regole è `nega` o `approvazione` (sotto); quelle con `consenti` sono gli
ambiti autorizzati (più giù).
Esempio: niente scansioni invasive proposte dall'agente.

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"niente invasivi dall AI","team":"*","effects":["intrusive"],"origins":["agente"]}' \
  http://localhost:8080/api/admin/policy/rules
```

Una regola `nega` o `approvazione` può valere solo in certe ore: `windows` è un elenco (al
massimo 20) di finestre `<giorni> HH:MM-HH:MM <fuso IANA>`, con i giorni
`lun`…`dom` (o `mon`…`sun`), intervalli `lun-ven`, elenchi `sab,dom` o `*`.
La fine è esclusa, `24:00` vale come fine, `22:00-06:00` attraversa la
mezzanotte (conta il giorno di inizio). Il fuso è obbligatorio, così la
regola non dipende da quello della macchina. Con `outside_windows: true` la
regola vale invece fuori da tutte le finestre. Esempio: niente scansioni
invasive in orario di lavoro, o soltanto nella manutenzione del sabato.

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"niente invasivi in orario","team":"*","effects":["intrusive"],"windows":["lun-ven 08:00-19:00 Europe/Rome"]}' \
  http://localhost:8080/api/admin/policy/rules
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"invasivi solo in manutenzione","team":"web","effects":["intrusive"],"windows":["sab 22:00-06:00 Europe/Rome"],"outside_windows":true}' \
  http://localhost:8080/api/admin/policy/rules
```

La finestra si guarda all'ora in cui il nodo parte davvero, non a quella
del lancio: un run che aspetta un'approvazione e prosegue in orario ha i
nodi dopo il gate negati. Un trigger cron che cade in una finestra fa
fallire i nodi negati, con il motivo `(finestra …)`; non c'è un rinvio
automatico, e un nodo già partito non si ferma quando una finestra si apre.

### Approvazione da policy

Con `outcome: "approvazione"` (stesse condizioni di una `nega`, finestre
comprese) il nodo che soddisfa la regola non parte: il run va in attesa
(`WAITING`) con una richiesta nella pagina Approvazioni e in
`/api/approvals` (`kind: "policy"`, con regola, giro del ciclo e chi ha
lanciato). La decide dalla console un operator o un admin **che non sia chi
ha lanciato il run**: una persona non approva la propria richiesta, un
token API nemmeno, e un lancio con `API_TOKEN`/`ADMIN_TOKEN` lo decide una
persona SSO o un token API con nome (mai un token statico); un lancio da
trigger lo decide chiunque abbia il ruolo. Approvata, il run prosegue e il
nodo parte; rifiutata, o scaduta dopo 72 ore, il nodo fallisce con il
motivo. Queste richieste non hanno link firmati né notifica.

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"rete interna da API","team":"*","effects":["net:private"],"origins":["api","cron"],"outcome":"approvazione"}' \
  http://localhost:8080/api/admin/policy/rules
```

L'approvazione vale per quel run, quel nodo, quel giro del ciclo e quella
richiesta di policy (config e bersagli): se alla prosecuzione cambiano, si
chiede di nuovo, e una ripresa chiede di nuovo. Alla prosecuzione la policy
si rifà: una regola tolta fa partire il nodo senza chiedere, una diventata
`nega` lo nega. Una `nega` vince sempre su un'approvazione, e così il
controllo dei bersagli in `applica`. Dentro un ciclo ogni giro chiede la sua,
il ciclo aspetta di averle tutte e alla prosecuzione riparte dal primo giro.
L'agente non può aspettare: una chiamata a uno strumento che chiederebbe
un'approvazione è negata (lancia il plugin in un workflow).

La decisione di ogni nodo (esito, regola, motivo) è nel run.
`GET /api/workflows/:id/policy?origine=manuale` dice in anticipo cosa
deciderebbe la policy su ogni nodo, dalla sola config. Le regole stanno in
memoria: valgono subito sull'istanza che le scrive, entro 30 secondi sulle
altre.

### Ambiti autorizzati

Un **ambito autorizzato** è una regola con `outcome: "consenti"` e
`targets`: i bersagli che i nodi di un team (o di tutta l'azienda, con
`team: "*"`) possono raggiungere. Da 1 a 256 voci fra nomi esatti,
`*.dominio` (i sottodomini, non il dominio stesso), indirizzi IP e reti
fino a /16 (IPv4) e /112 (IPv6); niente `*`. Un ambito ha solo `team` e
`targets`.

Gli ambiti contano solo se il team ha acceso il controllo con una
**modalità**: `off` (come prima), `registra` (un nodo fuori ambito parte, e
la decisione nel run ha `solo_registra: true` con il motivo per cui sarebbe
negato) o `applica` (non parte, con la regola `bersagli:<team>`). La
modalità del team `*` vale per i team senza una propria; senza modalità il
controllo è spento ovunque.

```sh
# GET /api/admin/policy/modes, PUT e DELETE /api/admin/policy/modes/:team
curl -X PUT -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"mode":"registra"}' http://localhost:8080/api/admin/policy/modes/web
```

Il controllo vale per i nodi dei plugin `net:private` (si collegano a host
scelti dalla config o dagli ingressi) dei workflow di un team; i workflow
comuni, che scrive un amministratore, restano fuori. Ogni bersaglio della
config e degli ingressi deve stare in un ambito del team o di `*`: il
confronto è sul testo, senza DNS, e oltre 1000 bersagli per nodo si nega
(meglio dividere l'ingresso). Il controllo sui bersagli dichiarati è
**preventivo**: non vede le connessioni che il plugin decide da sé
(redirect, link seguiti, host scoperti durante la scansione). Per quelle,
un nodo consentito riceve gli ambiti del team, e **netguard** li applica a
ogni connessione del plugin, redirect e proxy degli strumenti esterni
compresi: in `applica` una connessione verso un host fuori si rifiuta
(`connessione a X rifiutata: fuori dagli ambiti autorizzati`, nel log e
nell'errore del nodo), in `registra` parte e finisce nel log. Il nome si
confronta prima di risolverlo; un nome autorizzato che va su un indirizzo
vietato resta vietato, e uno che va su un indirizzo privato (loopback,
RFC 1918, CGNAT, ULA) passa solo se l'IP o la rete è anche negli ambiti. La decisione nel run dice `netguard: applica` o
`registra`.

Nessun host è sempre ammesso, tranne i resolver di sistema sulla porta 53:
le API fisse dei plugin (NVD, GitHub, i feed, un LLM), un resolver scelto
nella config e i nameserver che interrogano i plugin DNS vanno negli
ambiti. Un plugin che fa rete fuori da netguard (`raw_network` nel
manifest: socket raw, nmap) in `applica` parte solo se tutti i suoi
bersagli dichiarati sono negli ambiti; un plugin `.so` non riceve gli
ambiti e in `applica` non parte (regola `bersagli:fuori-da-netguard`). Un
nodo senza bersagli dichiarati si consente, e il motivo lo dice: le sue
connessioni le giudica netguard.

Messa in esercizio per un team, per esempio `web`:

1. scrivere gli ambiti del team:
   ```sh
   curl -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
     -d '{"name":"domini web","team":"web","outcome":"consenti","targets":["*.web.example.com","203.0.113.0/24"]}' \
     http://localhost:8080/api/admin/policy/rules
   ```
2. mettere il team in `registra` (sopra) e lasciar girare i suoi workflow
   per qualche giorno;
3. guardare i run: i nodi con `solo_registra` nella decisione dicono quali
   bersagli sarebbero stati negati, e le righe `netguard: solo registra:
   connessione a X fuori dagli ambiti autorizzati` nel log a quali host i
   plugin si collegano davvero (le API fisse comprese); allargare gli
   ambiti o correggere i workflow, e controllare i workflow con
   `GET /api/workflows/:id/policy` (la previsione vede solo i bersagli
   della config: gli ingressi si controllano al lancio);
4. quando non ne compaiono più, passare il team in `applica`.

Per tutta l'azienda: ambiti con `team: "*"` e la modalità di `*`, tenendo in
`off` con una riga propria i team non ancora pronti.

## Architettura

```
main.go                  avvio, shutdown graceful
config/                  connessione DB (SQLite/MySQL/Postgres via GORM)
routes/                  route Gin + console web embedded + Swagger
middleware/              controlli d'accesso: token, sessioni e ruoli, Host, Origin, Content-Type
controller/  dto/        handler HTTP e payload
model/  repository/      entità GORM e accesso ai dati
services/
  startup/               migrate, seed, wiring di route e plugin
  flow/                  engine DAG, servizio workflow, scheduler cron
  findings/              finding persistiti, storia, export CSV, riepilogo
  audit/                 audit log delle richieste che modificano lo stato
  auth/                  accesso con SSO (OIDC), utenti e sessioni
  plugins/               registry installabile: install, trust, firma, install da repo git
  file_manager/          storage locale o MinIO
  git_service/           clone (go-git)
plugincontract/          contratto host↔plugin (solo stdlib) + helper `serve` per i subprocess
pluginhost/              runtime dei plugin: .so in-process e subprocess sandboxato
plugins/                 i plugin inclusi (vedi docs/PLUGINS.md)
cmd/plugin-sign/         CLI keygen/firma ed25519
cmd/plugin-new/          generatore dello scheletro di un plugin
scripts/plugin-rootfs.sh prepara il rootfs con i comandi e le librerie richieste da un plugin
web/ui/                  sorgente della console (Vite + React); build in web/dist, servita via go:embed
test/                    test di integrazione dell'API
```

### Plugin e runtime

Ogni plugin implementa `plugincontract.Plugin`:

- `Manifest()` dichiara nome, versione, categoria, porte di input/output
  tipizzate, JSON Schema della config (da cui la GUI genera il form), forma
  dei risultati (tabella, testo, severità…) e i comandi di sistema richiesti;
- `Execute(ctx, Input)` riceve la config e i dati dei nodi a monte.

I runtime sono due:

- **`.so` (in-process)**: veloce, ma il codice gira nel processo dell'host.
  È permesso **solo** con `trust=trusted`, che richiede una firma ed25519
  verificata con una chiave in `PLUGIN_KEYS_DIR`.
- **subprocess**: il plugin è un eseguibile separato che parla JSON su stdio.
  Gira in un process group dedicato, con timeout e rlimit. Se dichiara
  `Requires`, gira in chroot sul proprio rootfs; su Linux anche nei namespace
  mount/PID/IPC/UTS, con `/proc` privato. È il runtime per i plugin non fidati.
  - Nel rootfs il plugin perde i privilegi: gira come `nobody`, senza
    capability e con `no_new_privs`.
  - In nessun caso eredita l'ambiente dell'host.
  - Un plugin untrusted installato via API deve avere un rootfs, altrimenti
    viene rifiutato. Per un binario statico basta un rootfs base:
    `make rootfs NAME=base`.

I plugin si possono installare in tre modi:

- caricando il binario (`POST /api/plugins/install`);
- dando un repository git, che l'host clona e compila
  (`POST /api/plugins/install-repo`);
- in sviluppo, mettendoli in `PLUGIN_DIR`.

### Workflow

Un workflow è un insieme di **nodi** (istanze di plugin con la loro config) e
di **edge** (porta d'uscita → porta d'ingresso). L'engine (`services/flow`)
procede così:

- valida il grafo: nessun ciclo, tipi delle porte compatibili (`any` è il
  jolly), porte `required` collegate;
- ordina i nodi topologicamente ed esegue ciascuno passando lungo gli edge
  gli output dei nodi a monte;
- non attiva un nodo se non riceve dati (es. `filter` che blocca, `llm-router`
  che sceglie un ramo);
- se un plugin restituisce `Items` (es. `csv`, `split`), esegue il sottografo
  a valle **una volta per elemento**;
- esegue una volta sola, alla fine, i nodi con `Collects` (es. `collect`),
  che ricevono la lista dei risultati di tutti i giri;
- esegue **in parallelo** i rami indipendenti e i giri dei cicli, al massimo
  `FLOW_MAX_PARALLEL` plugin alla volta per run. Ogni nodo parte quando i
  nodi a monte hanno finito; un plugin subprocess serve comunque una
  chiamata alla volta, e le altre aspettano il turno senza consumare il
  timeout del nodo. L'esito per nodo resta in ordine topologico, i giri in
  ordine di elemento;
- se un nodo fallisce fuori da un ciclo non parte più nulla: i nodi già in
  corso su altri rami finiscono e il loro esito viene salvato. Dentro un
  ciclo l'errore ferma solo quel giro.

Ogni esecuzione è salvata come **run**, con lo stato e l'esito di ogni nodo.
Gli esiti dei nodi fuori dai cicli si salvano man mano, durante il run.

Un run rimasto `RUNNING` o `PENDING` quando il server si spegne non è più in
corso: all'avvio viene segnato `FAILED` con l'errore «interrotto dal riavvio
del server». Un run fallito, anche così, si può **riprendere**
(`POST /runs/:runId/resume`, «Riprendi» nella console): nasce un run nuovo,
con `resumed_from` che punta al vecchio, che riusa l'output dei nodi
riusciti (`reused: true` nell'esito del nodo) e riesegue i nodi falliti,
quelli mai partiti e ciò che sta a valle di un nodo rieseguito. Le regole:

- solo run `FAILED`, e solo se il grafo è ancora quello del run: il run
  salva un'impronta di nodi (ID, plugin, config) ed edge, e se il workflow è
  cambiato la ripresa risponde `409`. Nome e posizione dei nodi non contano;
- un ciclo si riusa solo intero, se nel run ripreso era arrivato in fondo
  senza errori; altrimenti ripartono tutti i suoi giri;
- le uscite riusate contano come viste per i finding, ma non sono un
  controllo nuovo: un nodo riusato non risolve mai i suoi finding;
- la ripresa è solo manuale: il cron lancia sempre run completi.

Un run può anche fermarsi **in attesa** (`WAITING`) su un nodo
[approval-gate](docs/plugins/approval-gate.md): la richiesta va alla pagina
Approvazioni (e, con `notify`, su Slack, Teams o email), il resto del run che
non dipende dal gate finisce, e il run resta `WAITING` anche dopo un riavvio.
Quando una persona approva o rifiuta, **lo stesso run** riparte con le regole
della ripresa (ciò che non dipende dal gate si riusa) e finisce. Una richiesta
non decisa scade dopo `timeout_hours`. Un run `WAITING` non si riprende a
mano: prosegue da sé.
#### Parametri

Un workflow non deve avere il bersaglio scritto nei nodi. Dichiara i suoi
**parametri** (`params`: `name`, `type` `string` o `list`, `required`,
`default`, `title`, `description`) e i nodi li usano nella config come
`{{params.<nome>}}`:

```json
{"name": "Web esterno",
 "params": [{"name": "domain", "type": "string", "required": true},
            {"name": "url", "type": "string", "required": true}],
 "nodes": [{"key": "tls", "name": "TLS", "plugin_id": "tls-deep@subprocess",
            "config": {"host": "{{params.domain}}"}},
           {"key": "zap", "name": "ZAP", "plugin_id": "zap-baseline@subprocess",
            "config": {"target": "{{params.url}}", "spider_minutes": 2}}]}
```

I valori arrivano dal run (`POST /workflows/:id/run` con
`{"params": {"domain": "example.com", "url": "https://www.example.com/"}}`,
o il modulo di «Esegui» nella console) o dal trigger, e il run li salva
(`params` nel run). Le regole:

- un campo che è solo il segnaposto prende il valore così com'è: una lista
  resta una lista, e come elemento di una lista si appiattisce
  (`"hosts": ["a.example", "{{params.altri}}"]`). Dentro un testo più lungo
  (`"https://{{params.domain}}/"`) il segnaposto si sostituisce col testo, e
  lì una lista non è ammessa;
- un parametro facoltativo senza valore toglie il campo che è solo il suo
  segnaposto, così il plugin usa il suo default;
- la sostituzione lavora sul JSON già letto: un valore non può aggiungere
  campi alla config. I plugin controllano i valori come li controllerebbero
  scritti a mano (scope, netguard, schema della config);
- valori sbagliati (un nome che il workflow non dichiara, un obbligatorio
  mancante, un testo oltre 2048 byte o con caratteri di controllo, una
  lista oltre 1000 elementi) rispondono `400` e il run non parte; un nodo
  che usa un parametro non dichiarato fa rifiutare il workflow;
- una ripresa gira con i valori del run ripreso.

**Ambito.** I valori di un run ne danno l'impronta (`scope`). Finding,
stato persistente dei nodi e relazioni sono separati per ambito: il run su
`b.example` non risolve i finding di `a.example`, e il nodo che ricorda i
certificati già visti ne ricorda una lista per dominio. Un valore vuoto non
conta, quindi aggiungere un parametro facoltativo senza default non cambia
l'ambito dei run già fatti.

Un parametro con `"target": true` (nella console: *Identifica il
bersaglio*) dice su cosa gira il run. Se il workflow ne ha almeno uno,
l'ambito viene solo dai bersagli: cambiare un'opzione o il default di una
soglia non sdoppia i finding. Senza nessun bersaglio contano tutti i
valori. Prima dell'impronta i valori si normalizzano: host e schema in
minuscolo, senza il punto finale né la porta di default (`HTTPS://A.example:443`
e `https://a.example/` sono lo stesso bersaglio), liste senza doppioni e in
ordine; percorso e query di una URL e i testi liberi restano come sono. Ai
plugin arrivano i valori come sono stati scritti. Quando la regola cambia
(un parametro diventa bersaglio, o all'avvio dopo un aggiornamento) gli
ambiti dei run salvati si ricalcolano e finding, stato e relazioni passano
al nuovo: i finding aperti restano quelli.

#### Trigger

I **trigger cron** (robfig/cron v3) lanciano i run periodici, con questi limiti:

- al massimo una volta al minuto;
- al massimo 10 trigger per workflow;
- se il run precedente è ancora in corso, il tick viene saltato;
- un run dura al massimo 1 ora;
- i workflow disabilitati non partono dal cron.

Un trigger porta i valori dei parametri per i suoi run
(`{"cron_expr": "@daily", "params": {"domain": "example.com"}}`): lo
stesso workflow può avere un trigger per bersaglio. Oppure gira **sugli
asset**: con `"assets": {"param": "domain", "tag": "web", "criticality":
"high"}` ogni scatto lancia un run per ogni asset **confermato** con quel
tag e quella criticità minima (vuoti = qualunque), con l'host dell'asset nel
parametro `param` (di tipo `string`, che non va anche fra i `params`).
Ogni scatto prende al massimo 200 asset, a partire da quelli che il trigger
non ha mai scansionato o ha scansionato da più tempo, poi dai più critici:
gli asset oltre il limite vengono allo scatto dopo, a turno. I run girano
alcuni alla volta (`TRIGGER_ASSET_CONCURRENCY`, default 4). Prima di ogni
run si ricontrolla che il trigger ci sia, che il workflow sia abilitato e
che l'asset sia ancora confermato: cancellare il trigger ferma anche i run
in coda, ed escludere un asset lo toglie dal giro in corso. I valori si controllano alla
creazione del trigger e di nuovo a ogni scatto: se nel frattempo il
workflow è cambiato e non vanno più bene, il run non parte e il log dice
perché. Il run lanciato da un trigger ha `trigger_id`.

Lo stesso giro si lancia a mano, senza trigger: `POST
/workflows/:id/run-assets` con `{"params": {...}, "assets": {"param":
"host", "tag": "web"}}` risponde subito (`202`, con gli host scelti) e i
run girano in background; `DELETE /workflows/:id/run-assets` lo ferma. Dalla
console è la scelta "Sugli asset" del dialog Esegui.

**Più istanze.** Più server possono condividere lo stesso database (Postgres
o MySQL; non SQLite, che è un file locale). Ogni istanza ha tutti i trigger
nel suo cron, riallineato al database ogni 30 secondi (trigger creati o
cancellati da un'altra istanza), e a ogni scatto i run li lancia una sola
istanza: quella che prende il turno del trigger nel database. Chi lo tiene
lo rinnova mentre i run girano; un'istanza che muore lo libera dopo al più
due minuti. Lo stesso scatto non parte due volte anche con gli orologi un
po' diversi.

#### Risultati, confronto e pulizia dei run

Alla fine di un run l'host raccoglie da sé l'output di **ogni** nodo
riuscito, anche dei nodi senza niente a valle: i finding vanno nello
storico dei finding (deduplicati, con il loro ciclo di vita), gli host delle
porte di scoperta negli asset, le relazioni nel grafo, lo stato del nodo per
il run dopo. Le altre porte restano nell'archivio del run.

Il **riepilogo** del run è l'aggregato di tutti i nodi: finding per gravità
e host, cosa il run ha cambiato nello storico (nuovi, risolti, cambiati,
riaperti), nodi per esito, asset scoperti. Si salva a fine run e sta nello
storico dei run e in `GET /runs/:runId/summary`, che dà anche l'elenco dei
finding del run con il nodo che li ha trovati. Nella console è la pagina
del run. Il filtro `run_id` di `GET /findings` (e di host, export e
report) tiene i soli finding che quel run ha trovato, finché il run ha
l'output.

`GET /runs/compare?base=&target=` mette due run uno contro l'altro: finding
comparsi, spariti e cambiati (riconosciuti dall'impronta) e i nodi
affiancati con esito, durata e finding. Dalla console: selezionare due run
nello storico e Confronta.

L'output completo dei nodi si tiene per `RUN_OUTPUT_RETENTION_DAYS` giorni
(30), e sempre per gli ultimi `RUN_OUTPUT_KEEP_LAST` run di ogni workflow
(20); poi una pulizia ogni 6 ore lo toglie, lasciando run, esiti, errori,
durate e riepilogo. Un run potato non si riprende e non si confronta. I
finding non si toccano.

#### Playbook: export, import e versioni

Un workflow con i suoi parametri è un playbook riusabile. `GET
/workflows/:id/export` lo scarica come file JSON (`format`
`checkmate.workflow/v1`: nome, parametri, nodi ed edge, senza ID, trigger,
run, stato o finding; la config dei nodi nomina le variabili d'ambiente dei
segreti, mai i loro valori). `POST /workflows/import` lo crea su un'altra
istanza, con la stessa validazione della create: i playbook si tengono in
git e si portano fra ambienti. Dalla console: Esporta nell'editor, Importa
nella lista dei workflow.

Ogni create, update e ripristino salva una **versione** con chi l'ha fatto
(come nell'audit log); si tengono le ultime 50 per workflow. `GET
/workflows/:id/revisions` le elenca, `POST
/workflows/:id/revisions/:version/restore` riporta il workflow com'era e
salva una versione nuova: i nodi che ci sono ancora conservano l'ID, quindi
finding e stato. Nella console è il pannello Versioni dell'editor.

Nell'editor un workflow con i nodi sovrapposti (creato via API senza
posizioni) si dispone da solo a livelli; Riordina lo rifà a richiesta. Se il
workflow ha parametri, un nodo **Parametri** a sinistra li mostra collegati,
con archi tratteggiati, ai nodi che li usano: un nodo che prende il
bersaglio dai parametri non è scollegato. Nodo e archi esistono solo nella
vista e non si salvano.

## API REST

Prefisso `/api`. La documentazione OpenAPI interattiva è su `/docs`.

Regole d'accesso (`middleware/guard.go`):

- i body devono essere `application/json`; `multipart/form-data` è ammesso
  solo su `/plugins/install`;
- le richieste che il browser marca come cross-origin sono rifiutate;
- con `API_TOKEN` serve l'header `Authorization: Bearer <token>`;
- con l'SSO vale anche il cookie di sessione, con i ruoli e i controlli
  descritti in [Accesso con SSO](#accesso-con-sso).

| Metodo e percorso | Descrizione |
|---|---|
| `GET/POST /hosts`, `GET/PUT/DELETE /hosts/:id` | Inventario host (lista con filtri, ordinamento, paginazione) |
| `GET/POST /services`, `GET/PUT/DELETE /services/:id` | Catalogo servizi |
| `GET/POST /port-enables`, `GET/PUT/DELETE /port-enables/:id` | Porte attese per host/servizio |
| `GET/POST /assets`, `GET/PUT/DELETE /assets/:id` | Proprietario, tag e criticità degli host dei finding ([Asset](#asset-proprietario-tag-e-criticità)) |
| `GET /plugins` | Plugin caricati, con il manifest |
| `POST /plugins/execute` | Esegue un plugin singolo: `{id, config, data, timeout_ms}` |
| `POST /plugins/install` | Upload multipart del binario (`runtime`, `trust`, `signature`, `rootfs`) |
| `POST /plugins/install-repo` | `{repo_url, tag \| branch, sub_path, rootfs}`: clone, build, installazione |
| `DELETE /plugins/:id` | Disinstalla |
| `GET/PUT /plugins/:id/capabilities` | Capability Linux che il plugin chiede e quelle concesse; la PUT (`{"granted": [...]}`, solo admin) le concede e ricarica il plugin. Vedi [05-sandbox](docs/plugin-dev/05-sandbox.md#capability-per-plugin) |
| `GET/POST /workflows`, `GET/PUT/DELETE /workflows/:id` | CRUD dei workflow (vedi sotto per gli ID dei nodi nella PUT) |
| `PUT /workflows/:id/enabled` | `{"enabled": bool}`: cambia solo il flag, senza toccare nodi, edge e trigger |
| `POST /workflows/:id/run` | Esecuzione sincrona; body facoltativo `{"params": {...}}` con i valori dei [parametri](#parametri) |
| `POST /workflows/:id/run-assets`, `DELETE /workflows/:id/run-assets` | Un run per asset confermato, in background (`{params, assets}`, `202`), e il suo stop: vedi [Trigger](#trigger) |
| `GET /workflows/:id/export`, `POST /workflows/import` | Playbook: export e import di un workflow, vedi [Playbook](#playbook-export-import-e-versioni) |
| `GET /workflows/:id/revisions[/:version]`, `POST /workflows/:id/revisions/:version/restore` | Versioni di un workflow e ripristino |
| `GET /runs/:runId/summary` | Riepilogo di un run: i finding di tutti i nodi messi insieme, cosa il run ha cambiato nello storico, nodi per esito, host; e i finding del run finché l'output c'è |
| `GET /runs/compare?base=&target=` | Confronto fra due run: finding comparsi, spariti, cambiati e nodi affiancati |
| `GET /workflows/:id/runs?limit=&before=`, `GET /runs/:runId` | Storico dei run a pagine (200 per default, al massimo 1000; `before` è l'ID dell'ultimo ricevuto) ed esito di un run (uno in corso mostra i nodi già conclusi) |
| `POST /runs/:runId/resume` | Riprende un run fallito o interrotto: run nuovo con `resumed_from`, nodi riusciti riusati (`reused`). `409` se il run non è fallito o se il grafo è cambiato |
| `GET /approvals`, `GET /approvals/:id`, `POST /approvals/:id/decision` | Richieste di approvazione di `approval-gate` (run `WAITING`): elenco, dettaglio, decisione `{decision: approve\|reject, comment}` con il ruolo della richiesta |
| `POST /approval-links/inspect`, `POST /approval-links/decide` | Link firmati delle approvazioni, **senza login**: `{token, comment}` |
| `GET/POST /workflows/:id/triggers`, `DELETE /triggers/:triggerId` | Trigger cron (`{cron_expr, params, assets}`, vedi [Trigger](#trigger)) |
| `GET /findings…`, `GET /dashboard/summary` | Finding e riepilogo: vedi [API dei finding](#api-dei-finding) |
| `GET /reports/findings.pdf`, `GET /reports/findings.html` | Report dei finding: vedi [Report](#report) |
| `GET /metrics` (anche fuori da `/api`) | Metriche in formato Prometheus: vedi [docs/OPERATIONS.md](docs/OPERATIONS.md#metriche-prometheus) |
| `GET /audit?page=&size=` | Audit log, dal più recente |
| `GET /admin/backup?runs=&audit=` | Backup del database (JSON Lines gzip), solo amministratore e sempre nell'audit log: vedi [Backup e ripristino](docs/OPERATIONS.md#backup-e-ripristino) |
| `GET /openapi.yaml` | Specifica OpenAPI 3.1 dell'API ([docs/openapi.yaml](docs/openapi.yaml)) |
| `GET /health` (fuori da `/api`) | `{"status":"ok","db":"ok"}`, 503 se il DB non risponde |

`/health` non chiede il token, così lo usano i probe, ma il controllo
dell'header `Host` vale anche lì: un probe che chiama per IP deve avere quel
nome in `ALLOWED_HOSTS`. Le metriche sono su `GET /metrics`, fuori da
`/api` dove Prometheus le cerca, e protette: servono `METRICS_TOKEN` (che
apre solo quelle), `API_TOKEN` o `ADMIN_TOKEN` come Bearer. Le stesse
restano su `GET /api/metrics` con le regole di `/api`. Ci sono run conclusi
e loro durata, esecuzioni dei nodi per plugin, guasti del sandbox dei
plugin, richieste HTTP per template della route, finding aperti per gravità:
l'elenco è in [docs/OPERATIONS.md](docs/OPERATIONS.md#metriche-prometheus).

Ogni POST, PUT, PATCH e DELETE su `/api` finisce nell'audit log, anche
quando viene rifiutato (401, 403, 415), e così ogni richiesta a
`/api/admin/*`, GET comprese (il backup). Si salvano istante, metodo,
percorso, stato della risposta, ruolo (`admin`, `operator` o `anonymous`
dedotto dal token; per le sessioni SSO il ruolo dell'utente, anche
`viewer`), l'utente SSO (email, o subject se manca; campo `user` in
`GET /api/audit`), indirizzo del client e l'ID nel percorso. Il token e il
body non vengono salvati.

Esempio di creazione di un workflow:

```json
POST /api/workflows
{
  "name": "porte web",
  "nodes": [
    {"key": "scan",  "name": "Scan",  "plugin_id": "port-scan@subprocess",
     "config": {"host": "example.com", "ports": "web"}},
    {"key": "rep",   "name": "Report","plugin_id": "port-report@subprocess"}
  ],
  "edges": [
    {"from_key": "scan", "from_port": "open_ports", "to_key": "rep", "to_port": "open_ports"}
  ]
}
```

I nomi esatti delle porte e dei campi di config di ogni plugin si leggono da
`GET /api/plugins`.

La `PUT /workflows/:id` riceve sempre il grafo completo. Un nodo può portare
l'`id` che ha nella risposta della GET: se il workflow ha quel nodo con lo
stesso `plugin_id`, viene aggiornato sul posto e conserva l'ID, così lo
storico dei run e i finding restano legati a lui. I nodi senza `id` (o con
un ID sconosciuto, ripetuto o con un plugin diverso) vengono creati, quelli
che non compaiono più cancellati; gli edge sono sempre ricreati. Un client
che non manda ID ottiene la topologia ricreata in blocco, come prima. La
risposta elenca i nodi nell'ordine della richiesta. La console manda l'ID
dei nodi già salvati.

## API dei finding

I plugin che trovano qualcosa (una porta aperta, una CVE, un certificato in
scadenza) lo mettono nell'uscita `findings`, nel formato di
`plugincontract.Finding` (vedi [docs/PLUGINS.md](docs/PLUGINS.md)). A fine
run, manuale o del cron, l'host li raccoglie da tutti i nodi e li salva.

| Metodo e percorso | Descrizione |
|---|---|
| `GET /findings` | Lista: `{"items":[…],"total":N}`, dal più grave e dal visto più di recente |
| `GET /findings/:id` | Un finding con `events`, la sua storia dal più recente |
| `GET /findings/events?workflow_id=&since=&limit=` | Ultimi eventi, dal più recente. `since` in RFC3339, `limit` di default 100, al massimo 1000 |
| `GET /findings/export.csv` | Gli stessi filtri della lista, in CSV, al massimo 50000 righe; in fondo le colonne `host`, `owner`, `tags` (separati da spazi) e `criticality` |
| `GET /findings/trend?days=` | Andamento: per ogni giorno da `days` giorni fa a oggi (default 30, oltre 365 vale 365), gli aperti alla fine del giorno per gravità, `{"days","generated_at","points":[{date, by_severity, total}],"approximation"}`. Valgono i filtri della lista tranne `status` e `overdue`. Il passato si ricostruisce da `first_seen` e `resolved_at`: un finding risolto e poi riaperto risulta aperto anche nel periodo in cui era risolto, e conta con la gravità attuale. La Dashboard ne mostra il grafico |
| `GET /findings/hosts` | I finding raggruppati per host, con gli stessi filtri della lista: `{"items":[{host, open, max_severity, by_severity, endpoints, endpoints_total, last_seen, asset_id, owner, tags, criticality}],"total":N}`, dalla gravità massima e poi dal numero di finding. `endpoints` sono gli asset dell'host (al massimo 20), `host` vuoto è il gruppo dei finding senza host. Paginata con `page` e `size` (al massimo 500) |
| `GET /dashboard/summary` | Aperti per gravità; `assets` e `finding_hosts`, gli host distinti con finding aperti, ed `endpoints`, gli asset distinti; nuovi e risolti nelle ultime 24 ore; `top_assets`, i 10 host più a rischio, prima per criticità dell'host (vedi [Asset](#asset-proprietario-tag-e-criticità)) e poi per gravità (`asset` è l'host, `endpoints` quanti asset ha, con `owner`, `tags` e `criticality`); gli ultimi 10 run; `hosts` (gli host dell'inventario), workflow e plugin |

Filtri della lista e dell'export:

- `status`: `open` (default), `resolved` o `all`;
- `severity`: gravità minima (`info`, `low`, `medium`, `high`, `critical`);
- `asset`, `kind`, `workflow_id`: valore esatto;
- `host`: host esatto, `-` per i finding senza host;
- `search`: testo cercato, senza distinguere maiuscole, in titolo, asset e key;
- `tag`: un tag esatto dell'host; `owner`: il proprietario esatto dell'host,
  `-` per gli host senza; `criticality`: criticità minima dell'host (`low`,
  `medium`, `high`, `critical`), `-` per gli host senza (vedi
  [Asset](#asset-proprietario-tag-e-criticità));
- `page` (da 1) e `size` (default 50, al massimo 500), solo per la lista.

Gli stessi filtri valgono per i report (`/reports/findings.pdf` e
`.html`), che mostrano proprietario, criticità e tag nella tabella degli
host e nell'intestazione di ogni gruppo.

Un finding ha questi campi: `id`, `fingerprint`, `workflow_id`, `asset`,
`host`, `kind`, `key`, `severity`, `title`, `detail`, `port`, `protocol`,
`evidence` (oggetto), `references` (lista), `status`, `first_seen`,
`last_seen`, `resolved_at`, `last_run_id`, e i metadati del suo host al
momento della lettura: `owner`, `tags` (lista, mai null), `criticality`
(vuoti se l'host non ne ha). Un evento ha `id`, `finding_id`,
`workflow_id`, `run_id`, `type`, `severity`, `asset`, `title`, `created_at`.

`host` è la macchina dell'asset, calcolata all'ingest:
`127.0.0.1`, `http://127.0.0.1:18765` e `http://127.0.0.1:18765/` sono tre
asset (tre finding distinti) ma un host solo. Serve a raggruppare
(console, dashboard, report PDF/HTML, che raggruppano per host mostrando
l'asset di ogni finding) e non entra nel fingerprint. Gli asset che non sono
un host (`workflow`, un identificativo `CVE-…`) hanno host vuoto e compaiono
sotto «—». I finding salvati prima della colonna ricevono l'host all'avvio.

### Asset: proprietario, tag e criticità

Agli host dei finding si possono dare dei metadati: chi ne risponde
(`owner`, testo libero: un team o una persona), dei `tags` per
classificarli, una `criticality` (`low`, `medium`, `high`, `critical` o
vuota) e delle `notes`. Stanno in una tabella a parte (`asset_meta`) e si
uniscono ai finding per host quando si leggono: non entrano nel
fingerprint e cambiarli non tocca la storia dei finding.

| Metodo e percorso | Descrizione |
|---|---|
| `GET /assets?tag=&owner=&criticality=&status=&search=&page=&size=` | `{"items":[{id, host, owner, tags, criticality, notes, status, source, first_seen, last_seen, updated_by, created_at, updated_at, open, max_severity}],"total":N}`, dal più critico e poi per host. `open` e `max_severity` sono i finding aperti dell'host. I filtri sono quelli dei finding, più `status`; `search` cerca in host, proprietario e note |
| `GET /assets/:id` | I metadati di un host |
| `POST /assets` | Crea: `{"host","owner","tags","criticality","notes","status"}` → 201 (`status` vuoto: `confirmed`); 409 se l'host ha già i suoi metadati |
| `PUT /assets/:id` | Sostituisce tutti i campi (quelli omessi diventano vuoti, tranne `status`, che vuoto resta com'è) → 200; 409 se il nuovo host è già di un altro asset |
| `DELETE /assets/:id` | Cancella i metadati → 204; i finding dell'host restano |

`host` viene normalizzato come quello dei finding: `http://Web.Example.com:8443/x`
diventa `web.example.com`, `10.0.0.7/24` la rete `10.0.0.0/24`. Un valore che
non è un host (`workflow`, una CVE) è rifiutato con 400. Limiti: `owner` al
massimo 200 caratteri su una riga, al massimo 20 `tags` di 50 caratteri
(lettere, cifre e `. _ : / -`, salvati in minuscolo e senza doppioni),
`notes` al massimo 4000 caratteri; niente caratteri di controllo, e campi
sconosciuti nel body rifiutati. `updated_by` è chi ha fatto l'ultima
modifica, come nell'audit log.

Leggere è permesso a ogni ruolo, scrivere a `operator` e `admin` (il
`viewer` riceve 403); ogni scrittura finisce nell'audit log.

**Inventario.** Gli asset sono anche l'inventario da scansionare, e si
riempiono da soli. A fine run gli host che il run ha visto entrano negli
asset: quelli dei finding dei nodi riusciti e quelli delle porte che il
manifest del plugin segna come `discovery` (i sottodomini di
subdomain-enum, gli host nello scope di surface-scope, i CI di cmdb-import,
gli host di cloud-inventory). Un host nuovo è `discovered`, con `source`
(workflow e plugin che l'hanno trovato) e `first_seen`; a ogni run che lo
rivede si aggiorna `last_seen`. Lo `status` lo decide poi una persona:

- `confirmed`: fa parte dell'inventario. È lo stato degli host inseriti a
  mano, di quelli che arrivano da un CMDB (asset-meta-sync con `confirm:
  true` conferma anche gli scoperti che conosce; senza, gli host nuovi
  entrano da confermare) e l'unico su cui girano i
  [trigger sugli asset](#trigger);
- `discovered`: trovato da un run, da confermare. Si vede nella pagina
  Asset ma nessun trigger lo scansiona;
- `excluded`: non è nostro o non va scansionato (una CDN, un servizio di
  terzi). I run che lo rivedono aggiornano solo `last_seen`, senza
  rimetterlo fra gli scoperti.

Un run aggiunge o aggiorna al massimo 1000 host, e gli host da confermare sono al massimo 10000 in tutto (oltre, i run aggiornano gli avvistamenti ma non ne aggiungono: confermare o escludere fa posto). Un nodo riusato da una
ripresa non conta: non ha guardato di nuovo.

I metadati restano nel database della console: i plugin non li leggono, e i
finding che uno scanner passa al nodo successivo non hanno `owner` né
`criticality`. Li aggiungono i nodi integrati che leggono lo storico:
`finding-events@builtin` (cosa il run ha cambiato) e
`sla-breaches@builtin` (i ritardi) emettono ogni finding con `owner`, `tags`
e `criticality` del suo host, così `list-ops` con `where` instrada le
notifiche per proprietario
([esempio](docs/PLUGINS.md#avvisare-solo-delle-novità-per-proprietario)).
risk-score invece prende la criticità dalla sua config
(`asset_criticality`), non da questa pagina.

### Ciclo di vita

Un finding è identificato dal suo workflow e dal fingerprint, calcolato da
asset, kind e key. A ogni run:

1. dagli output dei nodi si leggono gli elementi di `findings`. Quelli non
   validi (senza asset, kind, key o titolo, o con una gravità sconosciuta)
   vengono scartati e contati nel log. Due elementi con lo stesso
   fingerprint contano una volta sola, con la gravità più alta;
2. un finding mai visto viene creato aperto: evento `new`;
3. uno già aperto viene aggiornato (dettagli, evidence, `last_seen`,
   `last_run_id`). Se sono cambiati gravità o titolo, evento `changed`;
4. uno risolto che ricompare torna aperto: evento `reopened`;
5. **solo se il run è `SUCCESS`**, i finding aperti del workflow che il run
   non ha riportato diventano risolti: evento `resolved`. Un run fallito
   non risolve mai nulla, perché il nodo che li avrebbe trovati potrebbe non
   essere arrivato in fondo. Nemmeno un run riuscito risolve i finding dei
   nodi che non ha eseguito: in una ripresa i nodi riusati riportano i
   finding del run ripreso, che restano aperti, ma non ne risolvono nessuno.
   In un workflow con [parametri](#parametri) un run risolve solo i finding
   del suo ambito, visti l'ultima volta da un run con gli stessi valori.

Tutto avviene in una transazione. Un run salva al massimo 10000 finding
distinti: oltre, il resto viene scartato (e registrato nel log) e quel run
non risolve nulla, perché non ha una visione completa. Cancellare un
workflow cancella anche i suoi finding e i loro eventi.

Nell'export CSV le celle che iniziano con `=`, `+`, `-`, `@`, tab o CR
vengono precedute da un apice: titoli ed evidence arrivano da banner e
header scritti da chi è stato scansionato, e un foglio di calcolo li
eseguirebbe come formule.

## Report

`GET /api/reports/findings.pdf` e `GET /api/reports/findings.html` accettano
gli stessi filtri della lista dei finding (stato di default: aperti), più
`title`, il titolo del documento (al massimo 200 caratteri). Il report
contiene:

- copertina con titolo, data di generazione e filtri applicati;
- sintesi: finding per gravità, host e asset coinvolti, nuovi e risolti
  negli ultimi 7 giorni (contati sugli eventi dei finding filtrati,
  qualunque sia il loro stato attuale);
- tabella degli host con il numero di asset, di finding e la gravità
  massima;
- i finding raggruppati per host e ordinati per gravità, con l'asset di
  ciascuno, kind/key, porta, prima e ultima rilevazione, dettaglio,
  riferimenti ed evidence in JSON compatto;
- un'appendice con la metodologia e i nodi (workflow e plugin) che hanno
  prodotto i finding.

Limiti: al massimo 5000 finding (i più gravi; il report dice quando è
troncato, e per l'elenco completo c'è l'export CSV) e 2 KiB di evidence per
finding. Il PDF usa il font Noto Sans incorporato (SIL OFL 1.1, licenza in
`plugins/pdffont/fonts/OFL.txt`), che copre latino, greco e cirillico: gli
altri alfabeti (es. CJK) compaiono come caselle vuote, le emoji come `?`.
L'HTML è una pagina autonoma e stampabile, senza script né risorse esterne;
tutto il testo passa da `html/template` e la risposta ha una CSP propria
(`default-src 'none'`, solo il suo foglio di stile, ammesso per hash).
Nella console il menu «Esporta report» della pagina dei finding scarica PDF,
HTML o CSV con i filtri correnti.

### Report pianificati

Il nodo integrato `findings-report@builtin`
([scheda](docs/plugins/findings-report.md)) compone lo stesso report dallo
stato attuale dei finding, con i filtri nella config (più workflow e più host
insieme, gravità, tag, proprietario e criticità dell'host, i risolti degli
ultimi N giorni), ed emette:

- `report` (e `alert`, la stessa cosa nella forma del nodo alert): un
  riepilogo Markdown con i totali per gravità e la differenza con N giorni fa,
  i nuovi e i risolti del periodo, i finding in ritardo sullo SLA, gli host più
  esposti e i 10 finding più gravi;
- `html`: il report HTML completo;
- `attachment`: il report in PDF (o HTML, o CSV) in base64, al massimo 10 MiB.

Con un trigger cron e [notify](docs/plugins/notify.md) a valle il report
arriva da solo: `alert → alert` dà il corpo e l'oggetto dell'email,
`attachment → attachment` l'allegato. notify allega solo PDF, HTML e CSV fino
a 10 MiB, con il nome del file ripulito; Slack e Teams ricevono solo il testo.

```
findings-report ──alert──────▶ notify (channel: email)
                └─attachment─▶
```

Nella console, **Finding → Report pianificati** («Ricevi questo report via
email ogni settimana», ruolo operator o admin) crea il workflow e il trigger
con i filtri correnti: destinatari, server SMTP e frequenza (ogni giorno alle
8, ogni lunedì alle 8, il primo del mese alle 8, ora del server, o
un'espressione cron).

## Plugin

| Categoria | Plugin |
|---|---|
| scan | `port-scan`, `nmap-scan`, `hello-scan` (esempio a doppio runtime) |
| healthcheck | `reach` (DNS/TCP/HTTP/certificato), `port-report` |
| inventory | `import-inventory`, `package-inventory` |
| diff | `baseline-diff`, `expect` |
| alert | `alert`, `notify` (webhook/Slack/email) |
| llm | `llm-router` (Anthropic/OpenAI: sceglie i rami a valle), `agent` (nodo integrato `agent@builtin`, su CloudWeGo Eino e un endpoint OpenAI o compatibile scelto in Impostazioni: dato un obiettivo, sceglie quali plugin ammessi chiamare, solo verso le destinazioni autorizzate; [scheda](docs/plugins/agent.md)) |
| transform | `csv`, `split`, `collect`, `filter`, `list-ops`, `extract`, `map-fields`, `merge`, `constant`, `cast`, `template`, `http` |

Panoramica e catalogo: [docs/PLUGINS.md](docs/PLUGINS.md). Come scrivere,
provare, firmare e installare un plugin: [docs/plugin-dev/](docs/plugin-dev/README.md).

## Console

La console web (<http://localhost:8080/>) è una single page application in
`web/ui` (Vite, React, TypeScript, Tailwind, shadcn/ui, React Flow). La build
finisce in `web/dist`, che è versionata e incorporata nel binario con
`go:embed`: per compilare il server non serve Node.

```sh
make ui             # npm ci && npm run build: rigenera web/dist
make ui-test        # vitest e eslint
cd web/ui && npm run dev   # sviluppo su :5173, /api inoltrato a :8080
```

Pagine: dashboard, finding (filtri, anche per tag e proprietario dell'host,
dettaglio, export in PDF, HTML e CSV), asset (gli host dei finding con
proprietario, tag e criticità, modificabili in linea da operator e admin), inventario,
workflow (elenco, trigger, storico ed editor a nodi), plugin (esecuzione,
installazione, disinstallazione e, per l'amministratore, le capability
chieste dai plugin), approvazioni (le richieste dei nodi `approval-gate`, da
approvare o rifiutare con un commento, e lo storico delle decisioni; i link
firmati aprono `/approve`, l'unica pagina senza login), audit e impostazioni (token API, tema e, per
l'amministratore, il modello LLM del nodo agente: endpoint OpenAI o
compatibile, modello e chiave API, con la prova della connessione; vedi
[docs/plugins/agent.md](docs/plugins/agent.md#modello-llm)). Con l'SSO la
console apre una schermata di accesso («Accedi con SSO», o «Usa un token
API»); il menu utente mostra nome, email e ruolo e permette di uscire. Le
azioni che il ruolo non può fare sono nascoste o disattivate: il viewer vede
tutto in sola lettura, l'operator non installa né disinstalla plugin e vede
le impostazioni del modello LLM senza poterle cambiare. Senza
SSO il token API si inserisce alla prima risposta 401 e resta nel browser
(`checkmate.token`).
Se l'API non risponde la console passa in modalità demo, con dati di esempio
e un badge «demo» in alto. Dopo aver modificato `web/ui` va rieseguito
`make ui` e committata anche `web/dist`.

## Operatività

La guida completa è in [docs/OPERATIONS.md](docs/OPERATIONS.md). In breve:

- **Metriche**: `GET /metrics` in formato Prometheus, con un token dedicato
  (`METRICS_TOKEN`) che apre solo quelle. Run conclusi per stato e origine,
  durata dei run, esecuzioni dei nodi per plugin e stato, guasti del sandbox
  dei plugin, richieste HTTP per template della route (mai il percorso
  grezzo), finding aperti per gravità.
- **OpenAPI**: la specifica 3.1 è [docs/openapi.yaml](docs/openapi.yaml),
  servita su `GET /api/openapi.yaml`. Un test confronta le route del router
  con la specifica: una route nuova va documentata nello stesso commit.
- **Backup e ripristino**: un export portabile (JSON Lines gzip) che si
  ripristina su qualunque dialetto, SQLite, MySQL o Postgres:

  ```sh
  ./bin/scanner backup  --out checkmate.jsonl.gz --runs --audit
  ./bin/scanner restore --in  checkmate.jsonl.gz          # database vuoto; --force per sostituire
  ```

  Lo stesso file si scarica da `GET /api/admin/backup` (solo
  amministratore, registrato nell'audit log). Le sessioni SSO non ci sono
  mai; i segreti restano cifrati e per usarli serve la stessa
  `CHECKMATE_SECRET_KEY` (o `secret.key`); i binari dei plugin installati
  vanno copiati a parte.

## Sviluppo e test

```sh
make test           # go test ./...
make plugins        # ricompila soltanto i plugin
make clean
```

- Test di integrazione dell'API: `test/`, su SQLite (`test/test.db`, ignorato da git).
- Test unitari: accanto al codice (`services/flow`, `pluginhost`, i singoli plugin).
- I test del sandbox che richiedono Linux vengono saltati sugli altri sistemi.
- La CI (`.github/workflows/ci.yml`) esegue vet e test, i test del sandbox
  da root, govulncheck, se c'è `web/ui` la build della console, e costruisce
  l'immagine Docker con lo smoke test (`make docker-smoke`) e il round trip
  di backup fra SQLite, Postgres e MySQL (`make docker-roundtrip`).

## Contribuire

I contributi sono benvenuti, e **scrivere un plugin è il contributo più utile**:
tutto il progetto esiste per essere esteso. Il punto di partenza è la guida allo
sviluppo in [`docs/plugin-dev/`](docs/plugin-dev/README.md); il processo, le
convenzioni e la checklist di PR sono in [`CONTRIBUTING.md`](CONTRIBUTING.md)
(in inglese). Il progetto segue un [codice di condotta](CODE_OF_CONDUCT.md) e,
essendo open-core, chiede a ogni contributor di firmare una volta il
[CLA](CLA.md). Le vulnerabilità vanno segnalate in privato seguendo
[`.github/SECURITY.md`](.github/SECURITY.md), mai in una issue pubblica.

## Licenza

checkmate è open-core. Il core — motore, runtime dei plugin e i plugin nativi di
questo repository — è distribuito sotto **GNU AGPL-3.0** (vedi [`LICENSE`](LICENSE)).
Alcune funzionalità enterprise fanno parte di un'edizione commerciale separata,
non coperta da questa licenza. Il font Noto Sans incorporato nei report PDF è
sotto SIL OFL 1.1.
