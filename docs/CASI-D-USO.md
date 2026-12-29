# Casi d'uso e copertura

Cosa si chiede a checkmate come scanner centralizzato, e quanto lo copre
oggi. Stato:

- **Coperto**: c'è, con test automatici; dove indicato, provato anche dal
  vivo (blog pubblico, stack docker di prova).
- **Parziale**: si fa, con limiti scritti nella colonna note.
- **Manca**: non si fa, o solo con lavoro fuori da checkmate.

"Con test" vuol dire test di integrazione su SQLite e MySQL 5.7; Postgres
non è stato provato con le funzioni di questo giro.

## Superficie esterna (EASM)

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 1 | Scoprire domini, sottodomini, IP e servizi esposti dell'organizzazione | `subdomain-enum`, `ct-monitor`, `netblock-recon`, `cloud-inventory`, `internet-search-discovery`, `surface-scope` → inventario (asset *da confermare*) | Coperto | Gli host scoperti entrano nell'inventario come `discovered` e non si scansionano finché una persona non li conferma |
| 2 | Scansione periodica di tutti gli asset confermati con un tag | Trigger sugli asset (`asset_tag`, criticità minima) su un playbook | Coperto | Un run per asset, `TRIGGER_ASSET_CONCURRENCY` in parallelo |
| 3 | Takeover di sottodomini, DNS orfani, domini sosia | `subdomain-takeover`, `dangling-dns`, `lookalike-domains` | Coperto | |
| 4 | Certificati in scadenza o deboli, cambi inattesi | `tls-check`, `tls-deep`, `change-watch`, `ct-monitor` | Coperto | |
| 5 | Posta: SPF, DMARC, MTA-STS, liste nere | `dns-mail`, `smtp-check`, `dnsbl-check` | Coperto | |

## Vulnerabilità di rete e host

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 6 | Porte e servizi esposti, confronto con l'atteso | `port-scan`, `nmap-scan`, `banner-grab`, `baseline-diff` | Coperto | |
| 7 | Protocolli deboli senza credenziali (SSH, SMB, RDP, LDAP, SNMP, IPMI, OT) | `ssh-audit`, `smb-audit`, `remote-access-audit`, `ad-ldap-audit`, `snmp-check`, `printer-bmc-audit`, `ot-identify` | Coperto | |
| 8 | Scansione di reti interne segmentate da un punto centrale | — | **Manca** | Tutto parte dal server: niente scanner remoti o agenti nelle reti. Oggi serve un'istanza per segmento |
| 9 | Inventario autenticato di host Linux e Windows e loro CVE | `ssh-host-inventory`, `winrm-inventory` → `osv-lookup`, `kev-check`, `epss-score` | Coperto | Credenziali come variabili d'ambiente del server, legate agli host (`PLUGIN_SECRET_HOSTS`) e ai team (`PLUGIN_SECRET_TEAMS`). Niente vault esterno (HashiCorp, cloud) |
| 10 | Unire i risultati di scanner che l'azienda ha già | `scanner-import` (Nessus, OpenVAS, Qualys…) | Coperto | |
| 11 | Priorità: cosa correggere prima | `kev-check`, `epss-score`, `exploit-intel`, `vuln-priority-intel` (SSVC), `risk-score`, `fair-quant` | Coperto | |

## Applicazioni e codice

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 12 | DAST di un sito pubblico | `zap-baseline` (passivo), `nuclei-scan`, `http-headers`, `http-exposure`, `content-discovery`, `web-misconfig`, `js-secrets` | Coperto | Provato dal vivo sul blog |
| 13 | DAST autenticato (dietro login) e scansione attiva | — | **Parziale** | ZAP solo baseline passivo, senza contesto di login; nuclei con header statici. Niente active scan |
| 14 | Dipendenze, immagini, IaC, segreti nei repository | `lockfile-inventory`, `sbom-import`/`sbom-generate`, `container-scan`, `iac-scan`, `repo-scan`, `image-trust` | Coperto | trivy nel rootfs |
| 15 | Pipeline CI che lancia una scansione e si ferma sui gravi | Token API della console per il team → `POST /api/workflows/:id/run` → finding del run (`run_id`), `sarif-export` | Coperto | Il run è sincrono nella risposta; per run lunghi si legge `GET /api/runs/:id`. Nessuna CLI o action pronta |
| 16 | PR automatiche di aggiornamento | `remediation-pr` | Coperto | Solo `package-vuln` |

## Cloud e Kubernetes

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 17 | Postura di un account cloud | `cspm-check` | **Parziale** | Solo AWS (17 controlli CIS); Azure e GCP mancano |
| 18 | Cluster Kubernetes | `k8s-audit`, `cloudnative-exposure` | Coperto | Sola lettura |
| 19 | Percorsi d'attacco fra inventari diversi | `exposure-graph` sulle relazioni materializzate | Coperto | |

## Processo, governance e audit

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 20 | Triage: falso positivo, rischio accettato con scadenza, assegnatario, storico | Pagina Finding, `PATCH /api/findings/:id/triage`, triage in blocco | Coperto | |
| 21 | SLA per gravità e avvisi sui ritardi | Impostazioni → Scadenze SLA, `sla-breaches` | Coperto | |
| 22 | Ticket con chiusura e riapertura automatiche | `jira-ticket`, `servicenow-ticket`, `github-issue`, `ticket-sync` | Coperto | |
| 23 | Notifiche e SIEM | `notify` (Slack, Teams, email, webhook), `siem-forward`, `defectdojo-push` | Coperto | |
| 24 | Approvazione prima di una scansione invasiva | `approval-gate`, link firmati monouso | Coperto | |
| 25 | Cosa è cambiato da un run all'altro | Pagina del run, confronto fra run, `finding-events` | Coperto | Provato dal vivo |
| 26 | Report per la direzione e per l'audit | `exec-brief` (PDF), `findings-report`, `compliance-map`, `evidence-pack` firmato | Coperto | La mappatura di conformità è indicativa |
| 27 | Chi ha fatto cosa | Audit log di ogni modifica, con utente, ruolo o token | Coperto | |
| 28 | Autorizzazione dei bersagli: si scansiona solo ciò che è nostro | Ambiti autorizzati per team (regole `consenti` con `targets`) e modalità `off`/`registra`/`applica` per team (`/api/admin/policy/modes`, con la sezione nella card Policy della console), controllati dalla policy prima di ogni nodo e di ogni strumento dell'agente e applicati da netguard alle connessioni del plugin (`Input.NetScope`); inventario confermato + trigger sugli asset; `NETGUARD_BLOCK_PRIVATE` | **Fatto** (con limiti) | Due livelli. Prima del nodo la policy controlla i bersagli dichiarati nella config e negli ingressi, sul testo e senza DNS. Poi il nodo riceve gli ambiti, e netguard rifiuta in `applica` (o scrive nel log in `registra`) ogni connessione verso un host fuori: redirect, link seguiti, host scoperti e valori di ingresso che legge solo il plugin (`name`, `domain`) compresi, anche dal proxy degli strumenti esterni. Nessun host è sempre ammesso, tranne i resolver di sistema: le API fisse dei plugin vanno negli ambiti (`registra` le mostra nel log). Limiti: netguard è cooperativo (vale per le connessioni aperte con netguard); un plugin `raw_network` (socket raw, nmap) in `applica` parte solo con tutti i bersagli dichiarati negli ambiti, e le sue connessioni fuori da netguard non le guarda nessuno; un `.so` in `applica` non parte. Vale per i plugin `net:private` dei workflow di team e dei workflow comuni lanciati da chi lavora per team; i plugin solo `net:public` non si controllano, e per quelli `writes:external` si guarda la config ma non gli ingressi (netguard li ferma comunque fuori dagli ambiti) |
| 29 | Finestre di manutenzione, niente scansioni in orario di lavoro | Regole di policy `nega` con `windows` (`"lun-ven 08:00-19:00 Europe/Rome"`, fuso obbligatorio) e, al contrario, `outside_windows` (nega sempre tranne che in manutenzione), per team ed effetti (`intrusive`), dalla card Policy o da `/api/admin/policy/rules`; regole `approvazione` (stessa forma, anche con finestre: "in orario serve il via libera") che sospendono il nodo con una richiesta nella pagina Approvazioni; espressione cron del trigger | **Fatto** (con limiti) | Approvazione da policy: il nodo non parte e il run è WAITING finché un operator o un admin **diverso da chi ha lanciato** decide (72 ore, poi il nodo fallisce); vale per quel run, nodo, giro, config e bersagli, e alla prosecuzione la policy si rifà (regola tolta: parte senza chiedere; diventata `nega`: nega). Niente link firmati né notifica per queste richieste; le chiamate dell'agente che chiederebbero un'approvazione sono negate. Blackout centrale: la finestra si valuta all'ora in cui ogni nodo parte (anche dopo un'approvazione, e per ogni chiamata dell'agente), con l'orologio del fuso: ai cambi d'ora le ore saltate non ci sono e quelle doppie valgono due volte. Un cron che cade nella finestra fa fallire i nodi negati con il motivo `(finestra …)`: nessun rinvio automatico, e un nodo già partito non si ferma quando la finestra si apre. Manca il limite di banda per bersaglio |

## Organizzazione con più team

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 30 | Ogni team vede solo i propri asset, workflow, run e finding | `OIDC_TEAM_GROUP_PREFIX`, perimetro per ID e liste | Coperto | Due review indipendenti, con le correzioni; test di integrazione su perimetro, report, nodi interni, run comuni |
| 31 | Playbook comuni scritti dalla sicurezza centrale, lanciati dai team | Workflow comuni (team vuoto), import di playbook per team | Coperto | I team non lanciano i comuni con nodi che leggono i dati di tutti, e non ne vedono i run |
| 32 | Automazioni di un team (CI, script) | Token API della console con `per_team` | Coperto | Nuovo in questo giro |
| 33 | Credenziali di un team inaccessibili agli altri | `PLUGIN_SECRET_TEAMS` | Coperto | Nuovo in questo giro. Le chiavi fisse dei provider LLM restano comuni |
| 34 | Chi lascia l'azienda o cambia team perde l'accesso subito | Ricontrollo con l'IdP ogni `OIDC_REVALIDATE`, logout presso l'IdP, chiusura delle sessioni dall'admin, revoca dei token | Coperto | Nuovo in questo giro. Serve un IdP che dia il refresh token |
| 35 | Lo stesso host in due team (es. un server condiviso) | — | **Parziale** | Un host è asset di un solo team; un altro team lo scansiona dai suoi workflow ma senza proprietario, tag e criticità |

## Esercizio

| # | Caso d'uso | Come | Stato | Note |
|---|---|---|---|---|
| 36 | Database in produzione | Postgres o MySQL | **Parziale** | Suite di integrazione verde su MySQL 5.7 e SQLite; su Postgres da ripetere (in questa sessione Docker non partiva) |
| 37 | Alta disponibilità, più istanze | Turni dei trigger con lease nel DB, scritture condizionate | **Parziale** | Pensato per più istanze, mai provato con due istanze vere |
| 38 | Backup e ripristino | `checkmate backup`/`restore`, `GET /api/admin/backup` | Coperto | Da provare il ripristino nell'ambiente vero |
| 39 | Monitoraggio | `/metrics` Prometheus, `/health` | Coperto | Gli avvisi vanno scritti (esempi in OPERATIONS.md) |
| 40 | Carico: migliaia di asset e run | Tetti su liste, output potato, memoria dei finding dei run | **Parziale** | Nessuna prova di carico |

## Le lacune, in ordine

1. **Scanner remoti** (8): il limite più grosso per un uso centralizzato in
   reti segmentate.
2. **Autorizzazione dei bersagli** (28): gli ambiti per team si applicano,
   prima del nodo e alla connessione (netguard). Restano i plugin che fanno
   rete fuori da netguard: `raw_network` va dichiarato nei plugin inclusi
   (nmap-scan, lan-discovery…), e solo un namespace di rete per plugin li
   chiuderebbe del tutto.
3. **Prove dell'esercizio** (36, 37, 40): Postgres, due istanze, carico.
4. **DAST autenticato** (13) e **CSPM Azure/GCP** (17).
5. **Host condivisi fra team** (35); per le finestre di manutenzione (29)
   restano il rinvio dei run che cadono in una finestra e il limite di banda
   per bersaglio.
